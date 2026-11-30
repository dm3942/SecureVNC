// Copyright (C) 2009,2010,2011,2012 GlavSoft LLC.
// All rights reserved.
//
//-------------------------------------------------------------------------
// This file is part of the TightVNC software.  Please visit our Web site:
//
//                       http://www.tightvnc.com/
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
//-------------------------------------------------------------------------
//

#include "RfbClientManager.h"
#include "thread/ZombieKiller.h"
#include "QueryConnectionApplication.h"
#include "server-config-lib/Configurator.h"
#include "util/MemUsage.h"
#include "util/PasswordRecord.h"
#include "util/AnsiStringStorage.h"
#include "rfb/MsgDefs.h"
#include "win-system/SessionSelector.h"

#include <algorithm>
#include "thread/Thread.h"
#include "win-system/WindowsEvent.h"
#include "rfb-sconn/WindowsAccess.h"

// Wakes once a minute: expires unused share links and, every
// GroupMembershipCheckHours, checks the connected accounts' groups.
class RfbClientManager::MembershipThread : public Thread
{
public:
  MembershipThread(RfbClientManager *manager) : m_manager(manager), m_lastCheck(GetTickCount()) {}
  virtual ~MembershipThread() {}

protected:
  virtual void execute()
  {
    while (!isTerminating()) {
      m_wake.waitForEvent(60 * 1000);
      if (isTerminating()) {
        break;
      }
      try {
        {
          AutoLock al(&m_manager->m_clientListLocker);
          m_manager->revokeEndedShares();
        }
        UINT32 hours = Configurator::getInstance()->getServerConfig()->getGroupMembershipCheckHours();
        if (hours > 0 && GetTickCount() - m_lastCheck >= hours * 60 * 60 * 1000) {
          m_lastCheck = GetTickCount();
          m_manager->checkGroupMembership();
        }
      } catch (...) {
      }
    }
  }
  virtual void onTerminate() { m_wake.notify(); }

private:
  RfbClientManager *m_manager;
  WindowsEvent m_wake;
  DWORD m_lastCheck;
};

RfbClientManager::RfbClientManager(const TCHAR *serverName,
                                   NewConnectionEvents *newConnectionEvents,
                                   LogWriter *log,
                                   DesktopFactory *desktopFactory)
: m_nextClientId(0),
  m_desktop(0),
  m_webPort(0),
  m_nextShareNumber(1),
  m_newConnectionEvents(newConnectionEvents),
  m_log(log),
  m_desktopFactory(desktopFactory),
  m_membershipThread(0)
{
  m_membershipThread = new MembershipThread(this);
  m_membershipThread->resume();
  m_log->info(_T("Starting rfb client manager"));
  SessionSelector::setUserSessionListener(this);
}

RfbClientManager::~RfbClientManager()
{
  m_log->info(_T("~RfbClientManager() has been called"));
  if (m_membershipThread != 0) {
    m_membershipThread->terminate();
    m_membershipThread->wait();
    delete m_membershipThread;
    m_membershipThread = 0;
  }
  SessionSelector::setUserSessionListener(0);
  disconnectAllClients();
  waitUntilAllClientAreBeenDestroyed();
  m_log->info(_T("~RfbClientManager() has been completed"));
}

void RfbClientManager::onClientTerminate()
{
  validateClientList();
}

Desktop *RfbClientManager::onClientAuth(RfbClient *client)
{
  // The client is now authenticated, so remove its IP from the ban list.
  StringStorage ip;
  client->getPeerHost(&ip);
  updateIpInBan(&ip, true);

  m_newConnectionEvents->onSuccAuth(&ip);

  AutoLock al(&m_clientListLocker);

  // Checking if this client is allowed to connect, depending on its "shared"
  // flag and the server's configuration.
  ServerConfig *servConf = Configurator::getInstance()->getServerConfig();
  bool isAlwaysShared = servConf->isAlwaysShared();
  bool isNeverShared = servConf->isNeverShared();

  bool isResultShared;
  // A shared view never pushes out the session it shows, or anyone else.
  if (isAlwaysShared || client->getSharedSessionId() >= 0) {
    isResultShared = true;
  } else if (isNeverShared) {
    isResultShared = false;
  } else {
    isResultShared = client->getSharedFlag();
  }

  // If the client wishes to have exclusive access then remove other clients.
  if (!isResultShared) {
    // Which client takes priority, existing or incoming?
    if (servConf->isDisconnectingExistingClients()) {
      // Incoming
      disconnectAuthClients();
    } else {
      // Existing
      if (!m_clientList.empty()) {
        throw Exception(_T("Cannot disconnect existing clients and therefore")
                        _T(" the client will be disconected")); // Disconnect this client
      }
    }
  }

  bool service = Configurator::getInstance()->getServiceFlag();
  // User-session mode: the viewer sees the session of its own Windows
  // account, and only while that session is the one shown.
  if (service && SessionSelector::getMode() == SessionSelector::MODE_USER_SESSION) {
    if (client->needsOwnSession()) {
      StringStorage name;
      client->getUserName(&name);
      StringStorage reason;
      const std::vector<BYTE> &sid = client->getUserSid();
      if (sid.empty()) {
        reason.setString(_T("This server shows each user their own Windows session: ")
                         _T("log on with a Windows account."));
      }
      if (sid.empty() ||
          !SessionSelector::claimForUser((PSID)&sid.front(), name.getString(),
                                         m_clientList.empty(), &reason, m_log)) {
        m_log->message(_T("Viewer %s (session #%u) refused: %s"), name.getString(),
                       client->getId(), reason.getString());
        throw Exception(reason.getString());
      }
    }
  }

  // Removing the client from the non-authorized clients list.
  for (ClientListIter iter = m_nonAuthClientList.begin();
       iter != m_nonAuthClientList.end(); iter++) {
    RfbClient *clientOfList = *iter;
    if (clientOfList == client) {
      m_nonAuthClientList.erase(iter);
      break;
    }
  }

  if (m_clientList.empty() && service &&
      SessionSelector::getMode() != SessionSelector::MODE_USER_SESSION) {
    // The first viewer keeps the service on the session shown now; a viewer
    // may ask to follow the active session instead (SessionSelector).
    DWORD session = SessionSelector::pinCurrent(m_log);
    m_log->message(_T("Showing Windows session %u while viewers are connected"),
                   (unsigned int)session);
  }

  // Adding to the authorized list.
  m_clientList.push_back(client);

  if (m_desktop == 0 && !m_clientList.empty()) {
    // Create WinDesktop and notify listeners that the first client has been
    // connected.
    m_desktop = m_desktopFactory->createDesktop(this, this, this, m_log);
    vector<RfbClientManagerEventListener *>::iterator iter;
    for (iter = m_listeners.begin(); iter != m_listeners.end(); iter++) {
      (*iter)->afterFirstClientConnect();
    }
  }
  return m_desktop;
}

bool RfbClientManager::onCheckForBan(RfbClient *client)
{
  StringStorage ip;
  client->getPeerHost(&ip);

  return checkForBan(&ip);
}

void RfbClientManager::onAuthFailed(RfbClient *client)
{
  StringStorage ip;
  client->getPeerHost(&ip);

  updateIpInBan(&ip, false);

  m_newConnectionEvents->onAuthFailed(&ip);
}

void RfbClientManager::onCheckAccessControl(RfbClient *client)
{
  SocketAddressIPv4 peerAddr;

  try {
    client->getSocketAddr(&peerAddr);
  } catch (...) {
    throw AuthException(_T("Failed to get IP address of the RFB client"));
  }

  struct sockaddr_in addr_in = peerAddr.getSockAddr();

  ServerConfig *config = Configurator::getInstance()->getServerConfig();

  IpAccessRule::ActionType action;

  if (!client->isOutgoing()) {
    action = config->getActionByAddress((unsigned long)addr_in.sin_addr.S_un.S_addr);
  } else {
    action = IpAccessRule::ACTION_TYPE_ALLOW;
  }

  // Promt user to know what to do with incmoing connection. Not for shared
  // views: the user of the shared session has already let them in.

  if (action == IpAccessRule::ACTION_TYPE_QUERY && client->getSharedSessionId() < 0) {
    StringStorage peerHost;

    peerAddr.toString(&peerHost);
    // Share Proxy sessions come from the proxy's address: name the user
    // instead (the prompt takes it as one command-line word).
    if (client->isProxied()) {
      peerHost = client->getProxyPolicy()->label;
    }

    int queryRetVal = QueryConnectionApplication::execute(peerHost.getString(),
                                                          config->isDefaultActionAccept(),
                                                          config->getQueryTimeout());
    if (queryRetVal == 1) {
      throw AuthException(_T("Connection has been rejected"));
    }
  }
}

void RfbClientManager::onClipboardUpdate(const StringStorage *newClipboard)
{
  AutoLock al(&m_clientListLocker);
  for (ClientListIter iter = m_clientList.begin();
       iter != m_clientList.end(); iter++) {
    if ((*iter)->getClientState() == IN_NORMAL_PHASE) {
      (*iter)->sendClipboard(newClipboard);
    }
  }
}

void RfbClientManager::onSendUpdate(const UpdateContainer *updateContainer,
                                    const CursorShape *cursorShape)
{
  AutoLock al(&m_clientListLocker);
  for (ClientListIter iter = m_clientList.begin();
       iter != m_clientList.end(); iter++) {
    if ((*iter)->getClientState() == IN_NORMAL_PHASE) {
      (*iter)->sendUpdate(updateContainer, cursorShape);
    }
  }
}

bool RfbClientManager::isReadyToSend()
{
  AutoLock al(&m_clientListLocker);
  bool isReady = false;
  for (ClientListIter iter = m_clientList.begin();
       iter != m_clientList.end(); iter++) {
    if ((*iter)->getClientState() == IN_NORMAL_PHASE) {
      isReady = isReady || (*iter)->clientIsReady();
    }
  }
  return isReady;
}

void RfbClientManager::onAbnormalDesktopTerminate()
{
  m_log->error(_T("onAbnormalDesktopTerminate() called"));
  disconnectAllClients();
}

void RfbClientManager::disconnectAllClients()
{
  AutoLock al(&m_clientListLocker);
  disconnectNonAuthClients();
  disconnectAuthClients();
}

void RfbClientManager::disconnectNonAuthClients()
{
  AutoLock al(&m_clientListLocker);
  for (ClientListIter iter = m_nonAuthClientList.begin();
       iter != m_nonAuthClientList.end(); iter++) {
    (*iter)->disconnect();
  }
}

void RfbClientManager::disconnectAuthClients()
{
  AutoLock al(&m_clientListLocker);
  for (ClientListIter iter = m_clientList.begin();
       iter != m_clientList.end(); iter++) {
    (*iter)->disconnect();
  }
}

void RfbClientManager::onUserSessionLost(const StringStorage *reason)
{
  // Called by the desktop server watcher: never show the viewers what
  // Windows put in place of their session.
  m_log->message(_T("Disconnecting all viewers: %s"), reason->getString());
  disconnectAuthClients();
}

void RfbClientManager::waitUntilAllClientAreBeenDestroyed()
{
  while (true) {
    {
      AutoLock al(&m_clientListLocker);
      if (m_clientList.empty() && m_nonAuthClientList.empty()) {
        break;
      }
    }
    m_listUnderflowingEvent.waitForEvent();
  }
  ZombieKiller::getInstance()->killAllZombies();
}

void RfbClientManager::validateClientList()
{
  Desktop *objectToDestroy = 0;
  {
    AutoLock al(&m_clientListLocker);
    // If clients are in the IN_READY_TO_REMOVE phase, remove them from the
    // non-authorized clients list.
    ClientListIter iter = m_nonAuthClientList.begin();
    while (iter != m_nonAuthClientList.end()) {
      RfbClient *client = *iter;
      ClientState state = client->getClientState();
      if (state == IN_READY_TO_REMOVE) {
        iter = m_nonAuthClientList.erase(iter);
        ZombieKiller::getInstance()->addZombie(client);
      } else {
        iter++;
      }
    }
    // If clients are in the IN_READY_TO_REMOVE phase, remove them from the
    // authorized clients list.
    iter = m_clientList.begin();
    while (iter != m_clientList.end()) {
      RfbClient *client = *iter;
      ClientState state = client->getClientState();
      if (state == IN_READY_TO_REMOVE) {
        iter = m_clientList.erase(iter);
        ZombieKiller::getInstance()->addZombie(client);
      } else {
        iter++;
      }
    }

    revokeEndedShares();

    if (m_clientList.empty() && SessionSelector::reset()) {
      m_log->message(_T("No viewers are connected: the server follows the active ")
                     _T("Windows session again"));
    }

    if (m_desktop != 0 && m_clientList.empty()) {
      objectToDestroy = m_desktop;
      m_desktop = 0;
    }
  }
  if (objectToDestroy != 0) {
    delete objectToDestroy;
    vector<RfbClientManagerEventListener *>::iterator iter;
    for (iter = m_listeners.begin(); iter != m_listeners.end(); iter++) {
      (*iter)->afterLastClientDisconnect();
    }
  }

  AutoLock al(&m_clientListLocker);
  if (m_clientList.empty() && m_nonAuthClientList.empty()) {
    m_listUnderflowingEvent.notify();
  }
}

bool RfbClientManager::checkForBan(const StringStorage *ip)
{
  AutoLock al(&m_banListMutex);

  BanListIter it = m_banList.find(*ip);
  if (it != m_banList.end()) {
    unsigned int count = (*it).second.count;
    DateTime lastTime = (*it).second.banLastTime;
    DateTime now = DateTime::now();
    if (count > 13) count = 13; 
    // about 1 hour max login rate after 14 unsuccessful logins
    // wait about 1 minute after 8 unsuccessful logins
    if ((now-lastTime).getTime() < 500 * (1 << count)) {  
      return true;
    } else {
      return false;
    }
  } else {
    return false;
  }
}

void RfbClientManager::updateIpInBan(const StringStorage *ip, bool success)
{
  AutoLock al(&m_banListMutex);

  BanListIter it = m_banList.find(*ip);
  if (success) {
    if (it != m_banList.end()) {
      // Even if client is already banned!
      m_banList.erase(it);
    }
  } else {
    if (it != m_banList.end()) {
      // Increase ban count
      (*it).second.count += 1;
      (*it).second.banLastTime = DateTime::now();
    } else {
      // Add new element to ban list with ban count == 0
      BanProp banProp;
      banProp.banLastTime = DateTime::now();
      banProp.count = 0;
      m_banList[*ip] = banProp;
    }
  }
}

StringStorage RfbClientManager::getBanListString()
{
  StringStorage str;
  for (BanListIter it = m_banList.begin(); it != m_banList.end(); it++) {
    StringStorage ip = (*it).first;
    StringStorage s;
    unsigned int count = (*it).second.count;
    DateTime lastTime = (*it).second.banLastTime;
    StringStorage time;
    lastTime.toString(&time);
    s.format(_T("IP: %s, count: %d, last time: %s\n"), ip.getString(), count, time.getString());
    str.appendString(s.getString());
  }
  return str;
}

void RfbClientManager::addNewConnection(SocketIPv4 *socket,
                                        ViewPortState *constViewPort,
                                        bool viewOnly, bool isOutgoing)
{
  AutoLock al(&m_clientListLocker);

  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  int timeout = 1000 * config->getIdleTimeout();

  m_log->info(_T("Set socket idle timeout, %d ms"), timeout);

  try { 
    socket->setSocketOptions(SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    socket->setSocketOptions(SOL_SOCKET, SO_SNDTIMEO, (char*)&timeout, sizeof(timeout));
  } catch ( SocketException ){
    m_log->error(_T("Can't set socket timeout, error: %d"), WSAGetLastError());
  }

  _ASSERT(constViewPort != 0);

  m_log->info(_T("Client #%d connected"), m_nextClientId);
  m_log->debug(_T("new client, process memory usage: %d "), MemUsage::getCurrentMemUsage());

  m_nonAuthClientList.push_back(new RfbClient(m_newConnectionEvents,
                                              socket, this, this, viewOnly,
                                              isOutgoing,
                                              m_nextClientId,
                                              constViewPort,
                                              &m_dynViewPort,
                                              timeout,
                                              m_log));
  m_nextClientId++;
}

void RfbClientManager::addNewWebConnection(SocketIPv4 *socket, Channel *webTransport,
                                           ViewPortState *constViewPort, bool viewOnly,
                                           const TCHAR *userName)
{
  AutoLock al(&m_clientListLocker);

  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  int timeout = 1000 * config->getIdleTimeout();

  _ASSERT(constViewPort != 0);

  m_log->message(_T("Web client #%d connected"), m_nextClientId);

  m_nonAuthClientList.push_back(new RfbClient(m_newConnectionEvents,
                                              socket, this, this, viewOnly,
                                              false,
                                              m_nextClientId,
                                              constViewPort,
                                              &m_dynViewPort,
                                              timeout,
                                              m_log,
                                              webTransport,
                                              userName));
  m_nextClientId++;
}

unsigned int RfbClientManager::addNewProxyConnection(SocketIPv4 *socket, Channel *transport,
                                                     ViewPortState *constViewPort, bool viewOnly,
                                                     const TCHAR *userName,
                                                     const ProxySessionPolicy *policy)
{
  AutoLock al(&m_clientListLocker);

  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  int timeout = 1000 * config->getIdleTimeout();
  unsigned int id = m_nextClientId++;

  m_log->message(_T("Share Proxy client #%d connected (%s)"), id, policy->label.getString());

  m_nonAuthClientList.push_back(new RfbClient(m_newConnectionEvents,
                                              socket, this, this, viewOnly,
                                              false,
                                              id,
                                              constViewPort,
                                              &m_dynViewPort,
                                              timeout,
                                              m_log,
                                              transport,
                                              userName,
                                              -1,
                                              policy));
  return id;
}

bool RfbClientManager::isClientConnected(unsigned int id)
{
  AutoLock al(&m_clientListLocker);
  for (ClientListIter iter = m_nonAuthClientList.begin(); iter != m_nonAuthClientList.end(); iter++) {
    if ((*iter)->getId() == id) return true;
  }
  for (ClientListIter iter = m_clientList.begin(); iter != m_clientList.end(); iter++) {
    if ((*iter)->getId() == id) return true;
  }
  return false;
}

void RfbClientManager::checkGroupMembership()
{
  struct Viewer {
    unsigned int id;
    std::vector<BYTE> sid;
    bool viewOnly;
    StringStorage name;
  };
  std::vector<Viewer> viewers;
  {
    AutoLock al(&m_clientListLocker);
    for (ClientListIter it = m_clientList.begin(); it != m_clientList.end(); it++) {
      RfbClient *c = *it;
      if (c->getClientState() >= IN_PENDING_TO_REMOVE || c->getUserSid().empty()) {
        continue;
      }
      Viewer v;
      v.id = c->getId();
      v.sid = c->getUserSid();
      v.viewOnly = c->isViewOnly();
      c->getUserName(&v.name);
      viewers.push_back(v);
    }
  }
  int disconnected = 0;
  int madeViewOnly = 0;
  int unknown = 0;
  // Outside the lock: a domain controller may be slow to answer.
  for (size_t i = 0; i < viewers.size(); i++) {
    StringStorage reason;
    WindowsAccess::AccountCheck result = WindowsAccess::checkAccountNow(viewers[i].sid, &reason);
    if (result == WindowsAccess::ACCOUNT_DENIED) {
      m_log->message(_T("Group membership check: viewer #%u (%s) disconnected: %s"),
                     viewers[i].id, viewers[i].name.getString(), reason.getString());
      disconnectClient(viewers[i].id);
      disconnected++;
    } else if (result == WindowsAccess::ACCOUNT_VIEW_ONLY && !viewers[i].viewOnly) {
      m_log->message(_T("Group membership check: viewer #%u (%s) is view-only now: %s"),
                     viewers[i].id, viewers[i].name.getString(), reason.getString());
      setClientViewOnly(viewers[i].id, true);
      madeViewOnly++;
    } else if (result == WindowsAccess::ACCOUNT_UNKNOWN) {
      unknown++;
    }
  }
  if (!viewers.empty()) {
    m_log->message(_T("Group membership check of %u connected account(s): %d disconnected, ")
                   _T("%d made view-only, %d could not be checked (kept)"),
                   (unsigned int)viewers.size(), disconnected, madeViewOnly, unknown);
  }
}

bool RfbClientManager::setClientViewOnly(unsigned int id, bool viewOnly)
{
  AutoLock al(&m_clientListLocker);
  for (ClientListIter iter = m_clientList.begin(); iter != m_clientList.end(); iter++) {
    if ((*iter)->getId() == id) {
      (*iter)->setViewOnlyFlag(viewOnly);
      return true;
    }
  }
  return false;
}

void RfbClientManager::setWebPort(unsigned short port)
{
  AutoLock al(&m_clientListLocker);
  m_webPort = port;
}

UINT8 RfbClientManager::onShareRequest(RfbClient *client, bool start,
                                       unsigned short *webPort, StringStorage *text)
{
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  AutoLock al(&m_clientListLocker);
  unsigned int id = client->getId();
  *webPort = m_webPort;

  if (!start) {
    stopSharing(id);
    return SessionShareDefs::SHARE_STOPPED;
  }
  if (!config->isSessionSharingAllowed()) {
    text->setString(_T("Session sharing is turned off on this server."));
    return SessionShareDefs::SHARE_FAILED;
  }
  if (m_webPort == 0) {
    text->setString(_T("Web access is not running on this server, so the session ")
                    _T("cannot be watched in a browser."));
    return SessionShareDefs::SHARE_FAILED;
  }

  revokeEndedShares();
  size_t unused = 0;
  for (std::map<std::string, ShareLink>::iterator it = m_shareLinks.begin();
       it != m_shareLinks.end(); ++it) {
    if (it->second.sessionId == id) {
      unused++;
    }
  }
  if (unused >= MAX_UNUSED_LINKS) {
    text->format(_T("This session already has %u unused links. Stop sharing to revoke them, ")
                 _T("or wait until they are used or expire."), (unsigned int)unused);
    return SessionShareDefs::SHARE_FAILED;
  }

  // A new link every time: single-use, so each person gets their own and
  // the log shows which link let whom in.
  UINT8 random[32];
  PasswordRecord::generateRandom(random, sizeof(random));
  static const char HEX[] = "0123456789abcdef";
  std::string token;
  for (size_t i = 0; i < sizeof(random); i++) {
    token += HEX[random[i] >> 4];
    token += HEX[random[i] & 0xF];
  }
  SecureZeroMemory(random, sizeof(random));
  ShareLink link;
  link.sessionId = id;
  link.number = m_nextShareNumber++;
  link.createdTicks = GetTickCount();
  client->getUserName(&link.sharer);
  m_shareLinks[token] = link;

  UINT32 expiry = config->getShareLinkExpiryMinutes();
  StringStorage expiryText;
  if (expiry > 0) {
    expiryText.format(_T("expires in %u minute%s if unused"), (unsigned int)expiry,
                      expiry == 1 ? _T("") : _T("s"));
  } else {
    expiryText.setString(_T("no time limit while unused"));
  }
  m_log->message(_T("Share link #%u for session #%u of %s created: single use, %s, ")
                 _T("%s; at most %u shared viewer(s)"),
                 link.number, id, link.sharer.getString(), expiryText.getString(),
                 config->isShareLinkEndingWithSession() ? _T("ends with the session")
                                                         : _T("outlives the session"),
                 (unsigned int)config->getShareMaxViewers());
  AnsiStringStorage ansiToken(token.c_str());
  ansiToken.toStringStorage(text);
  return SessionShareDefs::SHARE_STARTED;
}

int RfbClientManager::countSharedViewers(unsigned int sessionId)
{
  int viewers = 0;
  ClientList *lists[] = { &m_nonAuthClientList, &m_clientList };
  for (size_t i = 0; i < sizeof(lists) / sizeof(lists[0]); i++) {
    for (ClientListIter iter = lists[i]->begin(); iter != lists[i]->end(); iter++) {
      if ((*iter)->getSharedSessionId() == (int)sessionId &&
          (*iter)->getClientState() < IN_PENDING_TO_REMOVE) {
        viewers++;
      }
    }
  }
  return viewers;
}

bool RfbClientManager::isSessionConnected(unsigned int sessionId)
{
  for (ClientListIter iter = m_clientList.begin(); iter != m_clientList.end(); iter++) {
    if ((*iter)->getId() == sessionId && (*iter)->getClientState() < IN_PENDING_TO_REMOVE) {
      return true;
    }
  }
  return false;
}

void RfbClientManager::stopSharing(unsigned int sessionId)
{
  int links = 0;
  for (std::map<std::string, ShareLink>::iterator it = m_shareLinks.begin();
       it != m_shareLinks.end();) {
    if (it->second.sessionId == sessionId) {
      it = m_shareLinks.erase(it);
      links++;
    } else {
      ++it;
    }
  }
  int viewers = 0;
  ClientList *lists[] = { &m_nonAuthClientList, &m_clientList };
  for (size_t i = 0; i < sizeof(lists) / sizeof(lists[0]); i++) {
    for (ClientListIter iter = lists[i]->begin(); iter != lists[i]->end(); iter++) {
      if ((*iter)->getSharedSessionId() == (int)sessionId &&
          (*iter)->getClientState() < IN_PENDING_TO_REMOVE) {
        (*iter)->disconnect();
        viewers++;
      }
    }
  }
  if (links > 0 || viewers > 0) {
    m_log->message(_T("Sharing of session #%u has stopped: %d unused link(s) revoked, ")
                   _T("shared views closed: %d"), sessionId, links, viewers);
  }
}

void RfbClientManager::revokeEndedShares()
{
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  bool endsWithSession = config->isShareLinkEndingWithSession();
  DWORD expiryMs = config->getShareLinkExpiryMinutes() * 60 * 1000;
  DWORD now = GetTickCount();

  // Unused links: expired, or their session has ended.
  std::vector<unsigned int> endedSessions;
  for (std::map<std::string, ShareLink>::iterator it = m_shareLinks.begin();
       it != m_shareLinks.end();) {
    const ShareLink &link = it->second;
    bool connected = isSessionConnected(link.sessionId);
    if (!connected && endsWithSession) {
      endedSessions.push_back(link.sessionId);
      ++it;
      continue;
    }
    // An unused link of a session that has ended goes too when it has no
    // time limit of its own.
    if ((expiryMs > 0 && now - link.createdTicks >= expiryMs) || (!connected && expiryMs == 0)) {
      m_log->message(_T("Share link #%u of session #%u expired unused"), link.number,
                     link.sessionId);
      it = m_shareLinks.erase(it);
    } else {
      ++it;
    }
  }

  // "Expires when the primary user session ends": the shared views of a
  // session that has ended close too.
  if (endsWithSession) {
    ClientList *lists[] = { &m_nonAuthClientList, &m_clientList };
    for (size_t i = 0; i < sizeof(lists) / sizeof(lists[0]); i++) {
      for (ClientListIter iter = lists[i]->begin(); iter != lists[i]->end(); iter++) {
        int shared = (*iter)->getSharedSessionId();
        if (shared >= 0 && (*iter)->getClientState() < IN_PENDING_TO_REMOVE &&
            !isSessionConnected((unsigned int)shared)) {
          endedSessions.push_back((unsigned int)shared);
        }
      }
    }
  }
  std::sort(endedSessions.begin(), endedSessions.end());
  endedSessions.erase(std::unique(endedSessions.begin(), endedSessions.end()), endedSessions.end());
  for (size_t i = 0; i < endedSessions.size(); i++) {
    stopSharing(endedSessions[i]);
  }
}

bool RfbClientManager::findSharedSession(const std::string &token, unsigned int *sessionId,
                                         std::string *why)
{
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  if (!config->isSessionSharingAllowed()) {
    if (why != 0) *why = "Session sharing is turned off on this server.";
    return false;
  }
  AutoLock al(&m_clientListLocker);
  revokeEndedShares();
  std::map<std::string, ShareLink>::iterator it = m_shareLinks.find(token);
  if (it == m_shareLinks.end()) {
    if (why != 0) {
      *why = "This link has already been used, has expired, or its session has ended. "
             "Each share link works once: ask for a new one.";
    }
    return false;
  }
  if (countSharedViewers(it->second.sessionId) >= (int)config->getShareMaxViewers()) {
    if (why != 0) {
      *why = "This session already has as many viewers as the server allows. "
             "Try again when one of them has left.";
    }
    return false;
  }
  *sessionId = it->second.sessionId;
  return true;
}

bool RfbClientManager::addNewSharedViewConnection(SocketIPv4 *socket, Channel *webTransport,
                                                  ViewPortState *constViewPort,
                                                  const std::string &token)
{
  unsigned int sessionId;
  // Checked again under the lock: the session may have ended meanwhile.
  AutoLock al(&m_clientListLocker);
  std::string why;
  if (!findSharedSession(token, &sessionId, &why)) {
    StringStorage reason;
    AnsiStringStorage(why.c_str()).toStringStorage(&reason);
    m_log->message(_T("Shared view refused: %s"), reason.getString());
    return false;
  }
  // Single use: the link stops working now.
  ShareLink link = m_shareLinks[token];
  m_shareLinks.erase(token);

  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  int timeout = 1000 * config->getIdleTimeout();

  StringStorage userName;
  userName.format(_T("(share link #%u of session #%u)"), link.number, sessionId);
  m_log->message(_T("Web client #%d connected with share link #%u of session #%u ")
                 _T("(created by %s); the link is now used up"),
                 m_nextClientId, link.number, sessionId, link.sharer.getString());

  m_nonAuthClientList.push_back(new RfbClient(m_newConnectionEvents,
                                              socket, this, this, true,
                                              false,
                                              m_nextClientId,
                                              constViewPort,
                                              &m_dynViewPort,
                                              timeout,
                                              m_log,
                                              webTransport,
                                              userName.getString(),
                                              (int)sessionId));
  m_nextClientId++;
  return true;
}

void RfbClientManager::onWebLogonResult(const StringStorage *ip, bool success)
{
  updateIpInBan(ip, success);
  if (!success) {
    m_newConnectionEvents->onAuthFailed(ip);
  }
}

void RfbClientManager::getClientsInfo(RfbClientInfoList *list)
{
  AutoLock al(&m_clientListLocker);

  for (ClientListIter it = m_clientList.begin(); it != m_clientList.end(); it++) {
    RfbClient *each = *it;
    if (each->getClientState() == IN_NORMAL_PHASE) {
      StringStorage peerHost;

      each->getPeerHost(&peerHost);

      RfbClientInfo info(each->getId(), peerHost.getString());
      each->getUserName(&info.m_userName);
      each->getComputerName(&info.m_computerName);
      each->getStartTime(&info.m_startTime);
      info.m_viewOnly = each->isViewOnly();
      list->push_back(info);
    }
  }
}

bool RfbClientManager::disconnectClient(UINT32 id)
{
  AutoLock al(&m_clientListLocker);
  for (ClientListIter it = m_clientList.begin(); it != m_clientList.end(); it++) {
    if ((*it)->getId() == id) {
      (*it)->disconnect();
      return true;
    }
  }
  return false;
}

void RfbClientManager::setDynViewPort(const ViewPortState *dynViewPort)
{
  AutoLock al(&m_clientListLocker);
  m_dynViewPort = *dynViewPort;

  // Assign the dynViewPort value for all already run clients too.
  for (ClientListIter iter = m_clientList.begin();
       iter != m_clientList.end(); iter++) {
    (*iter)->changeDynViewPort(dynViewPort);
  }
  for (ClientListIter iter = m_nonAuthClientList.begin();
       iter != m_nonAuthClientList.end(); iter++) {
    (*iter)->changeDynViewPort(dynViewPort);
  }
}
