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

#ifndef __RFBCLIENTMANAGER_H__
#define __RFBCLIENTMANAGER_H__

#include "util/ListenerContainer.h"
#include "rfb-sconn/RfbClient.h"
#include "thread/AutoLock.h"
#include "thread/Thread.h"
#include "thread/LocalMutex.h"
#include "win-system/SessionSelector.h"
#include "win-system/WindowsEvent.h"
#include "desktop/Desktop.h"
#include "desktop/DesktopFactory.h"
#include "log-writer/LogWriter.h"

// Listener interfaces
#include "RfbClientManager.h"
#include "RfbClientManagerEventListener.h"
#include "rfb-sconn/ClientTerminationListener.h"
#include "desktop/ClipboardListener.h"
#include "desktop/AbnormDeskTermListener.h"
#include "desktop/UpdateSendingListener.h"
#include "rfb-sconn/ClientAuthListener.h"
#include "tvncontrol-app/RfbClientInfo.h"
#include "NewConnectionEvents.h"

#include <map>
#include <string>

typedef std::list<RfbClient *> ClientList;
typedef std::list<RfbClient *>::iterator ClientListIter;

struct BanProp
{
  unsigned int count;
  DateTime banLastTime;
};
typedef std::map<StringStorage, BanProp> BanList;
typedef BanList::iterator BanListIter;

//
// FIXME: RfbClientManager don't care about configuration changes when
// application is running. Is this fixme deprecated?
//
// FIXME: No documentation for problem which this class solves.
class RfbClientManager: public ClientTerminationListener,
                        public ClipboardListener,
                        public UpdateSendingListener,
                        public UserSessionListener,
                        public ClientAuthListener,
                        public AbnormDeskTermListener,
                        public ListenerContainer<RfbClientManagerEventListener *>
{
public:
  // FIXME: parameter is not used.
  RfbClientManager(const TCHAR *serverName,
                   NewConnectionEvents *newConnectionEvents,
                   LogWriter *log,
                   DesktopFactory *desktopFactory);
  virtual ~RfbClientManager();

  // Adds rfb clients info to specified rfb client info list.
  // FIXME: This method needed only for control server.
  void getClientsInfo(RfbClientInfoList *list);

  // Disconnects all connected clients.
  virtual void disconnectAllClients();
  virtual void disconnectNonAuthClients();
  virtual void disconnectAuthClients();

  // The viewers' own Windows session has gone (user-session mode).
  virtual void onUserSessionLost(const StringStorage *reason);

  // Sets a view port value to all client that already run and
  // will be run.
  void setDynViewPort(const ViewPortState *dynViewPort);

  // FIXME: Place comment for this method here.
  void addNewConnection(SocketIPv4 *socket, ViewPortState *constViewPort,
                        bool viewOnly, bool isOutgoing);

  // Starts a session for a browser that has logged on through the web page.
  // Takes ownership of the socket and of webTransport, the WebSocket over
  // HTTPS on that socket.
  void addNewWebConnection(SocketIPv4 *socket, Channel *webTransport,
                           ViewPortState *constViewPort, bool viewOnly,
                           const TCHAR *userName);

  // Starts a session brokered by a Share Proxy. Takes ownership of the
  // socket and of transport (TLS to the proxy on that socket). Returns the
  // client ID.
  unsigned int addNewProxyConnection(SocketIPv4 *socket, Channel *transport,
                                     ViewPortState *constViewPort, bool viewOnly,
                                     const TCHAR *userName,
                                     const ProxySessionPolicy *policy);
  // True while the client with this ID is connected.
  bool isClientConnected(unsigned int id);
  // Makes a connected client view-only (or not); false if there is none.
  bool setClientViewOnly(unsigned int id, bool viewOnly);

  // "Share session" links. The web server reports its HTTPS port while it
  // runs (0 when it stops); links work only then.
  void setWebPort(unsigned short port);
  // True if the token is an unused link that still works (not expired, its
  // session still connected unless links outlive it, and fewer viewers than
  // ShareMaxViewers). Otherwise sets *why, if given.
  bool findSharedSession(const std::string &token, unsigned int *sessionId,
                         std::string *why = 0);
  // Starts a view-only session for a browser that opened a shared link and
  // uses the link up (each link works once). Takes ownership of the socket
  // and webTransport only when it returns true; false if the link no longer
  // works.
  bool addNewSharedViewConnection(SocketIPv4 *socket, Channel *webTransport,
                                  ViewPortState *constViewPort,
                                  const std::string &token);

  // Disconnects the viewer with this ID; false if there is none.
  bool disconnectClient(UINT32 id);

  // Checks every connected viewer's Windows account against the access
  // groups as Windows reports them now (GroupMembershipCheckHours, 4 by
  // default): removed, disabled or deleted accounts are disconnected, those
  // now only in the view-only group become view-only. Runs on its own
  // thread; also expires unused share links on time.
  void checkGroupMembership();

  // Lockout after failed logons, shared by viewers and the web page.
  bool isAddressBanned(const StringStorage *ip) { return checkForBan(ip); }
  void onWebLogonResult(const StringStorage *ip, bool success);

  // returns list of bans.
  BanList getBanList() { AutoLock al(&m_banListMutex); return m_banList; };
  StringStorage getBanListString();

protected:
  // Listen functions
  virtual void onClientTerminate();
  virtual Desktop *onClientAuth(RfbClient *client);
  virtual bool onCheckForBan(RfbClient *client);
  // This function only adds the client to the ban list.
  virtual void onAuthFailed(RfbClient *client);
  virtual void onCheckAccessControl(RfbClient *client) throw(AuthException);
  virtual UINT8 onShareRequest(RfbClient *client, bool start, unsigned short *webPort,
                               StringStorage *text);
  virtual void onClipboardUpdate(const StringStorage *newClipboard);
  virtual void onSendUpdate(const UpdateContainer *updateContainer,
                            const CursorShape *cursorShape);
  virtual bool isReadyToSend();
  // If an error occured RfbClientManager closes all current connections
  // (authorized and not authorized) that bring to closing the belonged desktop
  // object.
  virtual void onAbnormalDesktopTerminate();

  void waitUntilAllClientAreBeenDestroyed();

private:
  void validateClientList();

  // Removes the links of sessions that have ended and disconnects their
  // shared views. Call with m_clientListLocker held.
  void revokeEndedShares();
  void stopSharing(unsigned int sessionId);

  // Checks the ip to ban.
  // Returns true if client is banned.
  bool checkForBan(const StringStorage *ip);
  // If the success param is true the belonged ip entry will be removed
  // from the ban list. Else the ip will be added to the ban or will be
  // increased it count.
  void updateIpInBan(const StringStorage *ip, bool success);

  ClientList m_nonAuthClientList;
  ClientList m_clientList;
  LocalMutex m_clientListLocker;
  // m_dynViewPort is a client view port that can be changed during a
  // client work. Now, the dynViewPort has the same value for all clients.
  // By this field initilizes new clients.
  // Acces to the viewport must be covered by the m_clientListLocker mutex.
  ViewPortState m_dynViewPort;

  BanList m_banList;
  WindowsEvent m_banTimer;
  LocalMutex m_banListMutex;

  WindowsEvent m_listUnderflowingEvent;

  // Creating and destroying this object must be with the locked
  // m_clientListLocker
  Desktop *m_desktop;
  DesktopFactory *m_desktopFactory;

  // Inforamtion
  unsigned int m_nextClientId;

  NewConnectionEvents *m_newConnectionEvents;

  // Unused "Share session" links: token -> link, under m_clientListLocker.
  // Each one is single-use and belongs to one session; a session can have
  // several, one per person it is given to.
  struct ShareLink {
    unsigned int sessionId;
    unsigned int number;       // shown in the log, to tell links apart
    DWORD createdTicks;
    StringStorage sharer;
  };
  std::map<std::string, ShareLink> m_shareLinks;
  unsigned int m_nextShareNumber;
  // At most this many unused links per session.
  static const size_t MAX_UNUSED_LINKS = 20;
  int countSharedViewers(unsigned int sessionId);
  bool isSessionConnected(unsigned int sessionId);
  unsigned short m_webPort;

  LogWriter *m_log;

  // The thread that runs checkGroupMembership() (defined in the .cpp).
  class MembershipThread;
  MembershipThread *m_membershipThread;
};

#endif // __RFBCLIENTMANAGER_H__
