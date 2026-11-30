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

#include "RfbClient.h"
#include "thread/AutoLock.h"
#include "RfbCodeRegistrator.h"
#include "ft-server-lib/FileTransferRequestHandler.h"
#include "EchoExtensionRequestHandler.h"
#include "network/socket/SocketStream.h"
#include "network/TlsChannel.h"
#include "RfbInitializer.h"
#include "ClientAuthListener.h"
#include "server-config-lib/Configurator.h"
#include "io-lib/BufferedInputStream.h"
#include "util/MemUsage.h"
#include "util/AnsiStringStorage.h"
#include "util/Utf8StringStorage.h"
#include "rfb/MsgDefs.h"
#include "rfb/VendorDefs.h"
#include "win-system/SessionSelector.h"
#include "WindowsAccess.h"
#include "network/SavedCredentials.h"
#include "network/TlsCertificate.h"

#include <ws2tcpip.h>
#include <algorithm>
#include <objbase.h>


#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "ole32.lib")

RfbClient::RfbClient(NewConnectionEvents *newConnectionEvents,
                     SocketIPv4 *socket,
                     ClientTerminationListener *extTermListener,
                     ClientAuthListener *extAuthListener, bool viewOnly,
                     bool isOutgoing, unsigned int id,
                     const ViewPortState *constViewPort,
                     const ViewPortState *dynViewPort,
                     int idleTimeout,
                     LogWriter *log,
                     Channel *webTransport,
                     const TCHAR *webUserName,
                     int sharedSessionId,
                     const ProxySessionPolicy *proxyPolicy)
: m_socket(socket), // now we own the socket
  m_webTransport(webTransport),
  m_sharedSessionId(sharedSessionId),
  m_isProxied(proxyPolicy != 0),
  m_proxyPolicy(proxyPolicy != 0 ? *proxyPolicy : ProxySessionPolicy()),
  m_output(0),
  m_userName(webUserName != 0 ? webUserName : _T("")),
  m_startTicks(0),
  m_userToken(NULL),
  m_recorder(0),
  m_audioSender(0),
  m_newConnectionEvents(newConnectionEvents),
  m_viewOnly(viewOnly),
  m_isOutgoing(isOutgoing),
  m_shared(false),
  m_viewOnlyAuth(true),
  m_clientState(IN_NONAUTH),
  m_isMarkedOk(false),
  m_extTermListener(extTermListener),
  m_extAuthListener(extAuthListener),
  m_updateSender(0),
  m_clipboardExchange(0),
  m_clientInputHandler(0),
  m_id(id),
  m_desktop(0),
  m_constViewPort(constViewPort, log),
  m_dynamicViewPort(dynViewPort, log),
  m_idleTimer(idleTimeout), m_idleTimeout(idleTimeout),
  m_log(log)
{
  resume();
}

RfbClient::~RfbClient()
{
  terminate();
  wait();
  delete m_webTransport;
  delete m_socket;
  if (m_userToken != NULL) {
    CloseHandle(m_userToken);
  }
}

bool RfbClient::needsOwnSession() const
{
  return !m_isOutgoing && m_sharedSessionId < 0 && (!m_isProxied || !m_proxyPolicy.userSid.empty());
}

void RfbClient::disconnect()
{
  StringStorage peerStr;
  getPeerHost(&peerStr);
  // Shutdown and close socket.
  try { m_socket->shutdown(SD_BOTH); } catch (...) { }
  try { m_socket->close(); } catch (...) { }
  m_log->message(_T("Connection from %s has been closed for client #%d"), peerStr.getString(), m_id);
}

unsigned int RfbClient::getId() const
{
  return m_id;
}

bool RfbClient::isOutgoing() const
{
  return m_isOutgoing;
}

void RfbClient::recordSessionStart(const StringStorage *userName,
                                   const StringStorage *peerHost,
                                   const StringStorage *remoteUser,
                                   const StringStorage *remoteComputer)
{
  // The computer name is the one the viewer reported, else reverse DNS (in
  // this client's own thread, so a slow lookup delays nobody else).
  StringStorage computerName(_T("(unknown)"));
  StringStorage remoteUserName(remoteUser->isEmpty() ? _T("(not reported)") : remoteUser->getString());
  SocketAddressIPv4 addr;
  if (!remoteComputer->isEmpty()) {
    computerName = *remoteComputer;
  } else if (m_socket->getPeerAddr(&addr)) {
    struct sockaddr_in sin = addr.getSockAddr();
    char host[NI_MAXHOST];
    if (getnameinfo((struct sockaddr *)&sin, sizeof(sin), host, sizeof(host), NULL, 0,
                    NI_NAMEREQD) == 0) {
      AnsiStringStorage ansiHost(host);
      ansiHost.toStringStorage(&computerName);
    }
  }

  GUID guid;
  StringStorage sessionId;
  if (CoCreateGuid(&guid) == S_OK) {
    sessionId.format(_T("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}"),
                     guid.Data1, guid.Data2, guid.Data3, guid.Data4[0], guid.Data4[1],
                     guid.Data4[2], guid.Data4[3], guid.Data4[4], guid.Data4[5],
                     guid.Data4[6], guid.Data4[7]);
  }

  SYSTEMTIME now;
  GetLocalTime(&now);
  StringStorage startTime;
  startTime.format(_T("%04u-%02u-%02u %02u:%02u:%02u"), now.wYear, now.wMonth, now.wDay,
                   now.wHour, now.wMinute, now.wSecond);

  {
    AutoLock al(&m_detailsMutex);
    m_userName = *userName;
    m_remoteUser = remoteUserName;
    m_computerName = computerName;
    m_sessionId = sessionId;
    m_startTime = startTime;
    m_startTicks = GetTickCount();
    if (m_startTicks == 0) {
      m_startTicks = 1;
    }
  }
  m_log->message(_T("Viewer connected: user %s, remote user %s, computer %s, IP address %s, ")
                 _T("session #%u %s, started %s, %s%s"),
                 userName->getString(), remoteUserName.getString(), computerName.getString(),
                 peerHost->getString(),
                 m_id, sessionId.getString(), startTime.getString(),
                 m_viewOnly ? _T("view-only") : _T("full control"),
                 m_sharedSessionId >= 0 ? _T(", web browser with a shared link") :
                 m_webTransport != 0 ? _T(", web browser") : _T(""));
}

void RfbClient::startRecording(const RfbInitializer *initializer)
{
  SessionRecorder::Details details;
  {
    AutoLock al(&m_detailsMutex);
    details.sessionId = m_sessionId;
    details.userName = m_userName;
    details.remoteUser = m_remoteUser;
    details.computerName = m_computerName;
  }
  details.sessionId.removeChars(_T("{}"), 2);
  getPeerHost(&details.ipAddress);
  if (m_webTransport != 0) {
    details.clientCertificate.setString(_T("none (web browser over HTTPS)"));
  } else if (!initializer->getViewerCertificate().isEmpty()) {
    details.clientCertificate.format(_T("thumbprint %s"),
                                     initializer->getViewerCertificate().getString());
  } else {
    details.clientCertificate.setString(_T("none (connection not encrypted)"));
  }
  details.connection.format(_T("%s, %s"),
                            m_webTransport != 0 ? _T("web browser") : _T("VNC viewer"),
                            m_viewOnly ? _T("view-only") : _T("full control"));
  m_recorder = new SessionRecorder(m_desktop, &details, m_log);
}

void RfbClient::getUserName(StringStorage *name)
{
  AutoLock al(&m_detailsMutex);
  *name = m_userName;
}

void RfbClient::getComputerName(StringStorage *name)
{
  AutoLock al(&m_detailsMutex);
  *name = m_computerName;
}

void RfbClient::getSessionId(StringStorage *id)
{
  AutoLock al(&m_detailsMutex);
  *id = m_sessionId;
}

void RfbClient::getStartTime(StringStorage *time)
{
  AutoLock al(&m_detailsMutex);
  *time = m_startTime;
}

void RfbClient::getPeerHost(StringStorage *host)
{
  SocketAddressIPv4 addr;

  if (m_socket->getPeerAddr(&addr)) {
    addr.toString(host);
  } else {
    // FIXME: This may occur if the close() function has been called.
    _ASSERT(FALSE);

    host->setString(_T("unknown"));
  }
}

void RfbClient::getLocalIpAddress(StringStorage *address)
{
  SocketAddressIPv4 addr;

  if (m_socket->getLocalAddr(&addr)) {
    addr.toString(address);
  } else {
    // FIXME: This may occur if the close() function has been called.
    _ASSERT(FALSE);

    address->setString(_T("unknown"));
  }
}

void RfbClient::getSocketAddr(SocketAddressIPv4 *addr) const
{
  m_socket->getPeerAddr(addr);
}

void RfbClient::setClientState(ClientState newState)
{
  AutoLock al(&m_clientStateMut);
  if (newState > m_clientState) {
    m_clientState = newState;
  }
}

ClientState RfbClient::getClientState()
{
  AutoLock al(&m_clientStateMut);
  return m_clientState;
}

void RfbClient::setViewOnlyFlag(bool value)
{
  if (getClientState() < IN_NORMAL_PHASE) {
    throw Exception(_T("Irrelevant call to RfbClient::setViewOnlyFlag()"));
  }
  m_viewOnly = value || m_viewOnlyAuth;
  m_clientInputHandler->setViewOnlyFlag(m_viewOnly);
}

void RfbClient::changeDynViewPort(const ViewPortState *dynViewPort)
{
  AutoLock al(&m_viewPortMutex);
  m_dynamicViewPort.changeState(dynViewPort);
}

void RfbClient::notifyAbStateChanging(ClientState state)
{
  setClientState(state);
  m_extTermListener->onClientTerminate();
}

void RfbClient::onTerminate()
{
  disconnect();
}

void RfbClient::execute()
{
  // Initialized by default message that will be logged on normal way
  // of disconnection.
  StringStorage peerStr;
  getPeerHost(&peerStr);
  StringStorage sysLogMessage;
  sysLogMessage.format(_T("The client %s has disconnected"),
                       peerStr.getString());

  ServerConfig *config = Configurator::getInstance()->getServerConfig();

  SocketStream sockStream(m_socket);
  // Plain until the viewer picks the TLS tunnel, encrypted from then on.
  // Web sessions run inside their WebSocket and never start it.
  Channel *transport = m_webTransport != 0 ? m_webTransport : (Channel *)&sockStream;
  TlsChannel secureStream(transport);

  RfbOutputGate output(&secureStream);
  BufferedInputStream bufInput(&secureStream);
  RfbInputGate input(&bufInput);

  FileTransferRequestHandler *fileTransfer = 0;
  EchoExtensionRequestHandler *echoExtension = 0;

  bool isWebSession = m_webTransport != 0;
  RfbInitializer rfbInitializer(&secureStream, m_extAuthListener, this,
                                !m_isOutgoing && !isWebSession, m_log,
                                isWebSession);

  try {
    // First initialization phase
    try {
      m_log->info(_T("Entering RFB initialization phase 1"));
      rfbInitializer.authPhase();
      setClientState(IN_AUTH);
      m_log->debug(_T("RFB initialization phase 1 completed"));

      m_shared = rfbInitializer.getSharedFlag();
      m_log->debug(_T("Shared flag = %d"), (int)m_shared);
      m_viewOnlyAuth = rfbInitializer.getViewOnlyAuth();
      m_log->debug(_T("Initial view-only state = %d"), (int)m_viewOnly);
      m_log->debug(_T("Authenticated with view-only password = %d"), (int)m_viewOnlyAuth);
      m_viewOnly = m_viewOnly || m_viewOnlyAuth || config->isViewOnlyForced();

      // The Windows account that logged on: from the logon token, or, for
      // web sessions, from the account name of their web logon.
      m_userToken = rfbInitializer.takeUserToken();
      if (m_userToken != NULL) {
        WindowsAccess::getUserSid(m_userToken, &m_userSid);
      } else if (m_isProxied) {
        // The Share Proxy connector logged the account on.
        m_userSid = m_proxyPolicy.userSid;
      } else if (!m_userName.isEmpty() && !m_isProxied && m_sharedSessionId < 0) {
        WindowsAccess::lookupAccountSid(m_userName.getString(), &m_userSid);
      }

      // Web sessions bring the user of their web logon.
      StringStorage userName(m_userName);
      if (userName.isEmpty()) {
        userName = rfbInitializer.getAuthenticatedUser();
      }
      recordSessionStart(&userName, &peerStr, &rfbInitializer.getViewerUser(),
                         &rfbInitializer.getViewerComputer());

      // Let RfbClientManager handle new authenticated connection.
      m_desktop = m_extAuthListener->onClientAuth(this);
      // Shared views show what their session's own recording already has.
      if (config->isRecordingEnabled() && m_sharedSessionId < 0) {
        startRecording(&rfbInitializer);
      }

      m_log->info(_T("View only = %d"), (int)m_viewOnly);
    } catch (Exception &e) {
      m_log->error(_T("Error during RFB initialization: %s"), e.getMessage());
      throw;
    }
    _ASSERT(m_desktop != 0);

    m_constViewPort.initDesktopInterface(m_desktop);
    m_dynamicViewPort.initDesktopInterface(m_desktop);

    RfbDispatcher dispatcher(&input, &m_connClosingEvent);
    m_log->debug(_T("Dispatcher has been created"));
    CapContainer srvToClCaps, clToSrvCaps, encCaps;
    RfbCodeRegistrator codeRegtor(&dispatcher, &srvToClCaps, &clToSrvCaps,
                                  &encCaps);
    // Init modules
    // UpdateSender initialization
    m_updateSender = new UpdateSender(&codeRegtor, m_desktop, this,
                                      &output, m_id, m_desktop, m_log);
    m_log->debug(_T("UpdateSender has been created for client #%d"), m_id);
    PixelFormat pf;
    Dimension fbDim;
    m_desktop->getFrameBufferProperties(&fbDim, &pf);
    Rect viewPort = getViewPortRect(&fbDim);
    m_updateSender->init(&Dimension(&viewPort), &pf);
    m_log->debug(_T("UpdateSender has been initialized"));
    // ClientInputHandler initialization
    m_clientInputHandler = new ClientInputHandler(&codeRegtor, this,
                                                  m_viewOnly);
    m_log->debug(_T("ClientInputHandler has been created"));
    // ClipboardExchange initialization
    m_clipboardExchange = new ClipboardExchange(&codeRegtor, m_desktop, &output,
                                                m_viewOnly, m_log);
    if (m_isProxied) {
      m_clipboardExchange->setDirections(m_proxyPolicy.clipboardToServer,
                                         m_proxyPolicy.clipboardToClient);
    }
    m_log->debug(_T("ClipboardExchange has been created"));

    // FileTransfers initialization
    if (config->isFileTransfersEnabled() &&
        rfbInitializer.getTightEnabledFlag() &&
        (!m_isProxied || m_proxyPolicy.fileTransfer)) {
      fileTransfer = new FileTransferRequestHandler(&codeRegtor, &output, m_desktop, m_log, !m_viewOnly);
      StringStorage who;
      getUserName(&who);
      fileTransfer->setOrigin(who.getString(), peerStr.getString(),
                              m_isProxied ? m_proxyPolicy.sessionId.getString() : _T(""));
      m_log->debug(_T("File transfer has been created"));
    } else {
      m_log->info(_T("File transfer is not allowed"));
    }
    // echo extension initialization
    echoExtension = new EchoExtensionRequestHandler(&codeRegtor, &output, m_log);
    m_log->debug(_T("Echo extension handler has been created"));
    // A shared view cannot share again. Share Proxy sessions share through
    // the proxy, which answers these messages itself.
    m_output = &output;
    if (m_sharedSessionId < 0 && !m_isProxied) {
      codeRegtor.addClToSrvCap(ClientMsgDefs::SHARE_SESSION_REQUEST, VendorDefs::WINAUTH,
                               SessionShareDefs::SHARE_REQUEST_SIG);
      codeRegtor.addSrvToClCap(ServerMsgDefs::SHARE_SESSION_REPLY, VendorDefs::WINAUTH,
                               SessionShareDefs::SHARE_REPLY_SIG);
      codeRegtor.regCode(ClientMsgDefs::SHARE_SESSION_REQUEST, this);
    }
    // Windows session switching: direct viewers, and Share Proxy sessions
    // whose grant allows it.
    if (m_sharedSessionId < 0 && (!m_isProxied || m_proxyPolicy.sessionSwitch)) {
      codeRegtor.addClToSrvCap(ClientMsgDefs::LIST_SESSIONS_REQUEST, VendorDefs::WINAUTH,
                               SessionSwitchDefs::LIST_REQUEST_SIG);
      codeRegtor.addClToSrvCap(ClientMsgDefs::SWITCH_SESSION_REQUEST, VendorDefs::WINAUTH,
                               SessionSwitchDefs::SWITCH_REQUEST_SIG);
      codeRegtor.addSrvToClCap(ServerMsgDefs::SESSION_LIST, VendorDefs::WINAUTH,
                               SessionSwitchDefs::LIST_SIG);
      codeRegtor.regCode(ClientMsgDefs::LIST_SESSIONS_REQUEST, this);
      codeRegtor.regCode(ClientMsgDefs::SWITCH_SESSION_REQUEST, this);
    }
    // Audio (off by default): when the server allows it, and for Share Proxy
    // sessions the grant as well. Shared views get none. The viewer still
    // has to turn it on.
    if (config->isAudioEnabled() && m_sharedSessionId < 0 &&
        (!m_isProxied || m_proxyPolicy.audio)) {
      StringStorage who;
      getUserName(&who);
      m_audioSender = new AudioSender(m_desktop, &output, m_log, m_id, who.getString());
      codeRegtor.addClToSrvCap(ClientMsgDefs::AUDIO_REQUEST, VendorDefs::WINAUTH,
                               AudioDefs::REQUEST_SIG);
      codeRegtor.addSrvToClCap(ServerMsgDefs::AUDIO, VendorDefs::WINAUTH,
                               AudioDefs::AUDIO_SIG);
      codeRegtor.regCode(ClientMsgDefs::AUDIO_REQUEST, this);
    }
    // Monitor layout: every viewer, so it can show one monitor or all.
    codeRegtor.addClToSrvCap(ClientMsgDefs::MONITORS_REQUEST, VendorDefs::WINAUTH,
                             MonitorDefs::REQUEST_SIG);
    codeRegtor.addSrvToClCap(ServerMsgDefs::MONITOR_LIST, VendorDefs::WINAUTH,
                             MonitorDefs::LIST_SIG);
    codeRegtor.regCode(ClientMsgDefs::MONITORS_REQUEST, this);
    if (m_sharedSessionId < 0 && !m_isProxied) {
      // Saved credentials are tied to the address the viewer connects from;
      // they travel only over TLS (web sessions never save .vnc files).
      if (m_webTransport == 0 && secureStream.isEncrypted()) {
        codeRegtor.addClToSrvCap(ClientMsgDefs::SAVE_CREDENTIALS_REQUEST, VendorDefs::WINAUTH,
                                 SavedCredentialsDefs::REQUEST_SIG);
        codeRegtor.addSrvToClCap(ServerMsgDefs::SAVED_CREDENTIALS, VendorDefs::WINAUTH,
                                 SavedCredentialsDefs::REPLY_SIG);
        codeRegtor.regCode(ClientMsgDefs::SAVE_CREDENTIALS_REQUEST, this);
      }
    }

    // Second initialization phase
    // Send and receive initialization information between server and viewer
    m_log->debug(_T("View port: (%d,%d) (%dx%d)"), viewPort.left,
                                                 viewPort.top,
                                                 viewPort.getWidth(),
                                                 viewPort.getHeight());
    m_log->info(_T("Entering RFB initialization phase 2"));
    rfbInitializer.afterAuthPhase(&srvToClCaps, &clToSrvCaps,
                                  &encCaps, &Dimension(&viewPort), &pf);
    m_log->debug(_T("RFB initialization phase 2 completed"));

    // Start normal phase
    setClientState(IN_NORMAL_PHASE);

    m_log->info(_T("Entering normal phase of the RFB protocol"));
    dispatcher.resume();

    m_connClosingEvent.waitForEvent();
  } catch (Exception &e) {
    m_log->error(_T("Connection will be closed: %s"), e.getMessage());
    sysLogMessage.format(_T("The client %s #%d has been")
                         _T(" disconnected for the reason: %s"),
                         peerStr.getString(), m_id, e.getMessage());
  }

  disconnect();
  // Stop the audio before its output gate goes.
  delete m_audioSender;
  m_audioSender = 0;
  // Stop recording while the desktop still exists.
  delete m_recorder;
  m_recorder = 0;
  m_newConnectionEvents->onDisconnect(&sysLogMessage);
  if (m_startTicks != 0) {
    DWORD seconds = (GetTickCount() - m_startTicks) / 1000;
    m_log->message(_T("Viewer disconnected: user %s, computer %s, IP address %s, ")
                   _T("session #%u %s, started %s, connected for %u:%02u:%02u"),
                   m_userName.getString(), m_computerName.getString(), peerStr.getString(),
                   m_id, m_sessionId.getString(), m_startTime.getString(),
                   seconds / 3600, (seconds / 60) % 60, seconds % 60);
  }

  // After this call, we are guaranteed not to be used by other threads.
  notifyAbStateChanging(IN_PENDING_TO_REMOVE);

  if (fileTransfer)         delete fileTransfer;
  if (echoExtension)        delete echoExtension;
  if (m_clipboardExchange)  delete m_clipboardExchange;
  if (m_clientInputHandler) delete m_clientInputHandler;
  if (m_updateSender)       delete m_updateSender;

  // Let the client manager remove us from the client lists.
  notifyAbStateChanging(IN_READY_TO_REMOVE);
  m_log->debug(_T("End of RfbClient, process memory usage: %d "), MemUsage::getCurrentMemUsage());
}

void RfbClient::sendUpdate(const UpdateContainer *updateContainer,
                           const CursorShape *cursorShape)
{
  m_updateSender->newUpdates(updateContainer, cursorShape);

  if (m_idleTimeout != 0  && m_idleTimer.isElapsed()) {
    m_log->error(_T("Connection will be closed due to client inactivity. IdleTimeout = %d ms"), m_idleTimeout);
    m_connClosingEvent.notify();
  }
}

void RfbClient::onRequest(UINT32 reqCode, RfbInputGate *input)
{
  if (reqCode == ClientMsgDefs::AUDIO_REQUEST) {
    m_audioSender->onRequest(input);
  } else if (reqCode == ClientMsgDefs::MONITORS_REQUEST) {
    sendMonitorList();
  } else if (reqCode == ClientMsgDefs::LIST_SESSIONS_REQUEST) {
    StringStorage reason;
    bool maySwitch = maySwitchSessions(&reason);
    sendSessionList(maySwitch ? SessionSwitchDefs::LIST_CAN_SWITCH : 0, &reason);
  } else if (reqCode == ClientMsgDefs::SWITCH_SESSION_REQUEST) {
    onSwitchSessionRequest(input);
  } else if (reqCode == ClientMsgDefs::SAVE_CREDENTIALS_REQUEST) {
    onSaveCredentialsRequest(input);
  } else {
    onShareRequest(input);
  }
}

bool RfbClient::maySwitchSessions(StringStorage *reason)
{
  if (!Configurator::getInstance()->getServiceFlag()) {
    reason->setString(_T("The server runs as an application in one session: switching ")
                      _T("sessions needs the SecureVNC service."));
    return false;
  }
  if (m_viewOnly) {
    reason->setString(_T("View-only viewers cannot switch sessions."));
    return false;
  }
  if (SessionSelector::getMode() == SessionSelector::MODE_CONSOLE_ONLY) {
    reason->setString(_T("This server shows only the console session."));
    return false;
  }
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  if (config->isSessionSwitchingDisabled()) {
    reason->setString(_T("Session switching is turned off on this server."));
    return false;
  }
  StringStorage group;
  config->getSessionSwitchingGroup(&group);
  if (!group.isEmpty()) {
    bool member = false;
    bool missing = false;
    if (m_userToken != NULL) {
      try {
        member = WindowsAccess::isMemberOrMissing(m_userToken, group.getString(), &missing);
      } catch (Exception &e) {
        m_log->error(_T("Cannot check membership of \"%s\": %s"), group.getString(),
                     e.getMessage());
      }
    }
    if (!member) {
      reason->format(_T("Only members of \"%s\" may switch sessions on this server.%s"),
                     group.getString(),
                     missing ? _T(" (That group does not exist on this computer.)") : _T(""));
      return false;
    }
  }
  return true;
}

void RfbClient::onSwitchSessionRequest(RfbInputGate *input)
{
  DWORD sessionId = input->readUInt32();
  StringStorage note;
  UINT8 flags = SessionSwitchDefs::LIST_SWITCH_REPLY;
  if (SessionSelector::getMode() == SessionSelector::MODE_CONSOLE_ONLY &&
      (sessionId == SessionSwitchDefs::AUTOMATIC || sessionId == SessionSwitchDefs::CONSOLE)) {
    // "Connect to console" or "follow the active session" from a viewer: the
    // console is shown anyway.
    note.setString(_T("This server shows only the console session."));
    sendSessionList(SessionSwitchDefs::LIST_SWITCH_REPLY, &note);
    return;
  }
  if (SessionSelector::getMode() == SessionSelector::MODE_USER_SESSION &&
      (sessionId == SessionSwitchDefs::AUTOMATIC || sessionId == SessionSwitchDefs::CONSOLE)) {
    // The viewer's connection options: here each user sees their own session.
    note.setString(_T("This server shows each user their own Windows session."));
    sendSessionList(SessionSwitchDefs::LIST_SWITCH_REPLY, &note);
    return;
  }
  bool ok = maySwitchSessions(&note) &&
            SessionSelector::choose(sessionId, &note, m_log);
  if (ok) {
    flags |= SessionSwitchDefs::LIST_CAN_SWITCH;
    StringStorage userName;
    getUserName(&userName);
    if (sessionId == SessionSwitchDefs::AUTOMATIC) {
      note.setString(_T("The server now follows the active session."));
      m_log->message(_T("%s (session #%u) set the server to show the active Windows session"),
                     userName.getString(), m_id);
    } else if (sessionId == SessionSwitchDefs::CONSOLE) {
      note.setString(_T("Switching to the console session."));
      m_log->message(_T("%s (session #%u) switched the server to the console session"),
                     userName.getString(), m_id);
    } else {
      note.format(_T("Switching to Windows session %u."), (unsigned int)sessionId);
      m_log->message(_T("%s (session #%u) switched the server to Windows session %u"),
                     userName.getString(), m_id, (unsigned int)sessionId);
    }
  } else {
    flags |= SessionSwitchDefs::LIST_ERROR;
    m_log->message(_T("Request of session #%u to switch Windows sessions refused: %s"),
                   m_id, note.getString());
  }
  sendSessionList(flags, &note);
}

static void writeUtf8(RfbOutputGate *output, const StringStorage *text)
{
  Utf8StringStorage utf8(text);
  UINT32 length = (UINT32)utf8.getLength();
  output->writeUInt32(length);
  output->writeFully(utf8.getString(), length);
}

void RfbClient::sendSessionList(UINT8 flags, const StringStorage *note)
{
  std::vector<SessionSelector::Session> sessions;
  SessionSelector::list(&sessions, m_log);
  // The service shows the target session; an application its own.
  DWORD shown;
  if (Configurator::getInstance()->getServiceFlag()) {
    shown = SessionSelector::getTargetSession(m_log);
  } else {
    ProcessIdToSessionId(GetCurrentProcessId(), &shown);
  }
  // Viewers that may not switch see only the session shown, not who else
  // is signed in.
  if (!(flags & SessionSwitchDefs::LIST_CAN_SWITCH)) {
    std::vector<SessionSelector::Session> own;
    for (size_t i = 0; i < sessions.size(); i++) {
      if (sessions[i].id == shown) {
        own.push_back(sessions[i]);
      }
    }
    sessions = own;
  }
  if (sessions.size() > SessionSwitchDefs::MAX_SESSIONS) {
    sessions.resize(SessionSwitchDefs::MAX_SESSIONS);
  }
  DWORD choice = SessionSelector::getChoice();
  if (SessionSelector::getMode() == SessionSelector::MODE_CONSOLE_ONLY) {
    flags |= SessionSwitchDefs::LIST_CONSOLE_CHOSEN;
  } else if (choice == SessionSelector::AUTOMATIC) {
    flags |= SessionSwitchDefs::LIST_AUTOMATIC;
  } else if (choice == SessionSelector::CONSOLE) {
    flags |= SessionSwitchDefs::LIST_CONSOLE_CHOSEN;
  }

  AutoLock al(m_output);
  m_output->writeUInt32(ServerMsgDefs::SESSION_LIST);
  m_output->writeUInt8(flags);
  m_output->writeUInt32(shown);
  m_output->writeUInt16((UINT16)sessions.size());
  for (size_t i = 0; i < sessions.size(); i++) {
    m_output->writeUInt32(sessions[i].id);
    m_output->writeUInt8((sessions[i].active ? SessionSwitchDefs::SESSION_ACTIVE : 0) |
                         (sessions[i].console ? SessionSwitchDefs::SESSION_CONSOLE : 0));
    writeUtf8(m_output, &sessions[i].name);
    writeUtf8(m_output, &sessions[i].user);
  }
  writeUtf8(m_output, note);
  m_output->flush();
}

struct MonitorEntry
{
  Rect rect;
  bool primary;
};

static bool monitorBefore(const MonitorEntry &a, const MonitorEntry &b)
{
  if (a.rect.left != b.rect.left) return a.rect.left < b.rect.left;
  return a.rect.top < b.rect.top;
}

void RfbClient::sendMonitorList()
{
  std::vector<Rect> displays = m_desktop->getDisplaysCoords();
  Rect primary;
  m_desktop->getPrimaryDesktopCoords(&primary);
  PixelFormat pf;
  Dimension fbDim;
  m_desktop->getFrameBufferProperties(&fbDim, &pf);
  // Monitors are in virtual screen coordinates, like the view port; the
  // framebuffer starts at the view port's corner.
  Rect viewPort = getViewPortRect(&fbDim);
  std::vector<MonitorEntry> monitors;
  for (size_t i = 0; i < displays.size(); i++) {
    MonitorEntry entry;
    entry.rect = displays[i].intersection(&viewPort);
    if (entry.rect.isEmpty()) {
      continue;
    }
    entry.primary = displays[i].left == primary.left && displays[i].top == primary.top;
    entry.rect.move(-viewPort.left, -viewPort.top);
    monitors.push_back(entry);
  }
  std::sort(monitors.begin(), monitors.end(), monitorBefore);
  if (monitors.size() > MonitorDefs::MAX_COUNT) {
    monitors.resize(MonitorDefs::MAX_COUNT);
  }

  AutoLock al(m_output);
  m_output->writeUInt32(ServerMsgDefs::MONITOR_LIST);
  m_output->writeUInt16((UINT16)monitors.size());
  for (size_t i = 0; i < monitors.size(); i++) {
    m_output->writeUInt16((UINT16)monitors[i].rect.left);
    m_output->writeUInt16((UINT16)monitors[i].rect.top);
    m_output->writeUInt16((UINT16)monitors[i].rect.getWidth());
    m_output->writeUInt16((UINT16)monitors[i].rect.getHeight());
    m_output->writeUInt8(monitors[i].primary ? MonitorDefs::PRIMARY : 0);
  }
  m_output->flush();
}

static void readUtf8String(RfbInputGate *input, UINT32 maxLength, StringStorage *text)
{
  UINT32 length = input->readUInt32();
  if (length > maxLength) {
    throw Exception(_T("Saved credentials request too long"));
  }
  std::vector<char> buffer(length + 1, 0);
  if (length > 0) {
    input->readFully(&buffer.front(), length);
  }
  Utf8StringStorage(&buffer).toStringStorage(text);
  SecureZeroMemory(&buffer.front(), buffer.size());
}

void RfbClient::sendSavedCredentials(UINT8 status, const UINT8 *data, size_t length)
{
  AutoLock al(m_output);
  m_output->writeUInt32(ServerMsgDefs::SAVED_CREDENTIALS);
  m_output->writeUInt8(status);
  m_output->writeUInt32((UINT32)length);
  if (length > 0) {
    m_output->writeFully(data, length);
  }
  m_output->flush();
}

void RfbClient::onSaveCredentialsRequest(RfbInputGate *input)
{
  SavedCredentials::Contents contents;
  readUtf8String(input, SavedCredentialsDefs::MAX_TEXT_LENGTH, &contents.user);
  readUtf8String(input, SavedCredentialsDefs::MAX_TEXT_LENGTH, &contents.password);
  readUtf8String(input, SavedCredentialsDefs::MAX_TEXT_LENGTH, &contents.machineId);
  getPeerHost(&contents.address);

  StringStorage reason;
  StringStorage who;
  bool viewOnly = false;
  bool ok = false;
  // Checking passwords here is guessing them too: the same lockout as logons.
  if (m_extAuthListener->onCheckForBan(this)) {
    reason.setString(_T("Too many failed logons from this address. Wait a while and try again."));
  } else if (contents.machineId.isEmpty()) {
    reason.setString(_T("The viewer did not send its machine ID"));
  } else if (RfbInitializer::checkCredentials(&contents.user, &contents.password, &who,
                                              &viewOnly, &reason)) {
    ok = true;
  } else {
    m_extAuthListener->onAuthFailed(this);
    Sleep(1000);
  }

  std::vector<UINT8> blob;
  if (ok) {
    bool machineStore = Configurator::getInstance()->getServiceFlag();
    // Always the self-signed certificate's key (created if needed), even when
    // a CA-issued certificate encrypts connections: renewing that one must
    // not break saved credentials.
    PCCERT_CONTEXT serverCert = NULL;
    try {
      serverCert = TlsCertificate::getOrCreate(TlsCertificate::SERVER, machineStore);
    } catch (Exception &) {
    }
    ok = serverCert != NULL && SavedCredentials::seal(serverCert, &contents, &blob, &reason);
    if (serverCert == NULL) {
      reason.setString(_T("The server has no certificate to encrypt them with"));
    } else {
      CertFreeCertificateContext(serverCert);
    }
  }
  contents.wipe();

  StringStorage userName;
  getUserName(&userName);
  if (ok) {
    m_log->message(_T("Saved credentials of %s made for %s (session #%u), computer %s, ")
                   _T("IP address %s"), who.getString(), userName.getString(), m_id,
                   contents.machineId.getString(), contents.address.getString());
    sendSavedCredentials(SavedCredentialsDefs::SAVED, &blob.front(), blob.size());
  } else {
    m_log->message(_T("Saving credentials for %s (session #%u) refused: %s"),
                   userName.getString(), m_id, reason.getString());
    Utf8StringStorage utf8(&reason);
    sendSavedCredentials(SavedCredentialsDefs::FAILED, (const UINT8 *)utf8.getString(),
                         utf8.getLength());
  }
}

void RfbClient::onShareRequest(RfbInputGate *input)
{
  bool start = input->readUInt8() == SessionShareDefs::SHARE_START;
  unsigned short webPort = 0;
  StringStorage text;
  UINT8 status = m_extAuthListener->onShareRequest(this, start, &webPort, &text);

  Utf8StringStorage utf8Text(&text);
  UINT32 length = (UINT32)utf8Text.getLength();
  AutoLock al(m_output);
  m_output->writeUInt32(ServerMsgDefs::SHARE_SESSION_REPLY);
  m_output->writeUInt8(status);
  m_output->writeUInt16(webPort);
  m_output->writeUInt32(length);
  m_output->writeFully(utf8Text.getString(), length);
  m_output->flush();
}

void RfbClient::sendClipboard(const StringStorage *newClipboard)
{
  m_clipboardExchange->sendClipboard(newClipboard);
}

void RfbClient::onKeyboardEvent(UINT32 keySym, bool down)
{
  // FIXME: How to deal with the situations when we inject a "key down" event, then foreground
  //        window changes and is no longer owned by the shared app so we cannot pass "key up"
  //        to the desktop?

  bool mayPass = true;
  bool shareApp = m_dynamicViewPort.getOnlyApplication();
  if (shareApp) {
    unsigned int pid = m_dynamicViewPort.getApplicationId();
    mayPass = m_desktop->isApplicationInFocus(pid);
  }

  if (mayPass) {
    m_desktop->setKeyboardEvent(keySym, down);
    m_idleTimer.reset();
    if (m_recorder != 0) {
      m_recorder->onKeyboardEvent(keySym, down);
    }
  }
}

void RfbClient::onMouseEvent(UINT16 x, UINT16 y, UINT8 buttonMask)
{
  // FIXME: Too much extra work. Typically we would share the whole desktop and would not need
  //        to compute regions on each mouse move.

  PixelFormat pfStub;
  Dimension fbDim;
  m_desktop->getFrameBufferProperties(&fbDim, &pfStub);

  Rect vp;
  bool shareApp;
  Region sharedRegion;
  getViewPortInfo(&fbDim, &vp, &shareApp, &sharedRegion);

  if (!shareApp) {
    sharedRegion.clear();
    sharedRegion.addRect(&vp);
  }
  bool pointInside = sharedRegion.isPointInside(x + vp.left, y + vp.top);

  if (pointInside) {
    m_updateSender->blockCursorPosSending();
    m_desktop->setMouseEvent(x + vp.left, y + vp.top, buttonMask);
    m_idleTimer.reset();
    if (m_recorder != 0) {
      m_recorder->onMouseEvent(buttonMask);
    }
  }
}

Rect RfbClient::getViewPortRect(const Dimension *fbDimension)
{
  AutoLock al(&m_viewPortMutex);
  m_constViewPort.update(fbDimension);
  m_dynamicViewPort.update(fbDimension);

  return m_constViewPort.getViewPortRect().intersection(
    &m_dynamicViewPort.getViewPortRect());
}

void RfbClient::getViewPortInfo(const Dimension *fbDimension, Rect *resultRect,
                                bool *shareApp, Region *shareAppRegion)
{
  AutoLock al(&m_viewPortMutex);

  *resultRect = getViewPortRect(fbDimension);
  *shareApp = m_dynamicViewPort.getOnlyApplication();
  if (*shareApp) {
    m_dynamicViewPort.getApplicationRegion(shareAppRegion);
  }
}

void RfbClient::onGetViewPort(Rect *viewRect, bool *shareApp, Region *shareAppRegion)
{
  PixelFormat pfStub;
  Dimension fbDim;
  m_desktop->getFrameBufferProperties(&fbDim, &pfStub);
  getViewPortInfo(&fbDim, viewRect, shareApp, shareAppRegion);
}
