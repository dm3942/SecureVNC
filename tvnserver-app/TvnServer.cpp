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

#include "TvnServer.h"
#include "WsConfigRunner.h"
#include "AdditionalActionApplication.h"
#include "win-system/CurrentConsoleProcess.h"
#include "win-system/SessionSelector.h"
#include "win-system/Environment.h"
#include "Tls12Library.h"

#include "server-config-lib/Configurator.h"
#include "network/TlsCertificate.h"

#include "thread/GlobalMutex.h"

#include "tvnserver/resource.h"

#include "wsconfig-lib/TvnLogFilename.h"

#include "network/socket/WindowsSocket.h"

#include "util/StringTable.h"
#include "util/AnsiStringStorage.h"
#include "tvnserver-app/NamingDefs.h"

#include "file-lib/File.h"

// FIXME: Bad dependency on tvncontrol-app.
#include "tvncontrol-app/TransportFactory.h"
#include "tvncontrol-app/ControlPipeName.h"

#include "tvnserver/BuildTime.h"

#include <crtdbg.h>
#include <time.h>
#include "TimeAPI.h"


// Logs a warning when the user-session mode is on but Remote Desktop
// Services, which keeps Remote Desktop sessions, is not running.
static void checkRemoteDesktopServices(LogWriter *log)
{
  SC_HANDLE scm = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
  if (scm == NULL) {
    return;
  }
  SC_HANDLE service = OpenService(scm, _T("TermService"), SERVICE_QUERY_STATUS);
  SERVICE_STATUS status;
  bool running = service != NULL && QueryServiceStatus(service, &status) &&
                 status.dwCurrentState == SERVICE_RUNNING;
  if (service != NULL) {
    CloseServiceHandle(service);
  }
  CloseServiceHandle(scm);
  if (!running) {
    log->warning(_T("Windows sessions: Remote Desktop Services (TermService) is not running, ")
                 _T("so users can only be shown a console session"));
  }
}

static const TCHAR *describeSessionMode(int mode)
{
  switch (mode) {
  case SessionSelector::MODE_CONSOLE_ONLY:
    return _T("showing only the console session");
  case SessionSelector::MODE_FOLLOW_ACTIVE:
    return _T("following the active session");
  case SessionSelector::MODE_USER_SESSION:
    return _T("showing each user their own session, like Remote Desktop Connection");
  default:
    return _T("showing the active session");
  }
}

TvnServer::TvnServer(bool runsInServiceContext,
                     NewConnectionEvents *newConnectionEvents,
                     LogInitListener *logInitListener,
                     Logger *logger)
: Singleton<TvnServer>(),
  ListenerContainer<TvnServerListener *>(),
  m_runAsService(runsInServiceContext),
  m_logInitListener(logInitListener),
  m_rfbClientManager(0),
  m_httpServer(0), m_webServerLoopbackOnly(false), m_webServerAllowTls12(false), m_controlServer(0), m_rfbServer(0), m_shareProxy(0),
  m_config(runsInServiceContext),
  m_eventLogTee(logger),
  m_log(&m_eventLogTee),
  m_contextSwitchResolution(1),
  m_extraRfbServers(&m_log)
{
  m_log.message(_T("%s Build on %s"),
                 ProductNames::SERVER_PRODUCT_NAME,
                 BuildTime::DATE);

  // Initialize configuration.
  // FIXME: It looks like configurator may be created as a member object.
  Configurator *configurator = Configurator::getInstance();
  configurator->load();
  // Errors, warnings and messages also go to the Windows event log.
  m_eventLogTee.enable();
  m_srvConfig = Configurator::getInstance()->getServerConfig();
  SessionSelector::setMode(m_srvConfig->getSessionMode());

  try {
    StringStorage logDir;
    m_srvConfig->getLogFileDir(&logDir);
    unsigned char logLevel = m_srvConfig->getLogLevel();
    // FIXME: Use correct log name.
    m_logInitListener->onLogInit(logDir.getString(), LogNames::SERVER_LOG_FILE_STUB_NAME, logLevel);
    if (logLevel == 0) {
      m_log.message(_T("The text log (%s\\%s.log) is off: its log level is 0. ")
                    _T("Set a level from 1 to 9 on the Administration tab of the configuration, ")
                    _T("or LogLevel in the registry."),
                    logDir.getString(), LogNames::SERVER_LOG_FILE_STUB_NAME);
    }
  } catch (Exception &e) {
    // A log error must not be a reason that stop the server.
    m_log.error(_T("The text log could not be started: %s"), e.getMessage());
  } catch (...) {
    m_log.error(_T("The text log could not be started."));
  }

  // TLS 1.2 only on Windows without TLS 1.3, from SecureVNCTls12.dll.
  Tls12Library::load(&m_log);

  // Initialize windows sockets.

  m_log.info(_T("Initialize WinSock"));

  try {
    WindowsSocket::startup(2, 1);
  } catch (Exception &ex) {
    m_log.interror(_T("%s"), ex.getMessage());
  }

  DesktopFactory *desktopFactory = 0;
  if (runsInServiceContext) {
    desktopFactory = &m_serviceDesktopFactory;
  } else {
    desktopFactory = &m_applicationDesktopFactory;
  }

  m_rfbClientManager = new RfbClientManager(0, newConnectionEvents, &m_log, desktopFactory);

  m_rfbClientManager->addListener(this);
  if (m_srvConfig->getSessionMode() != SessionSelector::MODE_ACTIVE) {
    m_log.message(_T("Windows sessions: %s"), describeSessionMode(m_srvConfig->getSessionMode()));
  }
  if (m_runAsService && m_srvConfig->getSessionMode() == SessionSelector::MODE_USER_SESSION) {
    checkRemoteDesktopServices(&m_log);
  }

  m_shareProxy = new ShareProxyManager(m_rfbClientManager, m_runAsService, &m_log);

  // FIXME: No good to act as a listener before completing the object
  //        construction.
  Configurator::getInstance()->addListener(this);

  {
    // FIXME: Protect only primitive operations.
    // FIXME: Nested lock in protected code (congifuration locking).
    AutoLock l(&m_mutex);

    restartMainRfbServer();
    (void)m_extraRfbServers.reload(m_runAsService, m_rfbClientManager);
    restartHttpServer();
    restartControlServer();
  }
  m_shareProxy->reload();
}

TvnServer::~TvnServer()
{
  Configurator::getInstance()->removeListener(this);

  stopControlServer();
  stopHttpServer();
  m_extraRfbServers.shutDown();
  stopMainRfbServer();

  ZombieKiller *zombieKiller = ZombieKiller::getInstance();

  // Disconnect all zombies http, rfb, control clients though killing
  // their threads.
  zombieKiller->killAllZombies();

  // Share Proxy channels go before the clients they feed.
  delete m_shareProxy;
  m_shareProxy = 0;

  m_rfbClientManager->removeListener(this);

  delete m_rfbClientManager;

  m_log.info(_T("Shutdown WinSock"));

  try {
    WindowsSocket::cleanup();
  } catch (Exception &ex) {
    m_log.error(_T("%s"), ex.getMessage());
  }
}

// Remark: this method can be called from other threads.
void TvnServer::onConfigReload(ServerConfig *serverConfig)
{
  if (SessionSelector::getMode() != m_srvConfig->getSessionMode()) {
    SessionSelector::setMode(m_srvConfig->getSessionMode());
    m_log.message(_T("Windows sessions: %s"), describeSessionMode(m_srvConfig->getSessionMode()));
    if (m_srvConfig->getSessionMode() == SessionSelector::MODE_USER_SESSION &&
        m_rfbClientManager != 0) {
      // Viewers connected before were not checked against their sessions.
      m_log.message(_T("Disconnecting the viewers so they reconnect to their own sessions"));
      m_rfbClientManager->disconnectAuthClients();
      if (m_runAsService) {
        checkRemoteDesktopServices(&m_log);
      }
    }
  }
  // Start/stop/restart RFB servers if needed.
  {
    // FIXME: Protect only primitive operations.
    // FIXME: Nested lock in protected code (congifuration locking).
    AutoLock l(&m_mutex);

    bool toggleMainRfbServer =
      m_srvConfig->isAcceptingRfbConnections() != (m_rfbServer != 0);
    bool changeMainRfbPort = m_rfbServer != 0 &&
      (m_srvConfig->getRfbPort() != (int)m_rfbServer->getBindPort());

    const TCHAR *bindHost =
      m_srvConfig->isOnlyLoopbackConnectionsAllowed() ? _T("localhost") : _T("0.0.0.0");
    bool changeBindHost =  m_rfbServer != 0 &&
      _tcscmp(m_rfbServer->getBindHost(), bindHost) != 0;

    if (toggleMainRfbServer ||
        changeMainRfbPort ||
        changeBindHost) {
      restartMainRfbServer();
    }

    // NOTE: ExtraRfbServers::reload() does not throw exceptions if some
    //       servers did not start. However, it returns false in that case.
    //       Here we ignore all errors.
    (void)m_extraRfbServers.reload(m_runAsService, m_rfbClientManager);
  }

  // Start/stop/restart HTTP server if needed.
  {
    // FIXME: Protect only primitive operations.
    AutoLock l(&m_mutex);

    bool toggleHttp =
      m_srvConfig->isAcceptingHttpConnections() != (m_httpServer != 0);
    bool changePort = m_httpServer != 0 &&
      (m_srvConfig->getHttpPort() != (int)m_httpServer->getBindPort());
    StringStorage webCertificate;
    m_srvConfig->getWebCertificateThumbprint(&webCertificate);
    bool changeWebSetup = m_httpServer != 0 &&
      (!webCertificate.isEqualTo(&m_webServerThumbprint) ||
       m_srvConfig->isOnlyLoopbackConnectionsAllowed() != m_webServerLoopbackOnly ||
       m_srvConfig->isWebTls12Allowed() != m_webServerAllowTls12);

    if (toggleHttp || changePort || changeWebSetup) {
      restartHttpServer();
    }
  }
  if (m_shareProxy != 0) {
    m_shareProxy->reload();
  }
  changeLogProps();
}

void TvnServer::getServerInfo(TvnServerInfo *info)
{
  bool rfbServerListening = true;
  {
    AutoLock l(&m_mutex);
    rfbServerListening = m_rfbServer != 0;
  }

  StringStorage statusString;

  // Vnc authentication enabled.
  // The service always uses Windows logon and never VNC passwords.
  bool vncAuthEnabled = !m_runAsService && m_srvConfig->isUsingAuthentication();
  bool windowsAuthEnabled = m_runAsService || m_srvConfig->isUsingWindowsAuthentication();
  // No vnc passwords are set.
  bool noVncPasswords = !m_srvConfig->hasPrimaryPassword() && !m_srvConfig->hasReadOnlyPassword();
  // Determinates that main rfb server cannot accept connection in case of passwords problem.
  // Windows authentication still lets viewers in without any VNC password.
  bool vncPasswordsError = vncAuthEnabled && noVncPasswords && !windowsAuthEnabled;

  if (rfbServerListening) {
    if (vncPasswordsError) {
      statusString = StringTable::getString(IDS_NO_PASSWORDS_SET);
    } else {
      // FIXME: Usage of deprecated FUNCTION!
      char localAddressString[1024];
      getLocalIPAddrString(localAddressString, 1024);
      AnsiStringStorage ansiString(localAddressString);
      ansiString.toStringStorage(&statusString);

      if (!vncAuthEnabled && !windowsAuthEnabled) {
        statusString.appendString(StringTable::getString(IDS_NO_AUTH_STATUS));
      } // if no auth enabled.
    } // accepting connections and no problem with passwords.
  } else {
    // Direct connections off: with the Share Proxy on, viewers still come
    // through the proxy ("Share Proxy only").
    ServerConfig::ShareProxySettings sp;
    m_srvConfig->getShareProxySettings(&sp);
    if (sp.enabled) {
      statusString.setString(_T("Share Proxy only (no direct connections)"));
    } else {
      statusString = StringTable::getString(IDS_SERVER_NOT_LISTENING);
    }
  } // not accepting connections.

  UINT stringId = m_runAsService ? IDS_TVNSERVER_SERVICE : IDS_TVNSERVER_APP;

  info->m_statusText.format(_T("%s - %s"),
                            StringTable::getString(stringId),
                            statusString.getString());
  ServerConfig::ShareProxySettings proxy;
  m_srvConfig->getShareProxySettings(&proxy);
  info->m_acceptFlag = (rfbServerListening && !vncPasswordsError) || (!rfbServerListening && proxy.enabled);
  info->m_serviceFlag = m_runAsService;
}

void TvnServer::generateExternalShutdownSignal()
{
  AutoLock l(&m_listeners);

  vector<TvnServerListener *>::iterator it;
  for (it = m_listeners.begin(); it != m_listeners.end(); it++) {
    TvnServerListener *each = *it;

    each->onTvnServerShutdown();
  } // for all listeners.
}

bool TvnServer::isRunningAsService() const
{
  return m_runAsService;
}

void TvnServer::afterFirstClientConnect()
{
  if (timeBeginPeriod(m_contextSwitchResolution) == TIMERR_NOERROR) {
    m_log.info(_T("Set context switch resolution: %d ms"), m_contextSwitchResolution);
  }
  else {
    m_log.message(_T("Can't change context switch resolution to: %d ms"), m_contextSwitchResolution);
  }

}

void TvnServer::afterLastClientDisconnect()
{
  m_log.info(_T("Restore context switch resolution"));
  timeEndPeriod(m_contextSwitchResolution);

  ServerConfig::DisconnectAction action = m_srvConfig->getDisconnectAction();

  // Disconnect action must be executed in process on interactive user session to take effect.
  // Now, choose application keys for specified action.

  StringStorage keys;

  switch (action) {
  case ServerConfig::DA_LOCK_WORKSTATION:
    keys.format(_T("%s"), AdditionalActionApplication::LOCK_WORKSTATION_KEY);
    break;
  case ServerConfig::DA_LOGOUT_WORKSTATION:
    keys.format(_T("%s"), AdditionalActionApplication::LOGOUT_KEY);
    break;
  default:
    return;
  }

  Process *process;

  // Choose how to start process.
  StringStorage thisModulePath;
  Environment::getCurrentModulePath(&thisModulePath);
  thisModulePath.quoteSelf();
  if (isRunningAsService()) {
    bool connectToRdp = m_srvConfig->getConnectToRdpFlag();
    process = new CurrentConsoleProcess(&m_log, connectToRdp, thisModulePath.getString(),
                                        keys.getString());
  } else {
    process = new Process(thisModulePath.getString(), keys.getString());
  }

  m_log.message(_T("Execute disconnect action in separate process"));

  try {
    process->start();
  } catch (SystemException &ex) {
    m_log.error(_T("Failed to start application: \"%s\""), ex.getMessage());
  }

  delete process;
}

void TvnServer::restartHttpServer()
{
  // FIXME: Errors are critical here, they should not be ignored.

  stopHttpServer();

  if (!m_srvConfig->isAcceptingHttpConnections()) {
    return;
  }
  m_log.message(_T("Starting web server (HTTPS)"));
  bool allowTls12 = m_srvConfig->isWebTls12Allowed();
  m_webServerAllowTls12 = allowTls12;
  if (!Environment::isTls13Supported()) {
    if (!allowTls12) {
      // Web access uses TLS 1.3 only.
      m_log.error(_T("Web access is not started: it requires TLS 1.3, which this version of ")
                  _T("Windows (build %u) does not support. It needs Windows 11, Windows Server ")
                  _T("2022 or later, or TLS 1.2 allowed on the Web Access tab."),
                  (unsigned int)Environment::getWindowsBuild());
      return;
    }
    if (!Tls12Library::isLoaded()) {
      m_log.error(_T("Web access is not started: this version of Windows (build %u) has no ")
                  _T("TLS 1.3, and the TLS 1.2 support (%s) is not available. Repair or ")
                  _T("reinstall SecureVNC."),
                  (unsigned int)Environment::getWindowsBuild(), Tls12Library::FILE_NAME);
      return;
    }
    m_log.warning(_T("Web access uses TLS 1.2: this version of Windows (build %u) does not support ")
                  _T("TLS 1.3."), (unsigned int)Environment::getWindowsBuild());
  } else if (allowTls12) {
    // Hardening: a server on Windows with TLS 1.3 has no TLS 1.2 code.
    m_log.message(_T("Web access uses TLS 1.3 only: \"Also allow TLS 1.2\" on the Web Access ")
                  _T("tab has no effect on Windows with TLS 1.3"));
  }

  StringStorage thumbprint;
  m_srvConfig->getWebCertificateThumbprint(&thumbprint);
  bool loopbackOnly = m_srvConfig->isOnlyLoopbackConnectionsAllowed();
  m_webServerThumbprint = thumbprint;
  m_webServerLoopbackOnly = loopbackOnly;

  // The service uses the computer's certificate store, the application the
  // user's one, both for the self-signed certificate and for one chosen by
  // the administrator.
  PCCERT_CONTEXT cert = NULL;
  try {
    // The same certificate as viewer sessions: the configured one, else a
    // CA-issued computer certificate, else the self-signed one.
    TlsCertificate::ServerCertificateSource source;
    StringStorage problem;
    cert = TlsCertificate::selectServerCertificate(thumbprint.getString(), m_runAsService, true,
                                                   &source, &problem);
    if (cert == NULL) {
      // A configured certificate is never silently replaced by the
      // self-signed one, which browsers would warn about.
      m_log.error(_T("Web access is not started: the web certificate %s cannot be used: %s"),
                  thumbprint.getString(), problem.getString());
      return;
    }
    StringStorage fingerprint;
    TlsCertificate::getThumbprint(cert, &fingerprint);
    m_log.message(_T("Web server uses the %s certificate, thumbprint %s"),
                  source == TlsCertificate::CONFIGURED ? _T("configured") :
                  source == TlsCertificate::CA_ISSUED ? _T("CA-issued") : _T("self-signed"),
                  fingerprint.getString());
    const TCHAR *bindHost = loopbackOnly ? _T("localhost") : _T("0.0.0.0");
    m_httpServer = new WebServer(bindHost, m_srvConfig->getHttpPort(), m_runAsService,
                                 cert, m_rfbClientManager, &m_log);
  } catch (Exception &ex) {
    m_log.error(_T("Failed to start the web server: \"%s\""), ex.getMessage());
  }
  if (cert != NULL) {
    CertFreeCertificateContext(cert);
  }
}

void TvnServer::restartControlServer()
{
  // FIXME: Memory leaks.
  // FIXME: Errors are critical here, they should not be ignored.

  stopControlServer();

  m_log.message(_T("Starting control server"));

  try {
    StringStorage pipeName;
    ControlPipeName::createPipeName(isRunningAsService(), &pipeName, &m_log);

    // FIXME: Memory leak
    SecurityAttributes *pipeSecurity = new SecurityAttributes();
    pipeSecurity->setInheritable();
    // Not Everyone: SYSTEM, Administrators and this user, plus the
    // interactively logged-on user for the service's tray icon; never the
    // network.
    pipeSecurity->restrictToLocalUsers(isRunningAsService());

    const unsigned int maxControlServerPipeBufferSize = 0x10000;
    PipeServer *pipeServer = new PipeServer(pipeName.getString(), maxControlServerPipeBufferSize, pipeSecurity);
    m_controlServer = new ControlServer(pipeServer , m_rfbClientManager, &m_log);
  } catch (Exception &ex) {
    m_log.error(_T("Failed to start control server: \"%s\""), ex.getMessage());
  }
}

void TvnServer::restartMainRfbServer()
{
  // FIXME: Errors are critical here, they should not be ignored.

  stopMainRfbServer();

  if (!m_srvConfig->isAcceptingRfbConnections()) {
    m_log.message(_T("Direct connections are off: nothing listens on port %d or the extra ports; ")
                  _T("viewers can connect only through the Share Proxy (if it is on) or web access (if on)"),
                  m_srvConfig->getRfbPort());
    return;
  }

  const TCHAR *bindHost = m_srvConfig->isOnlyLoopbackConnectionsAllowed() ? _T("localhost") : _T("0.0.0.0");
  unsigned short bindPort = m_srvConfig->getRfbPort();

  m_log.message(_T("Starting main RFB server"));

  try {
    m_rfbServer = new RfbServer(bindHost, bindPort, m_rfbClientManager, m_runAsService, &m_log);
  } catch (Exception &ex) {
    m_log.error(_T("Failed to start main RFB server: \"%s\""), ex.getMessage());
  }
}

void TvnServer::stopHttpServer()
{
  m_log.message(_T("Stopping web server"));

  WebServer *httpServer = 0;
  {
    AutoLock l(&m_mutex);
    httpServer = m_httpServer;
    m_httpServer = 0;
  }
  if (httpServer != 0) {
    delete httpServer;
  }
}

void TvnServer::stopControlServer()
{
  m_log.message(_T("Stopping control server"));

  ControlServer *controlServer = 0;
  {
    AutoLock l(&m_mutex);
    controlServer = m_controlServer;
    m_controlServer = 0;
  }
  if (controlServer != 0) {
    delete controlServer;
  }
}

void TvnServer::stopMainRfbServer()
{
  m_log.message(_T("Stopping main RFB server"));

  RfbServer *rfbServer = 0;
  {
    AutoLock l(&m_mutex);
    rfbServer = m_rfbServer;
    m_rfbServer = 0;
  }
  if (rfbServer != 0) {
    delete rfbServer;
  }
}

void TvnServer::changeLogProps()
{
  StringStorage logDir;
  unsigned char logLevel;
  {
    AutoLock al(&m_mutex);
    m_srvConfig->getLogFileDir(&logDir);
    logLevel = m_srvConfig->getLogLevel();
  }
  m_logInitListener->onChangeLogProps(logDir.getString(), logLevel);
}
