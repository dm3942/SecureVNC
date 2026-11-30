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

#include "RfbInitializer.h"
#include "thread/AutoLock.h"
#include "rfb/VendorDefs.h"
#include "rfb/AuthDefs.h"
#include "CapContainer.h"
#include "server-config-lib/Configurator.h"
#include "AuthException.h"
#include "util/VncPassCrypt.h"
#include "win-system/Environment.h"
#include "util/AnsiStringStorage.h"
#include "tvnserver-app/NamingDefs.h"
#include "rfb/SecureVncProtocol.h"
#include "SspiServerContext.h"
#include "WindowsAccess.h"
#include "rfb/TunnelDefs.h"
#include "util/Utf8StringStorage.h"
#include "network/TlsCertificate.h"
#include "network/SavedCredentials.h"
#include "win-system/SessionSelector.h"
#include "RdpSessionHost.h"

#include <stdlib.h>
#include <time.h>

RfbInitializer::RfbInitializer(TlsChannel *stream,
                               ClientAuthListener *extAuthListener,
                               RfbClient *client, bool authAllowed,
                               LogWriter *log, bool transportEncrypted)
: m_shared(false),
  m_tightEnabled(false),
  m_minorVerNum(0),
  m_extAuthListener(extAuthListener),
  m_client(client),
  m_log(log),
  m_authAllowed(authAllowed),
  m_transportEncrypted(transportEncrypted),
  m_viewOnlyAuth(false),
  m_userToken(NULL),
  m_viewerCanSignIn(false)
{
  m_tls = stream;
  m_output = new DataOutputStream(stream);
  m_input = new DataInputStream(stream);
}

RfbInitializer::~RfbInitializer()
{
  if (m_userToken != NULL) {
    CloseHandle(m_userToken);
  }
  delete m_output;
  delete m_input;
}

bool RfbInitializer::isUserSessionMode()
{
  return Configurator::getInstance()->getServiceFlag() &&
         SessionSelector::getMode() == SessionSelector::MODE_USER_SESSION;
}

bool RfbInitializer::checkUserSession(const StringStorage *userName, StringStorage *reason,
                                      StringStorage *signInPrompt)
{
  if (!isUserSessionMode()) {
    return true;
  }
  std::vector<BYTE> sid;
  if (m_userToken == NULL || !WindowsAccess::getUserSid(m_userToken, &sid)) {
    reason->setString(_T("This server shows each user their own Windows session: ")
                      _T("log on with a Windows account."));
    return false;
  }
  DWORD sessionId = 0;
  return SessionSelector::findUserSession((PSID)&sid.front(), userName->getString(),
                                          &sessionId, reason, m_log, signInPrompt) &&
         SessionSelector::mayJoin(userName->getString(), sessionId, reason);
}

RfbInitializer::SessionCheck RfbInitializer::checkSessionAfterLogon(const StringStorage *userName,
                                                                    StringStorage *reason,
                                                                    const StringStorage *password)
{
  StringStorage prompt;
  if (checkUserSession(userName, reason, &prompt)) {
    return SESSION_OK;
  }
  if (prompt.isEmpty()) {
    // Starting a session would disturb someone, or would not help.
    return SESSION_REFUSED;
  }
  if (password == 0 || password->isEmpty()) {
    if (m_viewerCanSignIn) {
      *reason = prompt;
      return SESSION_SIGN_IN;
    }
    return SESSION_REFUSED;
  }
  std::vector<BYTE> sid;
  if (m_userToken == NULL || !WindowsAccess::getUserSid(m_userToken, &sid)) {
    return SESSION_REFUSED;
  }
  if (!RdpSessionHost::signIn((PSID)&sid.front(), userName->getString(), password->getString(),
                              reason, m_log)) {
    return SESSION_REFUSED;
  }
  return checkUserSession(userName, reason) ? SESSION_OK : SESSION_REFUSED;
}

void RfbInitializer::authPhase()
{
  initVersion();
  initAuthenticate();
  readClientInit();
}

void RfbInitializer::afterAuthPhase(const CapContainer *srvToClCaps,
                                    const CapContainer *clToSrvCaps,
                                    const CapContainer *encCaps,
                                    const Dimension *dim,
                                    const PixelFormat *pf)
{
  sendServerInit(dim, pf);
  sendDesktopName();
  if (m_tightEnabled) {
    sendInteractionCaps(srvToClCaps, clToSrvCaps, encCaps);
  }
}

void RfbInitializer::initVersion()
{
  // SecureVNC's own version message: TightVNC and other VNC viewers answer
  // with an RFB version and are refused here, before anything else is sent.
  const size_t msgLen = SecureVncProtocol::VERSION_LENGTH;
  char clientVersionMsg[SecureVncProtocol::VERSION_LENGTH + 1];
  m_output->writeFully(SecureVncProtocol::versionMessage(), msgLen);
  m_output->flush();
  m_input->readFully(clientVersionMsg, msgLen);
  clientVersionMsg[msgLen] = 0;
  if (memcmp(clientVersionMsg, SecureVncProtocol::versionMessage(), msgLen) != 0) {
    const TCHAR *what = SecureVncProtocol::isRfbVersion(clientVersionMsg) ?
      _T("Refused a TightVNC or other VNC viewer: only SecureVNC Viewer can connect") :
      _T("Refused a connection that is not from SecureVNC Viewer");
    m_log->message(_T("%s"), what);
    throw Exception(what);
  }
  // From here on the session is RFB 3.8 (with Tight security).
  m_minorVerNum = 8;

  try {
    checkForLoopback();
    // Checking for a ban before auth and then after.
    checkForBan();
  } catch (Exception &e) {
    if (m_minorVerNum == 3) {
      m_output->writeUInt32(0);
    } else {
      m_output->writeUInt8(0);
    }
    AnsiStringStorage reason(&StringStorage(e.getMessage()));
    unsigned int reasonLen = (unsigned int)reason.getLength();
    _ASSERT(reasonLen == reason.getLength());

    m_output->writeUInt32(reasonLen);
    m_output->writeFully(reason.getString(), reasonLen);

    throw;
  }
}

void RfbInitializer::checkForLoopback()
{
  SocketAddressIPv4 sockAddr;
  m_client->getSocketAddr(&sockAddr);
  struct sockaddr_in addrIn = sockAddr.getSockAddr();

  bool isLoopback = (unsigned long)addrIn.sin_addr.S_un.S_addr == 16777343;

  ServerConfig *srvConf = Configurator::getInstance()->getServerConfig();
  if (isLoopback && !srvConf->isLoopbackConnectionsAllowed()) {
    throw Exception(_T("Sorry, loopback connections are not enabled"));
  }
  if (srvConf->isOnlyLoopbackConnectionsAllowed() && !isLoopback) {
    throw Exception(_T("Your connection has been rejected"));
  }
}

void RfbInitializer::negotiateTunnel()
{
  ServerConfig *srvConf = Configurator::getInstance()->getServerConfig();
  CapContainer tunnelInfo;
  if (!m_transportEncrypted) {
    // Remote Desktop sign-in: only the service, showing each user their own
    // session, and only to viewers that connect by themselves.
    if (m_authAllowed && isUserSessionMode()) {
      tunnelInfo.addCap(TunnelDefs::TLS_IDENTITY_SIGN_IN, VendorDefs::WINAUTH,
                        TunnelDefs::SIG_TLS_IDENTITY_SIGN_IN);
    }
    tunnelInfo.addCap(TunnelDefs::TLS_IDENTITY, VendorDefs::WINAUTH, TunnelDefs::SIG_TLS_IDENTITY);
    tunnelInfo.addCap(TunnelDefs::TLS, VendorDefs::WINAUTH, TunnelDefs::SIG_TLS);
  }
  // Encryption is mandatory: only connections that are already encrypted
  // (web sessions inside HTTPS) may go without the TLS tunnel.
  if (m_transportEncrypted) {
    tunnelInfo.addCap(TunnelDefs::IDENTITY, VendorDefs::WINAUTH, TunnelDefs::SIG_IDENTITY);
    tunnelInfo.addCap(TunnelDefs::NOTUNNEL, VendorDefs::TIGHTVNC, TunnelDefs::SIG_NONE);
  }
  m_output->writeUInt32(tunnelInfo.getCapCount());
  tunnelInfo.sendCaps(m_output);
  m_output->flush();

  UINT32 clientTunnel = m_input->readUInt32();
  if (!tunnelInfo.includes(clientTunnel)) {
    throw Exception(_T("The viewer cannot encrypt the connection, which this server requires"));
  }
  m_viewerCanSignIn = clientTunnel == TunnelDefs::TLS_IDENTITY_SIGN_IN;
  if (clientTunnel == TunnelDefs::TLS || clientTunnel == TunnelDefs::TLS_IDENTITY ||
      m_viewerCanSignIn) {
    startTls();
  }
  // Belt and braces: never continue without encryption. Only web sessions
  // and Share Proxy sessions (inside HTTPS or the TLS link to the proxy) are
  // encrypted before this point.
  if (!m_tls->isEncrypted() && !m_transportEncrypted) {
    throw Exception(_T("The viewer cannot encrypt the connection, which this server requires"));
  }
  if (clientTunnel == TunnelDefs::TLS_IDENTITY || clientTunnel == TunnelDefs::IDENTITY ||
      m_viewerCanSignIn) {
    readViewerIdentity();
  }
}

void RfbInitializer::readViewerIdentity()
{
  // Reported by the viewer itself: logged and recorded, never used to decide
  // access (the logon that follows does that).
  readIdentityString(&m_viewerUser);
  readIdentityString(&m_viewerComputer);
  m_log->message(_T("The viewer reports Windows user %s on computer %s"),
                 m_viewerUser.getString(), m_viewerComputer.getString());
}

void RfbInitializer::readIdentityString(StringStorage *out)
{
  UINT32 length = m_input->readUInt32();
  if (length > TunnelDefs::MAX_IDENTITY_LENGTH) {
    throw Exception(_T("The viewer sent a user or computer name that is too long"));
  }
  if (length == 0) {
    out->setString(_T(""));
    return;
  }
  std::vector<char> buffer(length);
  m_input->readFully(&buffer.front(), length);
  Utf8StringStorage utf8(&buffer);
  StringStorage text;
  utf8.toStringStorage(&text);
  // Control characters could forge extra log lines.
  std::vector<TCHAR> chars(text.getString(), text.getString() + text.getLength());
  for (size_t i = 0; i < chars.size(); i++) {
    if (chars[i] < 32 || chars[i] == 127) {
      chars[i] = _T('?');
    }
  }
  chars.push_back(0);
  out->setString(&chars.front());
}

void RfbInitializer::startTls()
{
  // The same certificate as web access: the configured one, else a
  // CA-issued computer certificate, else the self-signed one. The service
  // uses the computer's store, the application the user's one.
  bool machineStore = Configurator::getInstance()->getServiceFlag();
  StringStorage configured;
  Configurator::getInstance()->getServerConfig()->getWebCertificateThumbprint(&configured);
  TlsCertificate::ServerCertificateSource source;
  StringStorage problem;
  PCCERT_CONTEXT serverCert = TlsCertificate::selectServerCertificate(
    configured.getString(), machineStore, true, &source, &problem);
  if (serverCert == NULL) {
    // Viewers pin the thumbprint, so the self-signed one is a safe fallback.
    m_log->error(_T("The configured server certificate %s cannot be used: %s. ")
                 _T("Using the self-signed certificate instead"),
                 configured.getString(), problem.getString());
    serverCert = TlsCertificate::selectServerCertificate(_T(""), machineStore, true,
                                                         &source, &problem);
  }
  StringStorage serverFingerprint;
  TlsCertificate::getThumbprint(serverCert, &serverFingerprint);
  try {
    m_tls->startServer(serverCert);
  } catch (...) {
    CertFreeCertificateContext(serverCert);
    throw;
  }
  CertFreeCertificateContext(serverCert);

  StringStorage connectionInfo;
  m_tls->getConnectionInfo(&connectionInfo);
  StringStorage viewerFingerprint;
  if (m_tls->getPeerThumbprint(&viewerFingerprint)) {
    m_viewerCertificate = viewerFingerprint;
  } else {
    viewerFingerprint.setString(_T("none"));
  }
  m_log->message(_T("TLS encryption started (%s). Server certificate thumbprint %s (%s), ")
                 _T("viewer certificate thumbprint %s"),
                 connectionInfo.getString(), serverFingerprint.getString(),
                 source == TlsCertificate::CONFIGURED ? _T("configured") :
                 source == TlsCertificate::CA_ISSUED ? _T("CA-issued") : _T("self-signed"),
                 viewerFingerprint.getString());
  if (!m_tls->isTls13()) {
    // Only on Windows without TLS 1.3, with SecureVNCTls12.dll: elsewhere the
    // server has no TLS 1.2 code, and viewers without TLS 1.3 cannot connect.
    m_log->warning(_T("The connection uses TLS 1.2: this version of Windows does not ")
                   _T("support TLS 1.3 (it needs Windows 11, Windows Server 2022 or later)"));
  }
}

void RfbInitializer::getAllowedAuth(bool *vncAuth, bool *windowsAuth)
{
  ServerConfig *srvConf = Configurator::getInstance()->getServerConfig();
  if (!m_authAllowed) {
    // Connections made by the server itself are not authenticated.
    *vncAuth = false;
    *windowsAuth = false;
  } else if (Configurator::getInstance()->getServiceFlag()) {
    // The service accepts Windows logons only (see doSspiAuth()): a shared
    // password cannot be tied to the Remote Desktop Users group.
    *vncAuth = false;
    *windowsAuth = true;
  } else {
    *vncAuth = srvConf->isUsingAuthentication();
    *windowsAuth = srvConf->isUsingWindowsAuthentication();
  }
}

static const TCHAR NO_LOGON_METHOD[] =
  _T("No logon method is enabled on this server: enable Windows authentication");

bool RfbInitializer::hasNoLogonMethod()
{
  bool vncAuth;
  bool windowsAuth;
  getAllowedAuth(&vncAuth, &windowsAuth);
  return m_authAllowed && !vncAuth && !windowsAuth;
}

void RfbInitializer::doTightAuth()
{
  // Negotiate tunneling: encryption is set up before anything secret.
  negotiateTunnel();
  // Negotiate authentication.
  bool vncAuth;
  bool windowsAuth;
  getAllowedAuth(&vncAuth, &windowsAuth);
  if (vncAuth || windowsAuth) {
    CapContainer authInfo;
    // Viewers pick the first type they support, so saved credentials (only
    // viewers that have them for this server support it) go first, then
    // Windows logon, and the full-length password check comes before
    // classic VNC.
    // A viewer that has a password for starting a session sends it first.
    if (m_tls->isEncrypted() && m_viewerCanSignIn && windowsAuth && isUserSessionMode()) {
      authInfo.addCap(AuthDefs::SESSION_LOGON, VendorDefs::WINAUTH, AuthDefs::SIG_SESSION_LOGON);
    }
    if (m_tls->isEncrypted()) {
      authInfo.addCap(AuthDefs::SAVED_CREDENTIALS, VendorDefs::WINAUTH,
                      AuthDefs::SIG_SAVED_CREDENTIALS);
    }
    if (windowsAuth) {
      authInfo.addCap(AuthDefs::SSPI, VendorDefs::WINAUTH, AuthDefs::SIG_SSPI);
    }
    if (vncAuth) {
      authInfo.addCap(AuthDefs::LONGPASS, VendorDefs::WINAUTH, AuthDefs::SIG_LONGPASS);
      if (hasClassicPassword()) {
        authInfo.addCap(AuthDefs::VNC, VendorDefs::STANDARD, AuthDefs::SIG_VNC);
      }
    }
    m_output->writeUInt32(authInfo.getCapCount());
    authInfo.sendCaps(m_output);
    // Read the security type selected by the client.
    UINT32 clientAuthValue = m_input->readUInt32();
    if (!authInfo.includes(clientAuthValue)) {
      throw Exception(_T(""));
    }
    doAuth(clientAuthValue);
  } else {
    m_output->writeUInt32(0);
    if (hasNoLogonMethod()) {
      m_log->error(_T("Viewer refused: %s"), NO_LOGON_METHOD);
      throw AuthException(NO_LOGON_METHOD);
    }
    doAuth(AuthDefs::NONE);
  }
}

void RfbInitializer::doAuth(UINT32 authType)
{
  if (authType == AuthDefs::VNC) {
    doVncAuth();
  } else if (authType == AuthDefs::SSPI) {
    doSspiAuth();
  } else if (authType == AuthDefs::LONGPASS) {
    doLongPassAuth();
  } else if (authType == AuthDefs::SAVED_CREDENTIALS) {
    doSavedCredentialsAuth();
  } else if (authType == AuthDefs::SESSION_LOGON) {
    doSessionLogonAuth();
  } else if (authType == AuthDefs::NONE) {
    doAuthNone();
  } else {
    throw Exception(_T(""));
  }
  if (m_authUser.isEmpty()) {
    m_authUser.setString(authType == AuthDefs::NONE ? _T("(none)") : _T("(VNC password)"));
  }
  // Windows logons were checked already; anything else has no account.
  if (m_authAllowed && m_userToken == NULL && isUserSessionMode()) {
    StringStorage reason;
    checkUserSession(&m_authUser, &reason);
    m_log->message(_T("Logon of %s refused: %s"), m_authUser.getString(), reason.getString());
    throw AuthException(reason.getString());
  }
  // Perform additional work via a listener.
  m_extAuthListener->onCheckAccessControl(m_client);
  // Send authentication result.
  if (m_minorVerNum >= 8 || authType != AuthDefs::NONE) {
    m_output->writeUInt32(0); // FIXME: Use a named constant instead of 0.
  }
}

void RfbInitializer::doVncAuth()
{
  UINT8 challenge[16];
  srand((unsigned)time(0));
  for (int i = 0; i < sizeof(challenge); i++) {
    challenge[i] = rand() & 0xff;
  }

  m_output->writeFully(challenge, sizeof(challenge));
  UINT8 response[16];
  m_input->readFully(response, sizeof(response));
  // Checking for a ban after auth.
  checkForBan();

  // Comparing the challenge with the response.
  ServerConfig *srvConf = Configurator::getInstance()->getServerConfig();
  bool hasPrim = srvConf->hasPrimaryPassword();
  bool hasRdly = srvConf->hasReadOnlyPassword();

  if (!hasPrim && !hasRdly) {
    throw AuthException(_T("No VNC password is set on this server"));
  }

  // Classic VNC authentication only sees 8 characters, so passwords longer
  // than that are never checked here (they need AuthDefs::LONGPASS).
  UINT8 record[ServerConfig::PASSWORD_RECORD_SIZE];
  UINT8 classicPass[PasswordRecord::CLASSIC_PASSWORD_LENGTH];
  if (hasPrim) {
    srvConf->getPrimaryPassword(record);
    if (PasswordRecord::hasClassicPassword(record)) {
      PasswordRecord::getClassicPassword(record, classicPass);
      VncPassCrypt passCrypt;
      passCrypt.updatePlain(classicPass);
      if (passCrypt.challengeAndResponseIsValid(challenge, response)) {
        return;
      }
    }
  }
  if (hasRdly) {
    srvConf->getReadOnlyPassword(record);
    if (PasswordRecord::hasClassicPassword(record)) {
      PasswordRecord::getClassicPassword(record, classicPass);
      VncPassCrypt passCrypt;
      passCrypt.updatePlain(classicPass);
      if (passCrypt.challengeAndResponseIsValid(challenge, response)) {
        m_viewOnlyAuth = true;
        return;
      }
    }
  }
  failPasswordAuth();
}

void RfbInitializer::doLongPassAuth()
{
  ServerConfig *srvConf = Configurator::getInstance()->getServerConfig();
  bool hasPrim = srvConf->hasPrimaryPassword();
  bool hasRdly = srvConf->hasReadOnlyPassword();

  if (!hasPrim && !hasRdly) {
    throw AuthException(_T("No VNC password is set on this server"));
  }

  // Index 0 is the primary password if it exists, then the view-only one.
  UINT8 records[LongPassAuthDefs::MAX_PASSWORDS][ServerConfig::PASSWORD_RECORD_SIZE];
  bool viewOnly[LongPassAuthDefs::MAX_PASSWORDS];
  UINT8 count = 0;
  if (hasPrim) {
    srvConf->getPrimaryPassword(records[count]);
    viewOnly[count++] = false;
  }
  if (hasRdly) {
    srvConf->getReadOnlyPassword(records[count]);
    viewOnly[count++] = true;
  }

  UINT8 challenge[PasswordRecord::CHALLENGE_SIZE];
  PasswordRecord::generateRandom(challenge, sizeof(challenge));

  m_output->writeUInt8(count);
  for (UINT8 i = 0; i < count; i++) {
    UINT8 salt[PasswordRecord::SALT_SIZE];
    PasswordRecord::getSalt(records[i], salt);
    m_output->writeUInt32(PasswordRecord::getIterations(records[i]));
    m_output->writeFully(salt, sizeof(salt));
  }
  m_output->writeFully(challenge, sizeof(challenge));
  m_output->flush();

  UINT8 responses[LongPassAuthDefs::MAX_PASSWORDS][PasswordRecord::RESPONSE_SIZE];
  for (UINT8 i = 0; i < count; i++) {
    m_input->readFully(responses[i], PasswordRecord::RESPONSE_SIZE);
  }
  // Checking for a ban after auth.
  checkForBan();

  bool accepted = false;
  for (UINT8 i = 0; i < count && !accepted; i++) {
    if (PasswordRecord::checkResponse(records[i], challenge, responses[i])) {
      m_viewOnlyAuth = viewOnly[i];
      accepted = true;
    }
  }
  SecureZeroMemory(records, sizeof(records));
  if (!accepted) {
    failPasswordAuth();
  }
}

bool RfbInitializer::checkPassword(const StringStorage *password, bool *viewOnly)
{
  if (password->isEmpty() || password->getLength() > PasswordRecord::MAX_PASSWORD_LENGTH) {
    return false;
  }
  ServerConfig *srvConf = Configurator::getInstance()->getServerConfig();
  UINT8 record[ServerConfig::PASSWORD_RECORD_SIZE];
  bool matched = false;
  for (int i = 0; i < 2 && !matched; i++) {
    bool primary = i == 0;
    if (primary ? !srvConf->hasPrimaryPassword() : !srvConf->hasReadOnlyPassword()) {
      continue;
    }
    if (primary) {
      srvConf->getPrimaryPassword(record);
    } else {
      srvConf->getReadOnlyPassword(record);
    }
    UINT8 salt[PasswordRecord::SALT_SIZE];
    UINT8 key[PasswordRecord::KEY_SIZE];
    UINT8 challenge[PasswordRecord::CHALLENGE_SIZE];
    UINT8 response[PasswordRecord::RESPONSE_SIZE];
    PasswordRecord::getSalt(record, salt);
    PasswordRecord::deriveKey(password->getString(), salt, PasswordRecord::getIterations(record), key);
    PasswordRecord::generateRandom(challenge, sizeof(challenge));
    PasswordRecord::computeResponse(key, challenge, response);
    SecureZeroMemory(key, sizeof(key));
    if (PasswordRecord::checkResponse(record, challenge, response)) {
      *viewOnly = !primary;
      matched = true;
    }
  }
  SecureZeroMemory(record, sizeof(record));
  return matched;
}

bool RfbInitializer::checkCredentials(const StringStorage *user, const StringStorage *password,
                                      StringStorage *who, bool *viewOnly, StringStorage *reason,
                                      HANDLE *tokenOut)
{
  // The service accepts Windows logons only (see getAllowedAuth()).
  ServerConfig *srvConf = Configurator::getInstance()->getServerConfig();
  bool service = Configurator::getInstance()->getServiceFlag();
  bool windowsAuth = service || srvConf->isUsingWindowsAuthentication();
  bool vncAuth = !service && srvConf->isUsingAuthentication();
  if (!user->isEmpty()) {
    if (!windowsAuth) {
      reason->setString(_T("Windows logon is not enabled on this server"));
      return false;
    }
    return WindowsAccess::checkLogon(user, password, who, viewOnly, reason, 0, tokenOut);
  }
  who->setString(_T("(VNC password)"));
  if (!vncAuth) {
    reason->setString(_T("The server does not accept VNC passwords: enter a Windows user name"));
    return false;
  }
  if (!checkPassword(password, viewOnly)) {
    reason->setString(_T("Wrong password"));
    return false;
  }
  return true;
}

void RfbInitializer::doSavedCredentialsAuth()
{
  UINT32 blobSize = m_input->readUInt32();
  if (blobSize == 0 || blobSize > SavedCredentials::MAX_BLOB_SIZE) {
    throw AuthException(_T("The saved credentials are not valid"));
  }
  std::vector<UINT8> blob(blobSize);
  m_input->readFully(&blob.front(), blobSize);
  UINT32 idSize = m_input->readUInt32();
  if (idSize > SavedCredentials::MAX_TEXT_LENGTH) {
    throw AuthException(_T("The saved credentials are not valid"));
  }
  std::vector<char> idBytes(idSize + 1, 0);
  if (idSize > 0) {
    m_input->readFully(&idBytes.front(), idSize);
  }
  StringStorage machineId;
  Utf8StringStorage(&idBytes).toStringStorage(&machineId);
  checkForBan();

  StringStorage peerHost;
  m_client->getPeerHost(&peerHost);

  // Opened with this server's private key, for this MachineGuid and only
  // from the IP address they were made for.
  bool machineStore = Configurator::getInstance()->getServiceFlag();
  // Sealed with the self-signed certificate's key, whichever certificate
  // encrypts the connection.
  PCCERT_CONTEXT serverCert = TlsCertificate::find(TlsCertificate::SERVER, machineStore);
  if (serverCert == NULL) {
    throw AuthException(_T("The server has no certificate to open saved credentials"));
  }
  SavedCredentials::Contents contents;
  StringStorage reason;
  bool opened = SavedCredentials::open(serverCert, &blob, &machineId, &peerHost, &contents,
                                       &reason);
  CertFreeCertificateContext(serverCert);
  SecureZeroMemory(&blob.front(), blob.size());
  if (!opened) {
    contents.wipe();
    m_log->message(_T("Saved credentials from %s refused: %s"), peerHost.getString(),
                   reason.getString());
    throw AuthException(reason.getString());
  }

  // Then the same logons as typed credentials.
  bool viewOnly = false;
  StringStorage who;
  HANDLE token = NULL;
  bool accepted = checkCredentials(&contents.user, &contents.password, &who, &viewOnly, &reason,
                                   &token);
  if (!accepted) {
    contents.wipe();
    m_log->message(_T("Saved credentials from %s (computer %s) refused: %s"),
                   peerHost.getString(), machineId.getString(), reason.getString());
    m_extAuthListener->onAuthFailed(m_client);
    throw AuthException(reason.getString());
  }
  m_userToken = token;
  // The saved password can start the account's session if it has none.
  SessionCheck check = checkSessionAfterLogon(&who, &reason, &contents.password);
  contents.wipe();
  if (check != SESSION_OK) {
    m_log->message(_T("Logon of %s from %s refused: %s"), who.getString(), peerHost.getString(),
                   reason.getString());
    if (check == SESSION_SIGN_IN) {
      throw SignInNeededException(reason.getString());
    }
    throw AuthException(reason.getString());
  }
  m_viewOnlyAuth = viewOnly;
  m_authUser = who;
  m_log->message(_T("Logon of %s from %s with credentials saved on that computer succeeded (%s)"),
                 who.getString(), peerHost.getString(),
                 viewOnly ? _T("view-only") : _T("full control"));
}

void RfbInitializer::doSessionLogonAuth()
{
  // Two UTF-8 strings: the account and its password.
  StringStorage strings[2];
  for (int i = 0; i < 2; i++) {
    UINT32 length = m_input->readUInt32();
    if (length > 1024) {
      throw AuthException(_T("The user name or password is too long"));
    }
    // Ends with a null: Utf8StringStorage throws on an empty buffer.
    std::vector<char> bytes(length + 1, 0);
    if (length > 0) {
      m_input->readFully(&bytes.front(), length);
    }
    Utf8StringStorage utf8(&bytes);
    utf8.toStringStorage(&strings[i]);
    SecureZeroMemory(&bytes.front(), bytes.size());
  }
  checkForBan();
  StringStorage peerHost;
  m_client->getPeerHost(&peerHost);

  StringStorage who;
  StringStorage reason;
  bool viewOnly = false;
  HANDLE token = NULL;
  if (strings[0].isEmpty() ||
      !checkCredentials(&strings[0], &strings[1], &who, &viewOnly, &reason, &token)) {
    strings[1].setString(_T(""));
    if (strings[0].isEmpty()) {
      reason.setString(_T("Enter a Windows user name"));
    }
    m_log->message(_T("Windows logon of %s from %s for its session failed: %s"),
                   strings[0].getString(), peerHost.getString(), reason.getString());
    m_extAuthListener->onAuthFailed(m_client);
    throw AuthException(reason.getString());
  }
  m_userToken = token;
  SessionCheck check = checkSessionAfterLogon(&who, &reason, &strings[1]);
  strings[1].setString(_T(""));
  if (check != SESSION_OK) {
    m_log->message(_T("Logon of %s from %s refused: %s"), who.getString(), peerHost.getString(),
                   reason.getString());
    throw AuthException(reason.getString());
  }
  m_viewOnlyAuth = viewOnly;
  m_authUser = who;
  m_log->message(_T("Windows logon of %s from %s with its password succeeded (%s)"),
                 who.getString(), peerHost.getString(),
                 viewOnly ? _T("view-only") : _T("full control"));
}

void RfbInitializer::failPasswordAuth()
{
  // At this time we are sure that the client was typed an incorectly password.
  m_extAuthListener->onAuthFailed(m_client);

  StringStorage clientAddressStorage;
  m_client->getPeerHost(&clientAddressStorage);
  StringStorage errMess;
  errMess.format(_T("Authentication failed from %s"), clientAddressStorage.getString());

  throw AuthException(errMess.getString());
}

bool RfbInitializer::hasClassicPassword()
{
  ServerConfig *srvConf = Configurator::getInstance()->getServerConfig();
  UINT8 record[ServerConfig::PASSWORD_RECORD_SIZE];
  if (srvConf->hasPrimaryPassword()) {
    srvConf->getPrimaryPassword(record);
    if (PasswordRecord::hasClassicPassword(record)) {
      return true;
    }
  }
  if (srvConf->hasReadOnlyPassword()) {
    srvConf->getReadOnlyPassword(record);
    if (PasswordRecord::hasClassicPassword(record)) {
      return true;
    }
  }
  return false;
}

void RfbInitializer::doSspiAuth()
{
  StringStorage peerHost;
  m_client->getPeerHost(&peerHost);

  for (unsigned int attempt = 1; ; attempt++) {
    // Every attempt starts a fresh security context.
    SspiServerContext context;
    std::vector<UINT8> clientToken;
    std::vector<UINT8> serverToken;
    StringStorage reason;
    SspiServerContext::Status status;
    do {
      readSspiToken(&clientToken);
      if (clientToken.empty()) {
        throw AuthException(_T("Windows authentication was canceled by the viewer"));
      }
      status = context.accept(&clientToken, &serverToken, &reason);
      if (status == SspiServerContext::CONTINUE) {
        writeSspiToken(SspiAuthDefs::STATUS_CONTINUE, &serverToken);
      }
    } while (status == SspiServerContext::CONTINUE);

    if (status == SspiServerContext::COMPLETE) {
      StringStorage userName;
      context.getUserName(&userName);

      bool allowed = false;
      bool viewOnly = false;
      try {
        allowed = WindowsAccess::check(context.getToken(), &viewOnly, &reason);
      } catch (Exception &e) {
        m_log->error(_T("Windows authentication: %s"), e.getMessage());
        reason.format(_T("%s is not allowed to connect: %s"), userName.getString(),
                      e.getMessage());
      }

      if (allowed) {
        HANDLE token = NULL;
        if (DuplicateHandle(GetCurrentProcess(), context.getToken(), GetCurrentProcess(),
                            &token, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
          m_userToken = token;
        }
        StringStorage refusal;
        SessionCheck check = checkSessionAfterLogon(&userName, &refusal);
        if (check != SESSION_OK) {
          // Not a failed logon: the account is fine, its session is not.
          m_log->message(_T("Windows authentication of %s from %s succeeded, but: %s"),
                         userName.getString(), peerHost.getString(), refusal.getString());
          if (check == SESSION_SIGN_IN) {
            // The logon itself succeeded (the final token lets the viewer
            // check the server); the SecurityResult then asks it to sign in.
            writeSspiToken(SspiAuthDefs::STATUS_OK, &serverToken);
            throw SignInNeededException(refusal.getString());
          }
          writeSspiReason(SspiAuthDefs::STATUS_FAILED, refusal.getString());
          throw AuthException(refusal.getString());
        }
        m_viewOnlyAuth = viewOnly;
        m_authUser = userName;
        m_log->message(_T("Windows authentication of %s from %s succeeded (%s)"),
                       userName.getString(), peerHost.getString(),
                       viewOnly ? _T("view-only") : _T("full control"));
        writeSspiToken(SspiAuthDefs::STATUS_OK, &serverToken);
        return;
      }
    }

    m_log->message(_T("Windows authentication from %s failed (attempt %u): %s"),
                   peerHost.getString(), attempt, reason.getString());
    m_extAuthListener->onAuthFailed(m_client);

    if (attempt >= MAX_SSPI_ATTEMPTS || m_extAuthListener->onCheckForBan(m_client)) {
      writeSspiReason(SspiAuthDefs::STATUS_FAILED, reason.getString());
      throw AuthException(reason.getString());
    }
    writeSspiReason(SspiAuthDefs::STATUS_RETRY, reason.getString());
  }
}

void RfbInitializer::readSspiToken(std::vector<UINT8> *token)
{
  UINT32 length = m_input->readUInt32();
  if (length > SspiAuthDefs::MAX_MESSAGE_SIZE) {
    throw Exception(_T("Windows authentication token is too large"));
  }
  token->resize(length);
  if (length != 0) {
    m_input->readFully(&token->front(), length);
  }
}

void RfbInitializer::writeSspiToken(UINT8 status, const std::vector<UINT8> *token)
{
  m_output->writeUInt8(status);
  m_output->writeUInt32((UINT32)token->size());
  if (!token->empty()) {
    m_output->writeFully(&token->front(), token->size());
  }
  m_output->flush();
}

void RfbInitializer::writeSspiReason(UINT8 status, const TCHAR *reason)
{
  m_output->writeUInt8(status);
  m_output->writeUTF8(reason);
  m_output->flush();
}

void RfbInitializer::writeReasonString(const TCHAR *reason)
{
  AnsiStringStorage reasonAnsi(&StringStorage(reason));
  unsigned int reasonLen = (unsigned int)reasonAnsi.getLength();
  m_output->writeUInt32(reasonLen);
  m_output->writeFully(reasonAnsi.getString(), reasonLen);
}

void RfbInitializer::doAuthNone()
{
}

void RfbInitializer::initAuthenticate()
{
  try {
    // Determine effective security type from the configuration.
    ServerConfig *srvConf = Configurator::getInstance()->getServerConfig();
    bool vncAuth;
    bool windowsAuth;
    getAllowedAuth(&vncAuth, &windowsAuth);
    UINT32 primSecType = SecurityDefs::VNC;
    if (!vncAuth || !hasClassicPassword()) {
      // Long passwords and Windows authentication exist only inside the
      // Tight security type, so then there is no VNC-compatible type to offer.
      // No logon method at all is no entry, never "no authentication".
      primSecType = (vncAuth || windowsAuth || hasNoLogonMethod()) ? SecurityDefs::INVALID
                                                                  : SecurityDefs::NONE;
    }
    // Encryption also exists only inside the Tight security type.
    if (!m_transportEncrypted) {
      primSecType = SecurityDefs::INVALID;
    }
    // Here the protocol varies between versions 3.3 and 3.7+.
    if (m_minorVerNum >= 7) {
      // Send a list with two security types -- VNC-compatible security type
      // and a special code allowing to enable TightVNC protocol extensions.
      if (primSecType != SecurityDefs::INVALID) {
        m_output->writeUInt8(2);
        m_output->writeUInt8(primSecType);
      } else {
        m_output->writeUInt8(1);
      }
      m_output->writeUInt8(SecurityDefs::TIGHT);
      // Read what the client has actually selected.
      UINT8 clientSecType = m_input->readUInt8();
      if (clientSecType == SecurityDefs::TIGHT) {
        m_tightEnabled = true;
        doTightAuth();
      } else {
        if (clientSecType != primSecType || primSecType == SecurityDefs::INVALID) {
          throw Exception(_T("Security types do not match"));
        }
        doAuth(AuthDefs::convertFromSecurityType(clientSecType));
      }
    } else {
      if (primSecType == SecurityDefs::INVALID && hasNoLogonMethod()) {
        m_output->writeUInt32(SecurityDefs::INVALID);
        writeReasonString(NO_LOGON_METHOD);
        throw Exception(NO_LOGON_METHOD);
      }
      if (primSecType == SecurityDefs::INVALID) {
        const TCHAR *reason = _T("This server requires encryption, a password ")
                              _T("longer than 8 characters or Windows ")
                              _T("authentication, which need a newer SecureVNC viewer");
        m_output->writeUInt32(SecurityDefs::INVALID);
        writeReasonString(reason);
        throw Exception(reason);
      }
      // Just tell the client we will use the configured security type.
      m_output->writeUInt32(primSecType);
      doAuth(AuthDefs::convertFromSecurityType(primSecType));
    }
  } catch (AuthException &e) {
    // FIXME: The authentication result must be sent in protocols 3.3 and 3.7
    //        as well, unless the authentication was set to AuthDefs::NONE.
    if (m_minorVerNum >= 8) {
      AnsiStringStorage reason(&StringStorage(e.getMessage()));
      unsigned int reasonLen = (unsigned int)reason.getLength();
      _ASSERT(reasonLen == reason.getLength());

      m_output->writeUInt32(dynamic_cast<SignInNeededException *>(&e) != 0 ?
                            SecurityResultDefs::SIGN_IN_NEEDED : SecurityResultDefs::FAILED);
      m_output->writeUInt32(reasonLen);
      m_output->writeFully(reason.getString(), reasonLen);
    }
    throw;
  }
}

void RfbInitializer::readClientInit()
{
  m_shared = m_input->readUInt8() != 0;
}

void RfbInitializer::sendServerInit(const Dimension *dim,
                                    const PixelFormat *pf)
{
  m_output->writeUInt16((UINT16)dim->width);
  m_output->writeUInt16((UINT16)dim->height);
  // Pixel format
  m_output->writeUInt8((UINT8)pf->bitsPerPixel);
  m_output->writeUInt8((UINT8)pf->colorDepth);
  m_output->writeUInt8((UINT8)pf->bigEndian);
  m_output->writeUInt8(1);
  m_output->writeUInt16((UINT16)pf->redMax);
  m_output->writeUInt16((UINT16)pf->greenMax);
  m_output->writeUInt16((UINT16)pf->blueMax);
  m_output->writeUInt8((UINT8)pf->redShift);
  m_output->writeUInt8((UINT8)pf->greenShift);
  m_output->writeUInt8((UINT8)pf->blueShift);
  // Padding
  m_output->writeUInt8(0);
  m_output->writeUInt16(0);
}

const TCHAR RfbInitializer::RECORDING_NOTICE[] = _T("Session recordings enabled");

void RfbInitializer::sendDesktopName()
{
  StringStorage deskName;
  if (!Environment::getComputerName(&deskName)) {
    deskName.setString(DefaultNames::DEFAULT_COMPUTER_NAME);
  }
  // Viewers show the desktop name in their title: warn that the session is
  // recorded.
  if (Configurator::getInstance()->getServerConfig()->isRecordingEnabled()) {
    deskName.appendString(_T(" - "));
    deskName.appendString(RECORDING_NOTICE);
  }

  AnsiStringStorage ansiName(&deskName);
  unsigned int dnLen = (unsigned int)ansiName.getLength();
  _ASSERT(dnLen == ansiName.getLength());

  m_output->writeUInt32(dnLen);
  m_output->writeFully(ansiName.getString(), dnLen);
}

void RfbInitializer::sendInteractionCaps(const CapContainer *srvToClCaps,
                                         const CapContainer *clToSrvCaps,
                                         const CapContainer *encCaps)
{
  m_output->writeUInt16(srvToClCaps->getCapCount());
  m_output->writeUInt16(clToSrvCaps->getCapCount());
  m_output->writeUInt16(encCaps->getCapCount());
  m_output->writeUInt16(0); // Pad

  srvToClCaps->sendCaps(m_output);
  clToSrvCaps->sendCaps(m_output);
  encCaps->sendCaps(m_output);
}

unsigned int RfbInitializer::getProtocolMinorVersion(const char str[12])
{
  if ( str[0] != 'R' || str[1] != 'F' || str[2] != 'B' || str[3] != ' ' ||
       !isdigit(str[4]) || !isdigit(str[5]) || !isdigit(str[6]) ||
       str[7] != '.' ||
       !isdigit(str[8]) || !isdigit(str[9]) || !isdigit(str[10]) ||
       str[11] != '\n' ) {
    throw Exception(_T("Invalid format of the RFB version message"));
  }

  unsigned int majorVersion =
    (str[4] - '0') * 100 + (str[5] - '0') * 10 + (str[6] - '0');
  if (majorVersion != 3) {
    throw Exception(_T("Unsupported RFB protocol version requested"));
  }

  unsigned int minorVersion =
    (str[8] - '0') * 100 + (str[9] - '0') * 10 + (str[10] - '0');
  return minorVersion;
}

void RfbInitializer::checkForBan()
{
  if (m_extAuthListener->onCheckForBan(m_client)) {
    throw AuthException(_T("Your connection has been rejected"));
  }
}
