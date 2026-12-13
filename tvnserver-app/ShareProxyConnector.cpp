// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "ShareProxyConnector.h"
#include "RfbClientManager.h"
#include "server-config-lib/Configurator.h"
#include "network/socket/SocketStream.h"
#include "network/TlsChannel.h"
#include "network/TlsCertificate.h"
#include "rfb-sconn/WindowsAccess.h"
#include "network/SavedCredentials.h"
#include "network/socket/SocketAddressIPv4.h"
#include "ProxyRecordings.h"
#include "util/PasswordRecord.h"
#include "thread/AutoLock.h"
#include "io-lib/IOException.h"
#include "rfb-sconn/RdpSessionHost.h"
#include "win-system/Environment.h"
#include "win-system/SessionSelector.h"
#include <wincrypt.h>
#include <sstream>
#include <thread>

namespace {

const unsigned char FRAME_HELLO = 1;
const unsigned char FRAME_WELCOME = 2;
const unsigned char FRAME_REJECT = 3;
const unsigned char FRAME_POLL = 4;
const unsigned char FRAME_NONE = 5;
const unsigned char FRAME_SESSION_REQUEST = 6;
const unsigned char FRAME_SESSION_ACCEPT = 7;
const unsigned char FRAME_SESSION_DENY = 8;
const unsigned char FRAME_SESSION_END = 9;
const unsigned char FRAME_POLICY_UPDATE = 10;
const unsigned char FRAME_STREAM_HELLO = 11;
const unsigned char FRAME_OPTIONS = 12;

const size_t MAX_FRAME = 256 * 1024;
const char *const VERSION = "SecureVNC 1.2";

std::string toUtf8(const TCHAR *text)
{
  int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, 0, 0, 0, 0);
  if (size <= 1) return std::string();
  std::string out(size - 1, '\0');
  WideCharToMultiByte(CP_UTF8, 0, text, -1, &out[0], size, 0, 0);
  return out;
}

StringStorage fromUtf8(const std::string &text)
{
  if (text.empty()) return StringStorage(_T(""));
  int size = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), (int)text.size(), 0, 0);
  std::vector<WCHAR> buf(size + 1, 0);
  MultiByteToWideChar(CP_UTF8, 0, text.c_str(), (int)text.size(), &buf[0], size);
  return StringStorage(&buf[0]);
}

std::string normalizeThumbprint(const TCHAR *value)
{
  std::string out;
  for (const TCHAR *p = value; *p; p++) {
    TCHAR c = *p;
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) out += (char)c;
    else if (c >= 'a' && c <= 'f') out += (char)(c - 'a' + 'A');
  }
  return out;
}

std::string jsonBool(bool b) { return b ? "true" : "false"; }

std::string jsonUInt(unsigned int v)
{
  char buf[16];
  sprintf_s(buf, sizeof(buf), "%u", v);
  return buf;
}

// Splits ".7z .zip, .pdf" into normalized extensions.
std::vector<std::string> splitExtensions(const StringStorage *text)
{
  std::vector<std::string> out;
  std::string s = toUtf8(text->getString());
  std::string cur;
  for (size_t i = 0; i <= s.size(); i++) {
    char c = i < s.size() ? s[i] : ' ';
    if (c == ' ' || c == ',' || c == ';' || c == '\t') {
      if (!cur.empty()) {
        for (size_t j = 0; j < cur.size(); j++) cur[j] = (char)tolower((unsigned char)cur[j]);
        if (cur[0] != '.') cur = "." + cur;
        out.push_back(cur);
        cur.clear();
      }
    } else {
      cur += c;
    }
  }
  return out;
}

// TLS over a socket, owning the socket stream; RfbClient deletes it before
// the socket.
class ProxyTransport : public Channel
{
public:
  ProxyTransport(SocketIPv4 *socket) : m_stream(socket), m_tls(&m_stream) {}
  virtual ~ProxyTransport() {}
  TlsChannel *tls() { return &m_tls; }
  virtual size_t read(void *buffer, size_t len) throw(IOException) { return m_tls.read(buffer, len); }
  virtual size_t write(const void *buffer, size_t len) throw(IOException) { return m_tls.write(buffer, len); }
  virtual size_t available() { return m_tls.available(); }
  virtual void close() throw(Exception) { m_tls.close(); }
  virtual void flush() { m_tls.flush(); }

private:
  SocketStream m_stream;
  TlsChannel m_tls;
};

void readFully(Channel *channel, void *buffer, size_t len)
{
  char *p = (char *)buffer;
  while (len > 0) {
    size_t n = channel->read(p, len);
    if (n == 0) throw IOException(_T("The Share Proxy closed the connection"));
    p += n;
    len -= n;
  }
}

void writeFully(Channel *channel, const void *buffer, size_t len)
{
  const char *p = (const char *)buffer;
  while (len > 0) {
    size_t n = channel->write(p, len);
    if (n == 0) throw IOException(_T("Cannot write to the Share Proxy"));
    p += n;
    len -= n;
  }
}

// Checks a VNC password (application mode only), as SecureVNC Web Access
// does when the user name is left empty.
bool checkVncPassword(const StringStorage *password, bool *viewOnly)
{
  if (password->isEmpty() || password->getLength() > PasswordRecord::MAX_PASSWORD_LENGTH) {
    return false;
  }
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  struct Candidate { bool present; bool viewOnly; } candidates[2] = {
    { config->hasPrimaryPassword(), false },
    { config->hasReadOnlyPassword(), true },
  };
  for (int i = 0; i < 2; i++) {
    if (!candidates[i].present) continue;
    UINT8 record[PasswordRecord::SIZE];
    if (i == 0) config->getPrimaryPassword(record);
    else config->getReadOnlyPassword(record);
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
      *viewOnly = candidates[i].viewOnly;
      return true;
    }
  }
  return false;
}

} // namespace

// ---------------------------------------------------------------------------

ShareProxyConnector::ShareProxyConnector(ShareProxyManager *manager, const StringStorage *host,
                                         unsigned short port, const StringStorage *thumbprint,
                                         RfbClientManager *clients, ViewPortState *viewPort,
                                         bool runAsService, LogWriter *log)
: m_manager(manager),
  m_host(*host),
  m_port(port),
  m_thumbprint(*thumbprint),
  m_clients(clients),
  m_viewPort(viewPort),
  m_runAsService(runAsService),
  m_log(log),
  m_controlSocket(0),
  m_control(0),
  m_connected(false),
  m_requestThreads(0),
  m_status(_T("Connecting"))
{
  resume();
}

ShareProxyConnector::~ShareProxyConnector()
{
  terminate();
  wait();
  // Session requests still running use this object (a Windows sign-in can
  // take up to two minutes).
  while (InterlockedCompareExchange(&m_requestThreads, 0, 0) != 0) {
    Sleep(50);
  }
  reapRecordings(true);
}

// Deletes finished Recordings Viewer sessions (all of them when the
// connector stops).
void ShareProxyConnector::reapRecordings(bool all)
{
  std::vector<ProxyRecordingsSession *> done;
  {
    AutoLock l(&m_stateMutex);
    for (std::vector<ProxyRecordingsSession *>::iterator it = m_recordingsEnding.begin(); it != m_recordingsEnding.end();) {
      if (all || !(*it)->isActive()) {
        done.push_back(*it);
        it = m_recordingsEnding.erase(it);
      } else {
        it++;
      }
    }
    for (std::map<std::string, ProxyRecordingsSession *>::iterator it = m_recordings.begin(); it != m_recordings.end();) {
      if (all || !it->second->isActive()) {
        done.push_back(it->second);
        m_recordings.erase(it++);
      } else {
        it++;
      }
    }
  }
  for (size_t i = 0; i < done.size(); i++) delete done[i];
}

void ShareProxyConnector::onTerminate()
{
  m_sleeper.notify();
  AutoLock l(&m_stateMutex);
  if (m_controlSocket != 0) {
    try { m_controlSocket->shutdown(SD_BOTH); } catch (...) {}
    try { m_controlSocket->close(); } catch (...) {}
  }
}

void ShareProxyConnector::setStatus(const TCHAR *status, const TCHAR *link)
{
  {
    AutoLock l(&m_stateMutex);
    m_status.setString(status);
    if (link != 0) m_link.setString(link);
  }
  m_manager->onStatusChanged();
}

void ShareProxyConnector::getStatus(StringStorage *link, StringStorage *status)
{
  AutoLock l(&m_stateMutex);
  *link = m_link;
  status->format(_T("%s:%d: %s"), m_host.getString(), (int)m_port, m_status.getString());
}

int ShareProxyConnector::countLiveSessions()
{
  AutoLock l(&m_stateMutex);
  int count = 0;
  for (std::map<std::string, unsigned int>::iterator it = m_sessions.begin(); it != m_sessions.end();) {
    if (m_clients->isClientConnected(it->second)) {
      count++;
      it++;
    } else {
      m_sessions.erase(it++);
    }
  }
  return count;
}

bool ShareProxyConnector::hasLiveSession(const std::string &sessionId)
{
  AutoLock l(&m_stateMutex);
  std::map<std::string, unsigned int>::iterator it = m_sessions.find(sessionId);
  return it != m_sessions.end() && m_clients->isClientConnected(it->second);
}

void ShareProxyConnector::execute()
{
  DWORD backoff = 1000;
  while (!isTerminating()) {
    DWORD started = GetTickCount();
    try {
      runOnce();
    } catch (Exception &e) {
      if (!isTerminating()) {
        m_log->error(_T("Share Proxy %s:%d: %s"), m_host.getString(), (int)m_port, e.getMessage());
        if (m_status.isEqualTo(_T("Connected")) || m_status.isEqualTo(_T("Connecting"))) {
          StringStorage status;
          status.format(_T("Disconnected (%s)"), e.getMessage());
          setStatus(status.getString());
        }
      }
    } catch (std::exception &e) {
      m_log->error(_T("Share Proxy %s:%d: invalid message (%S)"), m_host.getString(), (int)m_port, e.what());
      setStatus(_T("Disconnected (invalid message)"));
    }
    {
      AutoLock l(&m_stateMutex);
      m_connected = false;
      delete m_control;
      m_control = 0;
      delete m_controlSocket;
      m_controlSocket = 0;
    }
    if (isTerminating()) break;
    // A connection that lasted resets the back-off (1 s to 60 s, with jitter).
    if (GetTickCount() - started > 60000) backoff = 1000;
    DWORD jitter = (DWORD)(GetTickCount() % 1000);
    m_sleeper.waitForEvent(backoff + jitter);
    backoff = backoff * 2 > 60000 ? 60000 : backoff * 2;
  }
}

Channel *ShareProxyConnector::connectToProxy(SocketIPv4 **socketOut, bool controlChannel)
{
  SocketIPv4 *socket = new SocketIPv4();
  ProxyTransport *transport = 0;
  try {
    socket->connect(m_host.getString(), m_port);
    socket->enableNaggleAlgorithm(false);
    if (controlChannel) {
      // The proxy answers every poll within its long-poll time (25 s): a
      // silent connection is dead.
      DWORD timeout = 90000;
      socket->setSocketOptions(SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    }
    transport = new ProxyTransport(socket);
    PCCERT_CONTEXT cert = TlsCertificate::getOrCreate(TlsCertificate::SERVER, m_runAsService);
    try {
      // TLS 1.3; Windows without it (Windows 10, Server 2019 and older) uses
      // TLS 1.2, which the proxy accepts only from addresses it allows
      // (Tls12 "Allow" and Tls12AllowedHosts in its settings).
      transport->tls()->startClient(cert, m_host.getString(),
                                    Environment::isTls13Supported() ? TlsChannel::TLS13_ONLY
                                                                    : TlsChannel::TLS13_PREFERRED);
    } catch (Exception &e) {
      CertFreeCertificateContext(cert);
      if (Environment::isTls13Supported()) throw;
      StringStorage message;
      message.format(_T("%s (this version of Windows has no TLS 1.3: the Share Proxy must allow TLS 1.2 ")
                     _T("from this server's address)"), e.getMessage());
      throw Exception(message.getString());
    } catch (...) {
      CertFreeCertificateContext(cert);
      throw;
    }
    CertFreeCertificateContext(cert);

    StringStorage peer;
    if (!transport->tls()->getPeerFingerprint(&peer) ||
        normalizeThumbprint(peer.getString()) != normalizeThumbprint(m_thumbprint.getString())) {
      StringStorage message;
      message.format(_T("the Share Proxy certificate (SHA-256 %s) does not match the pinned thumbprint"),
                     peer.getString());
      throw Exception(message.getString());
    }
  } catch (...) {
    delete transport;
    delete socket;
    throw;
  }
  *socketOut = socket;
  return transport;
}

void ShareProxyConnector::writeFrame(Channel *channel, unsigned char type, const std::string &json)
{
  if (json.size() > MAX_FRAME) throw Exception(_T("Share Proxy frame too large"));
  unsigned char header[5];
  header[0] = type;
  UINT32 len = (UINT32)json.size();
  header[1] = (unsigned char)(len >> 24);
  header[2] = (unsigned char)(len >> 16);
  header[3] = (unsigned char)(len >> 8);
  header[4] = (unsigned char)len;
  AutoLock l(&m_writeMutex);
  writeFully(channel, header, sizeof(header));
  writeFully(channel, json.data(), json.size());
  channel->flush();
}

unsigned char ShareProxyConnector::readFrame(Channel *channel, JsonValue *body)
{
  unsigned char header[5];
  readFully(channel, header, sizeof(header));
  UINT32 len = ((UINT32)header[1] << 24) | ((UINT32)header[2] << 16) | ((UINT32)header[3] << 8) | header[4];
  if (len > MAX_FRAME) throw Exception(_T("Share Proxy frame too large"));
  std::string text(len, '\0');
  if (len > 0) readFully(channel, &text[0], len);
  *body = len > 0 ? JsonValue::parse(text) : JsonValue();
  return header[0];
}

std::string ShareProxyConnector::optionsJson()
{
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  ServerConfig::ShareProxySettings sp;
  config->getShareProxySettings(&sp);
  std::vector<std::string> exts = splitExtensions(&sp.allowedExtensions);

  // Windows sessions: which one viewers see, and whether they may switch.
  int mode = SessionSelector::getMode();
  const char *modeName = mode == SessionSelector::MODE_FOLLOW_ACTIVE ? "follow" :
                         mode == SessionSelector::MODE_CONSOLE_ONLY ? "console" :
                         mode == SessionSelector::MODE_USER_SESSION ? "user" : "active";
  bool switching = true;
  std::string switchingNote;
  StringStorage switchingGroup;
  config->getSessionSwitchingGroup(&switchingGroup);
  if (!m_runAsService) {
    switching = false;
    switchingNote = "The server runs as an application in one session.";
  } else if (mode == SessionSelector::MODE_CONSOLE_ONLY) {
    switching = false;
    switchingNote = "The server shows only the console session.";
  } else if (config->isSessionSwitchingDisabled()) {
    switching = false;
    switchingNote = "Session switching is turned off on the server.";
  } else if (!switchingGroup.isEmpty()) {
    switchingNote = "Only members of \"" + toUtf8(switchingGroup.getString()) + "\" may switch sessions.";
  }

  std::ostringstream o;
  o << "{\"viewOnly\":" << jsonBool(config->isViewOnlyForced())
    << ",\"fileTransfer\":" << jsonBool(config->isFileTransfersEnabled())
    << ",\"clipboard\":" << jsonBool(!config->isClipboardDisabled())
    << ",\"multiControl\":" << jsonBool(sp.multiControl)
    << ",\"sessionSharing\":" << jsonBool(config->isSessionSharingAllowed())
    << ",\"promptLocalUser\":false"
    << ",\"allowRecordings\":" << jsonBool(sp.allowRecordings)
    << ",\"recordingEnabled\":" << jsonBool(config->isRecordingEnabled())
    << ",\"audio\":" << jsonBool(config->isAudioEnabled())
    << ",\"specialKeys\":" << jsonBool(!config->isCtrlAltDelBlocked())
    << ",\"sessionMode\":" << JsonValue::quote(modeName)
    << ",\"sessionSwitching\":" << jsonBool(switching)
    << ",\"sessionSwitchingNote\":" << JsonValue::quote(switchingNote)
    << ",\"maxSessions\":" << jsonUInt(sp.maxSessions)
    << ",\"maxFileMB\":" << jsonUInt(sp.maxFileMB)
    << ",\"controlRequestSeconds\":" << jsonUInt(sp.controlRequestSec)
    << ",\"shareUrlGraceMinutes\":" << jsonUInt(sp.shareUrlGraceMin)
    << ",\"allowedExtensions\":[";
  for (size_t i = 0; i < exts.size(); i++) {
    o << (i ? "," : "") << JsonValue::quote(exts[i]);
  }
  o << "]}";
  return o.str();
}

std::string ShareProxyConnector::helloJson()
{
  WCHAR name[256];
  DWORD size = sizeof(name) / sizeof(name[0]);
  if (!GetComputerNameExW(ComputerNameDnsFullyQualified, name, &size)) {
    size = sizeof(name) / sizeof(name[0]);
    GetComputerNameW(name, &size);
  }
  return std::string("{\"hostname\":") + JsonValue::quote(toUtf8(name)) +
         ",\"version\":" + JsonValue::quote(VERSION) +
         ",\"options\":" + optionsJson() + "}";
}

void ShareProxyConnector::sendOptions()
{
  AutoLock l(&m_stateMutex);
  if (!m_connected || m_control == 0) return;
  try {
    writeFrame(m_control, FRAME_OPTIONS, optionsJson());
  } catch (Exception &e) {
    m_log->error(_T("Share Proxy: cannot send settings: %s"), e.getMessage());
  }
}

void ShareProxyConnector::runOnce()
{
  setStatus(_T("Connecting"));
  SocketIPv4 *socket = 0;
  Channel *control = connectToProxy(&socket, true);
  {
    AutoLock l(&m_stateMutex);
    m_controlSocket = socket;
    m_control = control;
  }
  if (isTerminating()) return;

  writeFrame(control, FRAME_HELLO, helloJson());
  JsonValue body;
  unsigned char type = readFrame(control, &body);
  if (type == FRAME_REJECT) {
    std::string reason = body["reason"].str();
    StringStorage message = fromUtf8(body["message"].str());
    if (reason == "untrusted") {
      PCCERT_CONTEXT cert = TlsCertificate::getOrCreate(TlsCertificate::SERVER, m_runAsService);
      StringStorage own;
      TlsCertificate::getFingerprint(cert, &own);
      CertFreeCertificateContext(cert);
      m_log->message(_T("Share Proxy %s:%d is waiting for an administrator to approve this server ")
                     _T("(SHA-256 %s)"), m_host.getString(), (int)m_port, own.getString());
      StringStorage status;
      status.format(_T("Untrusted: waiting for approval (this server's SHA-256: %s)"), own.getString());
      setStatus(status.getString());
    } else {
      StringStorage status;
      status.format(_T("Rejected: %s"), message.getString());
      setStatus(status.getString());
    }
    // Ask again in a minute (approval happens on the proxy).
    m_sleeper.waitForEvent(60000);
    return;
  }
  if (type != FRAME_WELCOME) {
    throw Exception(_T("unexpected answer from the Share Proxy"));
  }
  StringStorage link = fromUtf8(body["link"].str());
  if (!body["linkEnabled"].boolean(true)) link.setString(_T("(link disabled on the proxy)"));
  {
    AutoLock l(&m_stateMutex);
    m_connected = true;
  }
  setStatus(_T("Connected"), link.getString());
  m_log->message(_T("Share Proxy %s:%d: connected; share link %s"), m_host.getString(), (int)m_port,
                 link.getString());

  writeFrame(control, FRAME_POLL, "{}");
  while (!isTerminating()) {
    type = readFrame(control, &body);
    switch (type) {
    case FRAME_NONE:
      reapRecordings(false);
      writeFrame(control, FRAME_POLL, "{}");
      break;
    case FRAME_SESSION_REQUEST:
      startSessionRequest(body);
      writeFrame(control, FRAME_POLL, "{}");
      break;
    case FRAME_SESSION_END:
      onSessionEnd(body);
      break;
    case FRAME_POLICY_UPDATE:
      onPolicyUpdate(body);
      break;
    default:
      throw Exception(_T("unexpected frame from the Share Proxy"));
    }
  }
}

void ShareProxyConnector::startSessionRequest(const JsonValue &request)
{
  InterlockedIncrement(&m_requestThreads);
  try {
    std::thread([this, request]() {
      try {
        onSessionRequest(request);
      } catch (Exception &e) {
        m_log->error(_T("Share Proxy session request failed: %s"), e.getMessage());
        try {
          deny(request["sessionId"].str(), "The server could not start the session.");
        } catch (...) {
        }
      } catch (...) {
        m_log->error(_T("Share Proxy session request failed"));
      }
      InterlockedDecrement(&m_requestThreads);
    }).detach();
  } catch (...) {
    InterlockedDecrement(&m_requestThreads);
    deny(request["sessionId"].str(), "The server could not start the session.");
  }
}

void ShareProxyConnector::sendControl(unsigned char type, const std::string &json)
{
  // The lock keeps the channel from being deleted while a request thread
  // writes to it; a closed channel drops the frame.
  AutoLock l(&m_stateMutex);
  if (m_control == 0) return;
  writeFrame(m_control, type, json);
}

void ShareProxyConnector::deny(const std::string &sessionId, const std::string &message)
{
  sendControl(FRAME_SESSION_DENY,
              std::string("{\"sessionId\":") + JsonValue::quote(sessionId) +
              ",\"message\":" + JsonValue::quote(message) + "}");
}

bool ShareProxyConnector::prepareUserSession(const StringStorage *userName, const StringStorage *password,
                                             std::vector<BYTE> *sid, StringStorage *reason)
{
  if (!m_runAsService || SessionSelector::getMode() != SessionSelector::MODE_USER_SESSION) {
    return true;
  }
  if (!WindowsAccess::lookupAccountSid(userName->getString(), sid) || sid->empty()) {
    reason->format(_T("The server cannot find the Windows account %s."), userName->getString());
    return false;
  }
  DWORD sessionId = 0;
  StringStorage prompt;
  bool found = SessionSelector::findUserSession((PSID)&sid->front(), userName->getString(), &sessionId,
                                                reason, m_log, &prompt);
  if (!found && !prompt.isEmpty() && !password->isEmpty()) {
    // No session yet: start (or reconnect) it, as for the web logon.
    m_log->message(_T("Share Proxy: starting the Windows session of %s"), userName->getString());
    found = RdpSessionHost::signIn((PSID)&sid->front(), userName->getString(), password->getString(),
                                   reason, m_log) &&
            SessionSelector::findUserSession((PSID)&sid->front(), userName->getString(), &sessionId,
                                             reason, m_log);
  }
  return found && SessionSelector::mayJoin(userName->getString(), sessionId, reason);
}

bool ShareProxyConnector::logonCredentials(const JsonValue &logon, StringStorage *user,
                                           StringStorage *password, StringStorage *reason)
{
  std::string hex = logon["credentials"].str();
  if (logon["method"].str() != "saved" || hex.empty()) {
    *user = fromUtf8(logon["user"].str());
    *password = fromUtf8(logon["password"].str());
    return true;
  }
  std::vector<UINT8> blob;
  StringStorage hexText = fromUtf8(hex);
  if (hex.size() > SavedCredentials::MAX_BLOB_SIZE * 2 || !SavedCredentials::fromHex(&hexText, &blob) ||
      blob.empty()) {
    reason->setString(_T("The saved credentials from the .vnc file are not valid."));
    return false;
  }
  StringStorage machineId = fromUtf8(logon["machineId"].str());
  StringStorage address;
  {
    AutoLock l(&m_stateMutex);
    SocketAddressIPv4 peer;
    if (m_controlSocket != 0 && m_controlSocket->getPeerAddr(&peer)) {
      peer.toString(&address);
    }
  }
  PCCERT_CONTEXT serverCert = TlsCertificate::find(TlsCertificate::SERVER, m_runAsService);
  if (serverCert == NULL) {
    reason->setString(_T("The server has no certificate to open saved credentials."));
    return false;
  }
  SavedCredentials::Contents contents;
  bool opened = SavedCredentials::open(serverCert, &blob, &machineId, &address, &contents, reason);
  CertFreeCertificateContext(serverCert);
  SecureZeroMemory(&blob.front(), blob.size());
  if (!opened) {
    contents.wipe();
    m_log->message(_T("Share Proxy: saved credentials from the proxy at %s (computer %s) refused: %s"),
                   address.getString(), machineId.getString(), reason->getString());
    return false;
  }
  *user = contents.user;
  *password = contents.password;
  contents.wipe();
  return true;
}

void ShareProxyConnector::onSessionRequest(const JsonValue &request)
{
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  ServerConfig::ShareProxySettings sp;
  config->getShareProxySettings(&sp);
  std::string sessionId = request["sessionId"].str();
  std::string streamToken = request["streamToken"].str();
  if (sessionId.empty() || sessionId.size() > 64 || streamToken.empty() || streamToken.size() > 128) {
    throw Exception(_T("invalid session request"));
  }
  if (!sp.enabled) {
    deny(sessionId, "Share Proxy is turned off on this server.");
    return;
  }
  StringStorage proxyUser = fromUtf8(request["user"]["name"].str());
  const JsonValue &perms = request["permissions"];
  const JsonValue &logon = request["logon"];
  std::string method = logon["method"].str();

  reapRecordings(false);
  if (request["mode"].str() == "recordings") {
    startRecordingsSession(sessionId, streamToken, logon, proxyUser, sp);
    return;
  }

  bool control = request["mode"].str() == "control" && perms["control"].boolean();
  StringStorage userName;
  std::vector<BYTE> userSid;
  bool groupViewOnly = false;

  bool service = Configurator::getInstance()->getServiceFlag();
  if (method == "prompted" && logon["user"].str().empty() && !service &&
      config->isUsingAuthentication()) {
    // Application mode with a VNC password: an empty user name means the
    // password is the VNC password (as on the web logon page).
    StringStorage password = fromUtf8(logon["password"].str());
    bool ok = checkVncPassword(&password, &groupViewOnly);
    SecureZeroMemory((void *)password.getString(), password.getLength() * sizeof(TCHAR));
    if (!ok) {
      deny(sessionId, "Wrong password.");
      return;
    }
    userName.setString(_T("(VNC password)"));
  } else if (method == "prompted" || method == "saved") {
    if (!service && !config->isUsingWindowsAuthentication()) {
      deny(sessionId, "Windows logon is not enabled on this server.");
      return;
    }
    StringStorage user, password, reason;
    if (!logonCredentials(logon, &user, &password, &reason)) {
      deny(sessionId, toUtf8(reason.getString()));
      return;
    }
    bool ok = WindowsAccess::checkLogon(&user, &password, &userName, &groupViewOnly, &reason);
    // "Connect like Remote Desktop Connection": the account's own session,
    // started with this password when there is none.
    ok = ok && prepareUserSession(&userName, &password, &userSid, &reason);
    SecureZeroMemory((void *)password.getString(), password.getLength() * sizeof(TCHAR));
    if (!ok) {
      m_log->message(_T("Share Proxy: logon of %s for %s refused: %s"), user.getString(),
                     proxyUser.getString(), reason.getString());
      deny(sessionId, toUtf8(reason.getString()));
      return;
    }
  } else if (method == "share") {
    if (!config->isSessionSharingAllowed()) {
      deny(sessionId, "Session sharing is turned off on this server.");
      return;
    }
    if (!m_manager || !hasLiveSession(logon["parentSessionId"].str())) {
      deny(sessionId, "The shared session has ended.");
      return;
    }
    userName.format(_T("%s (shared view)"), proxyUser.getString());
    control = false;
  } else if (method == "passthrough") {
    deny(sessionId, "Passthrough authentication using Kerberos delegation has not been configured on this proxy server.");
    return;
  } else {
    deny(sessionId, "Unknown logon method.");
    return;
  }

  if (m_manager->countLiveSessions() >= (int)sp.maxSessions) {
    deny(sessionId, "This server has reached its limit of proxied viewers.");
    return;
  }

  ProxySessionPolicy policy;
  policy.fileTransfer = control && perms["fileTransfer"].boolean();
  policy.clipboardToServer = control && perms["clipboardToServer"].boolean();
  policy.clipboardToClient = perms["clipboardToClient"].boolean();
  policy.sessionSwitch = control && perms["sessionSwitch"].boolean();
  // Audio: the server must allow it as well (RfbClient checks).
  policy.audio = perms["audio"].boolean();
  policy.sessionId = fromUtf8(sessionId);
  policy.userSid = userSid;
  // One word for the accept prompt's command line, where it is also quoted:
  // no spaces, tabs, line breaks, other control characters or quotes.
  StringStorage label;
  label.format(_T("%s/ShareProxy"), proxyUser.getString());
  std::vector<TCHAR> chars(label.getString(), label.getString() + label.getLength() + 1);
  for (size_t i = 0; i + 1 < chars.size(); i++) {
    TCHAR c = chars[i];
    if (c <= _T(' ') || c == 0x7F || c == _T('"') || (c >= 0x80 && c <= 0x9F) ||
        c == 0x85 || c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200F) ||
        c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000 ||
        c == 0xFEFF) {
      chars[i] = _T('_');
    }
  }
  policy.label.setString(&chars[0]);

  // Accept, then open the session's own connection.
  {
    sendControl(FRAME_SESSION_ACCEPT,
               std::string("{\"sessionId\":") + JsonValue::quote(sessionId) +
               ",\"userName\":" + JsonValue::quote(toUtf8(userName.getString())) + "}");
  }
  SocketIPv4 *socket = 0;
  Channel *stream = connectToProxy(&socket, false);
  try {
    writeFrame(stream, FRAME_STREAM_HELLO,
               std::string("{\"sessionId\":") + JsonValue::quote(sessionId) +
               ",\"token\":" + JsonValue::quote(streamToken) + "}");
  } catch (...) {
    delete stream;
    delete socket;
    throw;
  }
  bool viewOnly = !control || groupViewOnly;
  StringStorage displayName;
  displayName.format(_T("%s (via Share Proxy as %s)"), userName.getString(), proxyUser.getString());
  m_log->message(_T("Share Proxy session %S: %s, %s, file transfer %s"), sessionId.c_str(),
                 displayName.getString(), viewOnly ? _T("view-only") : _T("full control"),
                 policy.fileTransfer ? _T("allowed") : _T("off"));
  unsigned int id = m_clients->addNewProxyConnection(socket, stream, m_viewPort, viewOnly,
                                                     displayName.getString(), &policy);
  AutoLock l(&m_stateMutex);
  m_sessions[sessionId] = id;
}

// The proxy's web Recordings Viewer (decision D27): screenshots this server
// saved, for an account in ShareProxyRecordingsGroup, read-only.
void ShareProxyConnector::startRecordingsSession(const std::string &sessionId, const std::string &streamToken,
                                                 const JsonValue &logon, const StringStorage &proxyUser,
                                                 const ServerConfig::ShareProxySettings &sp)
{
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  if (!sp.allowRecordings) {
    deny(sessionId, "This server does not share its recordings with the Share Proxy.");
    return;
  }
  if (!config->isRecordingEnabled()) {
    deny(sessionId, "Session recording is off on this server.");
    return;
  }
  std::string method = logon["method"].str();
  bool blob = method == "saved" && !logon["credentials"].str().empty();
  if ((method != "prompted" && method != "saved") || (logon["user"].str().empty() && !blob)) {
    deny(sessionId, "Log on with a Windows account to view this server's recordings.");
    return;
  }
  StringStorage user, password, who, reason;
  if (!logonCredentials(logon, &user, &password, &reason)) {
    deny(sessionId, toUtf8(reason.getString()));
    return;
  }
  if (user.isEmpty()) {
    SecureZeroMemory((void *)password.getString(), password.getLength() * sizeof(TCHAR));
    deny(sessionId, "Log on with a Windows account to view this server's recordings.");
    return;
  }
  bool viewOnly = true;
  bool ok = WindowsAccess::checkLogon(&user, &password, &who, &viewOnly, &reason, sp.recordingsGroup.getString());
  SecureZeroMemory((void *)password.getString(), password.getLength() * sizeof(TCHAR));
  if (!ok) {
    m_log->message(_T("Share Proxy: recordings logon of %s for %s refused: %s"), user.getString(),
                   proxyUser.getString(), reason.getString());
    if (!who.isEmpty()) {
      // Logged on, but not in the recordings group.
      reason.format(_T("%s may not view this server's recordings."), who.getString());
    }
    deny(sessionId, toUtf8(reason.getString()));
    return;
  }
  {
    sendControl(FRAME_SESSION_ACCEPT,
               std::string("{\"sessionId\":") + JsonValue::quote(sessionId) +
               ",\"userName\":" + JsonValue::quote(toUtf8(who.getString())) + "}");
  }
  SocketIPv4 *socket = 0;
  Channel *stream = connectToProxy(&socket, false);
  try {
    writeFrame(stream, FRAME_STREAM_HELLO,
               std::string("{\"sessionId\":") + JsonValue::quote(sessionId) +
               ",\"token\":" + JsonValue::quote(streamToken) + "}");
  } catch (...) {
    delete stream;
    delete socket;
    throw;
  }
  StringStorage label;
  label.format(_T("%s (via Share Proxy as %s)"), who.getString(), proxyUser.getString());
  ProxyRecordingsSession *session = new ProxyRecordingsSession(socket, stream, label.getString(), m_log);
  AutoLock l(&m_stateMutex);
  m_recordings[sessionId] = session;
}

void ShareProxyConnector::onSessionEnd(const JsonValue &body)
{
  std::string sessionId = body["sessionId"].str();
  ProxyRecordingsSession *recordings = 0;
  {
    AutoLock l(&m_stateMutex);
    std::map<std::string, ProxyRecordingsSession *>::iterator rec = m_recordings.find(sessionId);
    if (rec != m_recordings.end()) {
      recordings = rec->second;
      m_recordings.erase(rec);
    }
  }
  if (recordings != 0) {
    m_log->message(_T("Share Proxy ended Recordings Viewer session %S (%S)"), sessionId.c_str(), body["reason"].str().c_str());
    // Never wait here: this is the control channel's thread. The session's
    // thread ends when its stream closes; reapRecordings() deletes it then.
    recordings->terminate();
    AutoLock l(&m_stateMutex);
    m_recordingsEnding.push_back(recordings);
    return;
  }
  unsigned int id = 0;
  {
    AutoLock l(&m_stateMutex);
    std::map<std::string, unsigned int>::iterator it = m_sessions.find(sessionId);
    if (it == m_sessions.end()) return;
    id = it->second;
    m_sessions.erase(it);
  }
  m_log->message(_T("Share Proxy ended session %S (%S)"), sessionId.c_str(), body["reason"].str().c_str());
  m_clients->disconnectClient(id);
}

void ShareProxyConnector::onPolicyUpdate(const JsonValue &body)
{
  std::string sessionId = body["sessionId"].str();
  unsigned int id = 0;
  {
    AutoLock l(&m_stateMutex);
    std::map<std::string, unsigned int>::iterator it = m_sessions.find(sessionId);
    if (it == m_sessions.end()) return;
    id = it->second;
  }
  if (!body["control"].boolean(true)) {
    try {
      m_clients->setClientViewOnly(id, true);
      m_log->message(_T("Share Proxy made session %S view-only"), sessionId.c_str());
    } catch (Exception &e) {
      m_log->error(_T("Share Proxy policy update: %s"), e.getMessage());
    }
  }
}

// ---------------------------------------------------------------------------

ShareProxyManager::ShareProxyManager(RfbClientManager *clients, bool runAsService, LogWriter *log)
: m_clients(clients), m_runAsService(runAsService), m_log(log), m_appliedEnabled(false)
{
}

ShareProxyManager::~ShareProxyManager()
{
  stopAll();
}

void ShareProxyManager::stopAll()
{
  std::vector<ShareProxyConnector *> connectors;
  {
    AutoLock l(&m_mutex);
    connectors.swap(m_connectors);
  }
  for (size_t i = 0; i < connectors.size(); i++) {
    delete connectors[i];
  }
}

void ShareProxyManager::reload()
{
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  ServerConfig::ShareProxySettings sp;
  config->getShareProxySettings(&sp);

  bool restart;
  {
    AutoLock l(&m_mutex);
    restart = sp.enabled != m_appliedEnabled || !sp.hosts.isEqualTo(&m_appliedHosts);
  }
  if (!restart) {
    // Same proxies: just tell them about the new settings.
    AutoLock l(&m_mutex);
    for (size_t i = 0; i < m_connectors.size(); i++) m_connectors[i]->sendOptions();
    return;
  }
  stopAll();
  AutoLock l(&m_mutex);
  m_appliedEnabled = sp.enabled;
  m_appliedHosts = sp.hosts;
  if (!sp.enabled) {
    config->setShareProxyRuntime(_T(""), _T("Disabled"));
    return;
  }
  // "host:port=SHA256;host2:port=SHA256"
  std::string all = toUtf8(sp.hosts.getString());
  size_t start = 0;
  while (start <= all.size()) {
    size_t end = all.find(';', start);
    if (end == std::string::npos) end = all.size();
    std::string entry = all.substr(start, end - start);
    start = end + 1;
    size_t eq = entry.find('=');
    if (entry.find_first_not_of(" \t") == std::string::npos) continue;
    if (eq == std::string::npos) {
      m_log->error(_T("Share Proxy entry '%S' has no thumbprint (host:port=SHA256)"), entry.c_str());
      continue;
    }
    std::string hostPort = entry.substr(0, eq);
    std::string thumb = entry.substr(eq + 1);
    unsigned short port = 5700;  // the proxy's default ChannelPort
    size_t colon = hostPort.rfind(':');
    if (colon != std::string::npos && hostPort.find(']') == std::string::npos) {
      port = (unsigned short)atoi(hostPort.substr(colon + 1).c_str());
      hostPort = hostPort.substr(0, colon);
    }
    while (!hostPort.empty() && hostPort[0] == ' ') hostPort.erase(0, 1);
    while (!hostPort.empty() && hostPort[hostPort.size() - 1] == ' ') hostPort.erase(hostPort.size() - 1);
    StringStorage host = fromUtf8(hostPort);
    StringStorage thumbprint = fromUtf8(thumb);
    if (normalizeThumbprint(thumbprint.getString()).size() != 64) {
      m_log->error(_T("Share Proxy %s: the thumbprint must be a SHA-256 value (64 hex digits)"), host.getString());
      continue;
    }
    m_log->message(_T("Share Proxy: connecting out to %s:%d"), host.getString(), (int)port);
    m_connectors.push_back(new ShareProxyConnector(this, &host, port, &thumbprint, m_clients,
                                                   &m_viewPort, m_runAsService, m_log));
  }
  if (m_connectors.empty()) {
    config->setShareProxyRuntime(_T(""), _T("No valid Share Proxy configured"));
  }
}

void ShareProxyManager::onStatusChanged()
{
  StringStorage links, statuses;
  {
    AutoLock l(&m_mutex);
    for (size_t i = 0; i < m_connectors.size(); i++) {
      StringStorage link, status;
      m_connectors[i]->getStatus(&link, &status);
      if (!link.isEmpty()) {
        if (!links.isEmpty()) links.appendString(_T(" | "));
        links.appendString(link.getString());
      }
      if (!statuses.isEmpty()) statuses.appendString(_T(" | "));
      statuses.appendString(status.getString());
    }
  }
  Configurator::getInstance()->getServerConfig()->setShareProxyRuntime(links.getString(), statuses.getString());
}

int ShareProxyManager::countLiveSessions()
{
  AutoLock l(&m_mutex);
  int count = 0;
  for (size_t i = 0; i < m_connectors.size(); i++) count += m_connectors[i]->countLiveSessions();
  return count;
}
