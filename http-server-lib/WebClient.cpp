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

#include "WebClient.h"
#include "win-system/SessionSelector.h"
#include "rfb-sconn/RdpSessionHost.h"
#include "WebSocketChannel.h"
#include "WebContent.h"

#include "server-config-lib/Configurator.h"
#include "server-config-lib/WebTotp.h"
#include "rfb-sconn/WindowsAccess.h"
#include "util/PasswordRecord.h"
#include "util/AnsiStringStorage.h"

#include <wincrypt.h>
#include <vector>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")

#ifndef CRYPT_STRING_NOCRLF
#define CRYPT_STRING_NOCRLF 0x40000000
#endif

static const char SESSION_COOKIE[] = "TVNSESSION";
static const char SHARE_PATH[] = "/share/";
static const char SHARE_QUERY[] = "share=";
static const size_t MAX_HEADER_SIZE = 16 * 1024;
static const size_t MAX_BODY_SIZE = 8 * 1024;
static const size_t MAX_CREDENTIAL_LENGTH = 256;
// With authenticator codes on, a failed logon does not say whether the
// password or the code was wrong.
static const char TOTP_LOGON_FAILED[] = "Wrong user name, password or authenticator code.";

//
// Helpers.
//

static std::string toLower(const std::string &s)
{
  std::string result(s);
  for (size_t i = 0; i < result.size(); i++) {
    result[i] = (char)tolower((unsigned char)result[i]);
  }
  return result;
}

static std::string trim(const std::string &s)
{
  size_t begin = s.find_first_not_of(" \t");
  if (begin == std::string::npos) {
    return std::string();
  }
  size_t end = s.find_last_not_of(" \t");
  return s.substr(begin, end - begin + 1);
}

static std::string htmlEscape(const std::string &s)
{
  std::string result;
  for (size_t i = 0; i < s.size(); i++) {
    switch (s[i]) {
    case '&': result += "&amp;"; break;
    case '<': result += "&lt;"; break;
    case '>': result += "&gt;"; break;
    case '"': result += "&quot;"; break;
    case '\'': result += "&#39;"; break;
    default: result += s[i]; break;
    }
  }
  return result;
}

static std::string toUtf8(const std::wstring &s)
{
  if (s.empty()) {
    return std::string();
  }
  int size = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0, NULL, NULL);
  std::string result(size, 0);
  WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), &result[0], size, NULL, NULL);
  return result;
}

static std::wstring fromUtf8(const std::string &s)
{
  if (s.empty()) {
    return std::wstring();
  }
  int size = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
  std::wstring result(size, 0);
  MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &result[0], size);
  return result;
}

static std::string toUtf8(const StringStorage *s)
{
#ifdef UNICODE
  return toUtf8(std::wstring(s->getString()));
#else
  AnsiStringStorage ansi(s);
  return std::string(ansi.getString());
#endif
}

static StringStorage toStorage(const std::string &utf8)
{
  std::wstring wide = fromUtf8(utf8);
#ifdef UNICODE
  return StringStorage(wide.c_str());
#else
  return StringStorage(std::string(wide.begin(), wide.end()).c_str());
#endif
}

static void wipe(std::string *s)
{
  if (!s->empty()) {
    SecureZeroMemory(&(*s)[0], s->size());
  }
  s->clear();
}

static void wipe(std::wstring *s)
{
  if (!s->empty()) {
    SecureZeroMemory(&(*s)[0], s->size() * sizeof(wchar_t));
  }
  s->clear();
}

// Decodes application/x-www-form-urlencoded data.
static void parseForm(const std::string &body, std::map<std::string, std::string> *fields)
{
  size_t pos = 0;
  while (pos <= body.size()) {
    size_t end = body.find('&', pos);
    if (end == std::string::npos) {
      end = body.size();
    }
    std::string pair = body.substr(pos, end - pos);
    size_t eq = pair.find('=');
    std::string name = pair.substr(0, eq);
    std::string encoded = eq == std::string::npos ? std::string() : pair.substr(eq + 1);
    std::string value;
    for (size_t i = 0; i < encoded.size(); i++) {
      char c = encoded[i];
      if (c == '+') {
        value += ' ';
      } else if (c == '%' && i + 2 < encoded.size()) {
        char hex[3] = { encoded[i + 1], encoded[i + 2], 0 };
        value += (char)strtol(hex, NULL, 16);
        i += 2;
      } else {
        value += c;
      }
    }
    (*fields)[name] = value;
    wipe(&encoded);
    wipe(&pair);
    pos = end + 1;
  }
}

//
// WebClient.
//

WebClient::WebClient(SocketIPv4 *socket, WebServer *server, LogWriter *log)
: TcpClientThread(socket),
  m_server(server),
  m_log(log),
  m_socketStream(0),
  m_tls(0)
{
}

WebClient::~WebClient()
{
  if (Thread::isActive()) {
    Thread::wait();
  }
  delete m_tls;
  delete m_socketStream;
}

void WebClient::onTerminate()
{
  // After a WebSocket hand-over the socket belongs to the RFB session.
  if (m_socket != 0) {
    TcpClientThread::onTerminate();
  }
}

void WebClient::execute()
{
  try {
    handleConnection();
  } catch (Exception &e) {
    m_log->debug(_T("Web connection from %s: %s"), m_peerHost.getString(), e.getMessage());
  }
  m_server->onClientFinished();
}

void WebClient::handleConnection()
{
  SocketAddressIPv4 peerAddress;
  m_socket->getPeerAddr(&peerAddress);
  peerAddress.toString(&m_peerHost);

  m_socketStream = new SocketStream(m_socket);
  m_tls = new TlsChannel(m_socketStream);
  // HTTPS only: a plain HTTP request fails here and gets no answer.
  // TLS 1.3 only, unless the administrator also allowed TLS 1.2 for older
  // browsers (Web Access tab, WebAccessAllowTls12).
  bool allowTls12 = Configurator::getInstance()->getServerConfig()->isWebTls12Allowed();
  m_tls->startServer(m_server->getCertificate(), false,
                     allowTls12 ? TlsChannel::TLS13_PREFERRED : TlsChannel::TLS13_ONLY);
  if (allowTls12 && !m_tls->isTls13()) {
    m_log->message(_T("Web access: the browser at %s connected with TLS 1.2 (allowed on the Web Access tab)"),
                   m_peerHost.getString());
  }

  Request request;
  if (!readRequest(&request)) {
    sendError(400, "Bad Request");
    return;
  }
  route(&request);
}

bool WebClient::readRequest(Request *request)
{
  std::string data;
  size_t headerEnd;
  char buffer[4096];
  while ((headerEnd = data.find("\r\n\r\n")) == std::string::npos) {
    if (data.size() > MAX_HEADER_SIZE) {
      return false;
    }
    size_t n = m_tls->read(buffer, sizeof(buffer));
    data.append(buffer, n);
  }

  size_t lineEnd = data.find("\r\n");
  std::string requestLine = data.substr(0, lineEnd);
  size_t sp1 = requestLine.find(' ');
  size_t sp2 = requestLine.find(' ', sp1 + 1);
  if (sp1 == std::string::npos || sp2 == std::string::npos) {
    return false;
  }
  request->method = requestLine.substr(0, sp1);
  request->path = requestLine.substr(sp1 + 1, sp2 - sp1 - 1);
  size_t query = request->path.find('?');
  if (query != std::string::npos) {
    request->query = request->path.substr(query + 1);
    request->path.erase(query);
  }

  size_t pos = lineEnd + 2;
  while (pos < headerEnd) {
    size_t end = data.find("\r\n", pos);
    std::string line = data.substr(pos, end - pos);
    size_t colon = line.find(':');
    if (colon != std::string::npos) {
      request->headers[toLower(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
    }
    pos = end + 2;
  }

  // Remember the host the browser used: it is checked against the origin of
  // WebSocket requests and allowed by the content security policy.
  m_host = request->headers["host"];
  for (size_t i = 0; i < m_host.size(); i++) {
    char c = m_host[i];
    if (!isalnum((unsigned char)c) && c != '.' && c != '-' && c != ':' &&
        c != '[' && c != ']') {
      return false;
    }
  }
  if (m_host.empty()) {
    return false;
  }

  request->body = data.substr(headerEnd + 4);
  std::map<std::string, std::string>::const_iterator length =
    request->headers.find("content-length");
  if (length != request->headers.end()) {
    size_t wanted = (size_t)strtoul(length->second.c_str(), NULL, 10);
    if (wanted > MAX_BODY_SIZE) {
      return false;
    }
    while (request->body.size() < wanted) {
      size_t n = m_tls->read(buffer, min(sizeof(buffer), wanted - request->body.size()));
      request->body.append(buffer, n);
    }
    request->body.resize(wanted);
  }
  wipe(&data);
  return true;
}

void WebClient::route(const Request *request)
{
  const std::string &path = request->path;
  if (request->method == "GET" && path == "/websocket") {
    handleWebSocket(request);
  } else if (request->method == "POST" && path == "/logon") {
    handleLogon(request);
  } else if (request->method == "POST" && path == "/logout") {
    handleLogout(request);
  } else if (request->method == "GET" && (path == "/" || path == "/index.html")) {
    std::string token;
    WebServer::Session session;
    if (getSession(request, &token, &session)) {
      sendViewerPage(&session);
    } else {
      // The viewer page comes back here when its session has ended.
      sendLogonPage(request->query == "ended" ?
                    "Your session ended. Log on again to continue." : "");
    }
  } else if (request->method == "GET" && path.compare(0, strlen(SHARE_PATH), SHARE_PATH) == 0) {
    // A "Share session" link: no logon, view-only. Opening the page does
    // not use the link up (chat apps fetch links for previews); its
    // WebSocket does.
    std::string token = path.substr(strlen(SHARE_PATH));
    unsigned int sessionId;
    std::string why;
    if (token == "ended") {
      sendMessagePage(200, "OK", "Shared session ended",
                      "The shared view has ended. Share links work once: ask for a new link to watch again.");
    } else if (m_server->getClientManager()->findSharedSession(token, &sessionId, &why)) {
      sendSharedViewPage(token, sessionId);
    } else {
      sendMessagePage(404, "Not Found", "Share link not usable", why);
    }
  } else if (request->method == "GET") {
    const WebFile *file = findWebFile(path.c_str());
    if (file != 0 && file->isPublic) {
      sendResponse(200, "OK", file->contentType,
                   std::string((const char *)file->data, file->size));
    } else {
      sendError(404, "Not Found");
    }
  } else {
    sendError(405, "Method Not Allowed");
  }
}

std::string WebClient::securityHeaders()
{
  return "Strict-Transport-Security: max-age=31536000\r\n"
         "X-Content-Type-Options: nosniff\r\n"
         "X-Frame-Options: DENY\r\n"
         "Referrer-Policy: no-referrer\r\n"
         "Cache-Control: no-store\r\n"
         "Content-Security-Policy: default-src 'none'; script-src 'self'; "
         "style-src 'self'; img-src 'self' data: blob:; connect-src wss://" + m_host +
         "; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n";
}

void WebClient::sendResponse(int status, const char *reason, const char *contentType,
                             const std::string &body, const std::string &extraHeaders)
{
  char statusLine[64];
  sprintf_s(statusLine, sizeof(statusLine), "HTTP/1.1 %d %s\r\n", status, reason);
  char lengthHeader[64];
  sprintf_s(lengthHeader, sizeof(lengthHeader), "Content-Length: %u\r\n",
            (unsigned int)body.size());
  std::string response = statusLine;
  response += "Server: SecureVNC\r\n";
  response += "Connection: close\r\n";
  if (contentType != 0) {
    response += std::string("Content-Type: ") + contentType + "\r\n";
  }
  response += lengthHeader;
  response += securityHeaders();
  response += extraHeaders;
  response += "\r\n";
  response += body;
  writeAll(response);
}

void WebClient::sendRedirect(const char *location, const std::string &extraHeaders)
{
  sendResponse(303, "See Other", 0, "",
               std::string("Location: ") + location + "\r\n" + extraHeaders);
}

void WebClient::sendError(int status, const char *reason)
{
  char body[128];
  sprintf_s(body, sizeof(body), "%d %s\n", status, reason);
  sendResponse(status, reason, "text/plain; charset=utf-8", body);
}

void WebClient::writeAll(const std::string &data)
{
  size_t written = 0;
  while (written < data.size()) {
    written += m_tls->write(data.c_str() + written, data.size() - written);
  }
}

static std::string fillTemplate(const char *path,
                                const std::map<std::string, std::string> &values)
{
  const WebFile *file = findWebFile(path);
  std::string page((const char *)file->data, file->size);
  for (std::map<std::string, std::string>::const_iterator it = values.begin();
       it != values.end(); ++it) {
    std::string placeholder = "{{" + it->first + "}}";
    size_t pos;
    while ((pos = page.find(placeholder)) != std::string::npos) {
      page.replace(pos, placeholder.size(), it->second);
    }
  }
  return page;
}

void WebClient::sendLogonPage(const std::string &error, int status)
{
  std::map<std::string, std::string> values;
  values["ERROR"] = htmlEscape(error);
  values["ERROR_CLASS"] = error.empty() ? "error hidden" : "error";
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  bool vncPassword = !Configurator::getInstance()->getServiceFlag() &&
                     !config->isWebWindowsAccountsOnly() && config->isUsingAuthentication();
  values["VNC_HINT"] = vncPassword ?
    "\n    If the server uses a VNC password instead, leave the user name empty." : "";
  bool totp = config->isWebTotpRequired();
  values["TOTP_FIELD"] = totp ?
    "\n    <label for=\"code\">Authenticator code</label>"
    "\n    <input id=\"code\" name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\""
    "\n           pattern=\"[0-9 ]{6,7}\" maxlength=\"7\" placeholder=\"6 digits\" required>" : "";
  values["TOTP_HINT"] = totp ?
    "\n    Then enter the 6-digit code your authenticator app shows for this computer." : "";
  sendResponse(status, status == 200 ? "OK" : "Too Many Requests",
               "text/html; charset=utf-8", fillTemplate("/logon.html", values));
}

void WebClient::sendViewerPage(const WebServer::Session *session)
{
  std::map<std::string, std::string> values;
  values["USER"] = htmlEscape(toUtf8(&session->userName));
  values["VIEWONLY"] = session->viewOnly ? "1" : "0";
  values["SHARE"] = "";
  sendResponse(200, "OK", "text/html; charset=utf-8", fillTemplate("/viewer.html", values));
}

void WebClient::sendSharedViewPage(const std::string &token, unsigned int sessionId)
{
  char user[64];
  sprintf_s(user, sizeof(user), "Shared session #%u", sessionId);
  std::map<std::string, std::string> values;
  values["USER"] = user;
  values["VIEWONLY"] = "1";
  // Only hex digits get this far (see findSharedSession()).
  values["SHARE"] = token;
  sendResponse(200, "OK", "text/html; charset=utf-8", fillTemplate("/viewer.html", values));
}

void WebClient::sendMessagePage(int status, const char *reason, const std::string &title,
                                const std::string &message)
{
  std::map<std::string, std::string> values;
  values["TITLE"] = htmlEscape(title);
  values["MESSAGE"] = htmlEscape(message);
  sendResponse(status, reason, "text/html; charset=utf-8", fillTemplate("/message.html", values));
}

bool WebClient::getSession(const Request *request, std::string *token,
                           WebServer::Session *session)
{
  std::map<std::string, std::string>::const_iterator cookie = request->headers.find("cookie");
  if (cookie == request->headers.end()) {
    return false;
  }
  std::string name = std::string(SESSION_COOKIE) + "=";
  const std::string &header = cookie->second;
  size_t pos = 0;
  while ((pos = header.find(name, pos)) != std::string::npos) {
    if (pos == 0 || header[pos - 1] == ' ' || header[pos - 1] == ';') {
      size_t begin = pos + name.size();
      size_t end = header.find(';', begin);
      *token = header.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
      return m_server->findSession(*token, session);
    }
    pos += name.size();
  }
  return false;
}

void WebClient::handleLogon(const Request *request)
{
  RfbClientManager *clientManager = m_server->getClientManager();
  if (clientManager->isAddressBanned(&m_peerHost)) {
    m_log->message(_T("Web logon from %s refused: too many failed logons"),
                   m_peerHost.getString());
    sendLogonPage("Too many failed logons. Wait a while and try again.", 429);
    return;
  }

  std::map<std::string, std::string> fields;
  parseForm(request->body, &fields);
  std::wstring user = fromUtf8(trim(fields["user"]));
  std::wstring password = fromUtf8(fields["password"]);
  wipe(&fields["password"]);
  std::string code = fields["code"];
  wipe(&fields["code"]);

  WebServer::Session session;
  std::string reason;
  bool ok = user.size() <= MAX_CREDENTIAL_LENGTH &&
            password.size() <= MAX_CREDENTIAL_LENGTH &&
            code.size() <= 16 &&
            checkLogon(user, password, code, &session, &reason);
  wipe(&password);
  wipe(&code);
  clientManager->onWebLogonResult(&m_peerHost, ok);

  if (!ok) {
    m_log->message(_T("Web logon from %s failed: %s"), m_peerHost.getString(),
                   toStorage(reason).getString());
    // Slow down password guessing.
    Sleep(1000);
    sendLogonPage(reason);
    return;
  }
  m_log->message(_T("Web logon of %s from %s succeeded (%s)"),
                 session.userName.getString(), m_peerHost.getString(),
                 session.viewOnly ? _T("view-only") : _T("full control"));

  std::string token;
  m_server->createSession(&session, &token);
  std::string cookie = std::string("Set-Cookie: ") + SESSION_COOKIE + "=" + token +
                       "; Path=/; Secure; HttpOnly; SameSite=Strict\r\n";
  sendRedirect("/", cookie);
}

void WebClient::handleLogout(const Request *request)
{
  std::string token;
  WebServer::Session session;
  if (getSession(request, &token, &session)) {
    m_server->removeSession(token);
    m_log->message(_T("Web logout of %s from %s"), session.userName.getString(),
                   m_peerHost.getString());
  }
  std::string cookie = std::string("Set-Cookie: ") + SESSION_COOKIE +
                       "=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0\r\n";
  sendRedirect("/", cookie);
}

bool WebClient::checkLogon(const std::wstring &user, const std::wstring &password,
                           const std::string &code, WebServer::Session *session,
                           std::string *reason)
{
  // The same logons as for viewers: the service accepts Windows accounts
  // only, the application what its settings enable.
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  bool service = Configurator::getInstance()->getServiceFlag();
  bool windowsAuth = service || config->isUsingWindowsAuthentication();
  // "Web Access: Windows accounts only" (default): never the shared VNC
  // password, so every web logon names a person.
  bool windowsOnly = config->isWebWindowsAccountsOnly();
  bool vncAuth = !service && !windowsOnly && config->isUsingAuthentication() &&
                 (config->hasPrimaryPassword() || config->hasReadOnlyPassword());

  if (!windowsAuth && !vncAuth) {
    *reason = windowsOnly ?
      "Web access accepts Windows accounts only, and Windows logon is not enabled on this server." :
      "Web access needs a logon method: enable Windows authentication "
      "or a VNC password on the server.";
    return false;
  }
  if (!user.empty()) {
    if (!windowsAuth) {
      *reason = "Windows logon is not enabled on this server: leave the user "
                "name empty and enter the VNC password.";
      return false;
    }
    return checkWindowsLogon(user, password, code, session, reason);
  }
  if (config->isWebTotpRequired()) {
    // Authenticator codes belong to Windows accounts.
    *reason = "Enter your Windows user name, password and authenticator code.";
    return false;
  }
  if (!vncAuth) {
    *reason = windowsOnly ? "This server accepts Windows accounts only: enter your Windows user name and password." :
                            "Enter your Windows user name and password.";
    return false;
  }
  if (!checkVncPassword(password, session)) {
    *reason = "Wrong password.";
    return false;
  }
  return true;
}

bool WebClient::checkWindowsLogon(const std::wstring &fullName, const std::wstring &password,
                                  const std::string &typedCode, WebServer::Session *session,
                                  std::string *reason)
{
  bool totpRequired = Configurator::getInstance()->getServerConfig()->isWebTotpRequired();
  std::string code;
  // No password is tried without a well-formed code: nothing is learned,
  // and the account's failed-logon count does not grow.
  if (totpRequired && !WebTotp::normalizeCode(typedCode, &code)) {
    *reason = "Enter the 6-digit code from your authenticator app.";
    return false;
  }

  // DOMAIN\user, COMPUTER\user, .\user (an account on this computer),
  // user@domain, or a plain name (an account on this computer).
  std::wstring user = fullName;
  std::wstring domain = L".";
  bool upn = false;
  size_t separator = fullName.find(L'\\');
  if (separator != std::wstring::npos) {
    domain = fullName.substr(0, separator);
    user = fullName.substr(separator + 1);
    if (domain.empty()) {
      domain = L".";
    }
  } else if (fullName.find(L'@') != std::wstring::npos) {
    upn = true;
  }

  StringStorage typed = toStorage(toUtf8(fullName));
  // Refused before the password is tried, so it says nothing about the password.
  if (WindowsAccess::isBuiltinAdministratorName(typed.getString())) {
    StringStorage refusalText(WindowsAccess::BUILTIN_ADMIN_REFUSAL);
    *reason = toUtf8(&refusalText);
    return false;
  }
  unsigned int minutesLeft = 0;
  if (WindowsAccess::isAccountLockedOut(typed.getString(), &minutesLeft)) {
    StringStorage text;
    WindowsAccess::lockoutReason(minutesLeft, &text);
    *reason = toUtf8(&text);
    return false;
  }

  HANDLE token = NULL;
  BOOL loggedOn = LogonUserW(user.c_str(), upn ? NULL : domain.c_str(),
                             password.c_str(), LOGON32_LOGON_NETWORK,
                             LOGON32_PROVIDER_DEFAULT, &token);
  if (!loggedOn) {
    DWORD error = GetLastError();
    if (error == ERROR_LOGON_FAILURE) {
      WindowsAccess::recordAccountLogon(typed.getString(), false);
    }
    switch (error) {
    case ERROR_LOGON_FAILURE:
      *reason = totpRequired ? TOTP_LOGON_FAILED : "Unknown user name or bad password.";
      break;
    case ERROR_LOGON_TYPE_NOT_GRANTED:
      *reason = "This account may not log on to this computer over the network.";
      break;
    case ERROR_ACCOUNT_DISABLED:
      *reason = "This account is disabled.";
      break;
    case ERROR_PASSWORD_EXPIRED:
    case ERROR_PASSWORD_MUST_CHANGE:
      *reason = "The password of this account has expired.";
      break;
    case ERROR_ACCOUNT_LOCKED_OUT:
      *reason = "This account is locked out.";
      break;
    default: {
      char text[96];
      sprintf_s(text, sizeof(text), "Windows logon failed (error %u).", (unsigned int)error);
      *reason = text;
    }
    }
    return false;
  }

  if (totpRequired) {
    // The password was right; now the authenticator code, before anything
    // else happens for this account (such as signing in its session).
    std::vector<BYTE> sid;
    WebTotp::Result result = WebTotp::STORE_ERROR;
    if (WindowsAccess::getUserSid(token, &sid)) {
      result = WebTotp::verify(Configurator::getInstance()->getServiceFlag(),
                               (PSID)&sid.front(), code);
    }
    wipe(&code);
    if (result != WebTotp::CODE_OK) {
      const TCHAR *why =
        result == WebTotp::NOT_SET_UP ?
          _T("the account has no authenticator (Web Access tab, Authenticators...)") :
        result == WebTotp::CODE_REUSED ? _T("the authenticator code was already used") :
        result == WebTotp::WRONG_CODE ? _T("wrong authenticator code") :
                                        _T("cannot read the authenticator secret");
      m_log->message(_T("Web logon of %s from %s refused: %s"), typed.getString(),
                     m_peerHost.getString(), why);
      // A wrong code counts like a wrong password towards the lockout.
      if (result == WebTotp::WRONG_CODE || result == WebTotp::CODE_REUSED) {
        WindowsAccess::recordAccountLogon(typed.getString(), false);
      }
      CloseHandle(token);
      *reason = TOTP_LOGON_FAILED;
      return false;
    }
  }
  wipe(&code);

  WindowsAccess::recordAccountLogon(typed.getString(), true);
  bool allowed = false;
  StringStorage refusal;
  try {
    WindowsAccess::getUserName(token, &session->userName);
    std::vector<BYTE> userSid;
    if (WindowsAccess::getUserSid(token, &userSid) &&
        WindowsAccess::isBuiltinAdministratorSid((PSID)&userSid.front())) {
      CloseHandle(token);
      StringStorage refusalText(WindowsAccess::BUILTIN_ADMIN_REFUSAL);
    *reason = toUtf8(&refusalText);
      return false;
    }
    allowed = WindowsAccess::check(token, &session->viewOnly, &refusal);
    // Each user sees their own Windows session: refuse now, on the logon
    // page, when there is none that can be shown.
    if (allowed && Configurator::getInstance()->getServiceFlag() &&
        SessionSelector::getMode() == SessionSelector::MODE_USER_SESSION) {
      std::vector<BYTE> sid;
      DWORD sessionId = 0;
      StringStorage prompt;
      allowed = WindowsAccess::getUserSid(token, &sid) &&
                SessionSelector::findUserSession((PSID)&sid.front(),
                                                 session->userName.getString(), &sessionId,
                                                 &refusal, m_log, &prompt);
      // No session yet: start (or reconnect) it with the password just typed.
      if (!allowed && !sid.empty() && !prompt.isEmpty()) {
        StringStorage passwordText;
#ifdef UNICODE
        passwordText.setString(password.c_str());
#else
        std::string ansiPassword(password.begin(), password.end());
        passwordText.setString(ansiPassword.c_str());
#endif
        allowed = RdpSessionHost::signIn((PSID)&sid.front(), session->userName.getString(),
                                         passwordText.getString(), &refusal, m_log) &&
                  SessionSelector::findUserSession((PSID)&sid.front(),
                                                   session->userName.getString(), &sessionId,
                                                   &refusal, m_log);
        passwordText.setString(_T(""));
      }
      allowed = allowed &&
                SessionSelector::mayJoin(session->userName.getString(), sessionId, &refusal);
      if (!allowed) {
        m_log->message(_T("Web logon of %s refused: %s"), session->userName.getString(),
                       refusal.getString());
      }
    }
  } catch (Exception &e) {
    m_log->error(_T("Web logon: %s"), e.getMessage());
    refusal.format(_T("%s is not allowed to connect."), session->userName.getString());
  }
  CloseHandle(token);
  if (!allowed) {
    *reason = toUtf8(&refusal);
    return false;
  }
  return true;
}

static bool passwordMatches(const UINT8 (&record)[PasswordRecord::SIZE],
                            const TCHAR *password)
{
  UINT8 salt[PasswordRecord::SALT_SIZE];
  UINT8 key[PasswordRecord::KEY_SIZE];
  UINT8 challenge[PasswordRecord::CHALLENGE_SIZE];
  UINT8 response[PasswordRecord::RESPONSE_SIZE];
  PasswordRecord::getSalt(record, salt);
  PasswordRecord::deriveKey(password, salt, PasswordRecord::getIterations(record), key);
  PasswordRecord::generateRandom(challenge, sizeof(challenge));
  PasswordRecord::computeResponse(key, challenge, response);
  SecureZeroMemory(key, sizeof(key));
  return PasswordRecord::checkResponse(record, challenge, response);
}

bool WebClient::checkVncPassword(const std::wstring &password, WebServer::Session *session)
{
  if (password.empty() || password.size() > PasswordRecord::MAX_PASSWORD_LENGTH) {
    return false;
  }
#ifdef UNICODE
  const TCHAR *plain = password.c_str();
#else
  std::string ansiPassword(password.begin(), password.end());
  const TCHAR *plain = ansiPassword.c_str();
#endif
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  UINT8 record[PasswordRecord::SIZE];
  bool matched = false;
  if (config->hasPrimaryPassword()) {
    config->getPrimaryPassword(record);
    if (passwordMatches(record, plain)) {
      session->viewOnly = false;
      matched = true;
    }
  }
  if (!matched && config->hasReadOnlyPassword()) {
    config->getReadOnlyPassword(record);
    if (passwordMatches(record, plain)) {
      session->viewOnly = true;
      matched = true;
    }
  }
#ifndef UNICODE
  wipe(&ansiPassword);
#endif
  if (matched) {
    session->userName.setString(_T("(VNC password)"));
  }
  return matched;
}

void WebClient::handleWebSocket(const Request *request)
{
  // Either a logged on browser (session cookie) or the page of a shared
  // link (its token in the query).
  std::string token;
  WebServer::Session session;
  std::string shareToken;
  unsigned int sharedSessionId = 0;
  if (request->query.compare(0, strlen(SHARE_QUERY), SHARE_QUERY) == 0) {
    shareToken = request->query.substr(strlen(SHARE_QUERY));
    if (!m_server->getClientManager()->findSharedSession(shareToken, &sharedSessionId)) {
      sendError(403, "Forbidden");
      return;
    }
  } else if (!getSession(request, &token, &session)) {
    sendError(403, "Forbidden");
    return;
  }

  std::map<std::string, std::string> headers = request->headers;
  // A page on another site cannot use the session cookie: the WebSocket must
  // come from our own page.
  if (toLower(headers["origin"]) != toLower("https://" + m_host)) {
    m_log->message(_T("Web session from %s refused: wrong origin"), m_peerHost.getString());
    sendError(403, "Forbidden");
    return;
  }
  std::string key = headers["sec-websocket-key"];
  if (toLower(headers["upgrade"]) != "websocket" ||
      toLower(headers["connection"]).find("upgrade") == std::string::npos ||
      headers["sec-websocket-version"] != "13" || key.empty() || key.size() > 64) {
    sendError(400, "Bad Request");
    return;
  }

  // Sec-WebSocket-Accept is base64(SHA-1(key + GUID)).
  std::string accept;
  {
    std::string material = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    BYTE digest[20];
    DWORD digestSize = sizeof(digest);
    bool ok = CryptAcquireContext(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
              CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash) &&
              CryptHashData(hash, (const BYTE *)material.c_str(), (DWORD)material.size(), 0) &&
              CryptGetHashParam(hash, HP_HASHVAL, digest, &digestSize, 0);
    if (hash != 0) CryptDestroyHash(hash);
    if (prov != 0) CryptReleaseContext(prov, 0);
    char encoded[64];
    DWORD encodedSize = sizeof(encoded);
    if (!ok || !CryptBinaryToStringA(digest, digestSize, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                                     encoded, &encodedSize)) {
      sendError(500, "Internal Server Error");
      return;
    }
    accept.assign(encoded, encodedSize);
    while (!accept.empty() && (accept[accept.size() - 1] == '\r' ||
                               accept[accept.size() - 1] == '\n' ||
                               accept[accept.size() - 1] == 0)) {
      accept.erase(accept.size() - 1);
    }
  }

  writeAll("HTTP/1.1 101 Switching Protocols\r\n"
           "Upgrade: websocket\r\n"
           "Connection: Upgrade\r\n"
           "Sec-WebSocket-Accept: " + accept + "\r\n\r\n");

  // From here on it is an RFB session with the configured idle timeout.
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  int timeout = 1000 * config->getIdleTimeout();
  m_socket->setSocketOptions(SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout));
  m_socket->setSocketOptions(SOL_SOCKET, SO_SNDTIMEO, (char *)&timeout, sizeof(timeout));

  WebSocketChannel *webSocket = new WebSocketChannel(m_socketStream, m_tls);
  m_socketStream = 0;
  m_tls = 0;
  SocketIPv4 *socket = m_socket;
  m_socket = 0;

  if (!shareToken.empty()) {
    m_log->message(_T("Shared view of session #%u from %s"), sharedSessionId,
                   m_peerHost.getString());
    if (!m_server->getClientManager()->addNewSharedViewConnection(socket, webSocket,
                                                                  m_server->getViewPort(),
                                                                  shareToken)) {
      // The session ended in the meantime.
      delete webSocket;
      delete socket;
    }
    return;
  }

  // A logon starts one session: reconnecting, reloading the page or reusing
  // the cookie needs the user name and password again.
  m_server->removeSession(token);

  m_log->message(_T("Web session for %s from %s (%s)"), session.userName.getString(),
                 m_peerHost.getString(),
                 session.viewOnly ? _T("view-only") : _T("full control"));

  m_server->getClientManager()->addNewWebConnection(socket, webSocket,
                                                    m_server->getViewPort(),
                                                    session.viewOnly,
                                                    session.userName.getString());
}
