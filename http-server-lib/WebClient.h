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

#ifndef __WEBCLIENT_H__
#define __WEBCLIENT_H__

#include "network/TcpClientThread.h"
#include "network/socket/SocketStream.h"
#include "network/TlsChannel.h"
#include "log-writer/LogWriter.h"
#include "WebServer.h"

#include <map>
#include <string>

//
// One HTTPS connection from a browser: answers one request, or turns an
// authenticated WebSocket request into an RFB session.
//
class WebClient : public TcpClientThread
{
public:
  WebClient(SocketIPv4 *socket, WebServer *server, LogWriter *log);
  virtual ~WebClient();

protected:
  virtual void execute();
  virtual void onTerminate();

private:
  struct Request {
    std::string method;
    std::string path;
    std::string query;
    std::map<std::string, std::string> headers;  // names in lower case
    std::string body;
  };

  void handleConnection();
  bool readRequest(Request *request);
  void route(const Request *request);

  void sendLogonPage(const std::string &error, int status = 200);
  void sendViewerPage(const WebServer::Session *session);
  void sendSharedViewPage(const std::string &token, unsigned int sessionId);
  void sendMessagePage(int status, const char *reason, const std::string &title,
                       const std::string &message);
  void handleLogon(const Request *request);
  void handleLogout(const Request *request);
  void handleWebSocket(const Request *request);

  // Checks the user name and password with the server's logon rules.
  // "code" is the authenticator code (TOTP), when the server asks for one.
  bool checkLogon(const std::wstring &user, const std::wstring &password,
                  const std::string &code, WebServer::Session *session, std::string *reason);
  bool checkWindowsLogon(const std::wstring &user, const std::wstring &password,
                         const std::string &code, WebServer::Session *session,
                         std::string *reason);
  bool checkVncPassword(const std::wstring &password, WebServer::Session *session);

  bool getSession(const Request *request, std::string *token,
                  WebServer::Session *session);

  void sendResponse(int status, const char *reason, const char *contentType,
                    const std::string &body, const std::string &extraHeaders = "");
  void sendRedirect(const char *location, const std::string &extraHeaders = "");
  void sendError(int status, const char *reason);
  void writeAll(const std::string &data);
  std::string securityHeaders();

  WebServer *m_server;
  LogWriter *m_log;
  StringStorage m_peerHost;
  std::string m_host;

  SocketStream *m_socketStream;
  TlsChannel *m_tls;
};

#endif // __WEBCLIENT_H__
