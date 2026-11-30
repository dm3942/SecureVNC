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

#ifndef __WEBSERVER_H__
#define __WEBSERVER_H__

#include "util/CommonHeader.h"
#include "network/TcpServer.h"
#include "log-writer/LogWriter.h"
#include "thread/LocalMutex.h"
#include "tvnserver-app/RfbClientManager.h"
#include "fb-update-sender/ViewPortState.h"

#include <wincrypt.h>
#include <map>
#include <string>

//
// HTTPS server for HTML5 browsers (it replaces the Java viewer). Browsers
// get a logon page; only after a successful logon does the page open a
// WebSocket, which becomes a normal RFB session. There is no plain HTTP.
//
class WebServer : public TcpServer
{
public:
  // A logged on browser.
  struct Session {
    StringStorage userName;
    bool viewOnly;
    DWORD createdTicks;
  };

  // How long a logon lasts.
  static const DWORD SESSION_LIFETIME_MS = 8 * 60 * 60 * 1000;
  static const size_t MAX_SESSIONS = 100;

  // Takes a reference to serverCert (the caller keeps its own).
  // @throw Exception if the port cannot be bound.
  WebServer(const TCHAR *bindHost, unsigned short bindPort, bool lockAddr,
            PCCERT_CONTEXT serverCert, RfbClientManager *clientManager,
            LogWriter *log);
  virtual ~WebServer();

  PCCERT_CONTEXT getCertificate() const { return m_cert; }
  RfbClientManager *getClientManager() const { return m_clientManager; }
  ViewPortState *getViewPort() { return &m_viewPort; }

  // Session tokens are 256-bit random values, sent as an HTTPS-only cookie.
  void createSession(const Session *session, std::string *token);
  bool findSession(const std::string &token, Session *session);
  void removeSession(const std::string &token);

  // Connection threads report when they are done with this object.
  void onClientStarted();
  void onClientFinished();

protected:
  virtual void onAcceptConnection(SocketIPv4 *socket);

private:
  PCCERT_CONTEXT m_cert;
  RfbClientManager *m_clientManager;
  ViewPortState m_viewPort;
  LogWriter *m_log;
  volatile LONG m_activeClients;

  LocalMutex m_sessionMutex;
  std::map<std::string, Session> m_sessions;
};

#endif // __WEBSERVER_H__
