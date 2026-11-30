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

#include "WebServer.h"
#include "WebClient.h"

#include "server-config-lib/Configurator.h"
#include "thread/AutoLock.h"
#include "thread/ZombieKiller.h"
#include "util/PasswordRecord.h"

WebServer::WebServer(const TCHAR *bindHost, unsigned short bindPort, bool lockAddr,
                     PCCERT_CONTEXT serverCert, RfbClientManager *clientManager,
                     LogWriter *log)
: TcpServer(bindHost, bindPort, false, lockAddr),
  m_cert(CertDuplicateCertificateContext(serverCert)),
  m_clientManager(clientManager),
  m_log(log),
  m_activeClients(0)
{
  // Accept connections only once everything above is set up.
  start();
  // "Share session" links point here while the server runs.
  m_clientManager->setWebPort(bindPort);
  m_log->message(_T("Web server (HTTPS) started at %s:%u"), bindHost, (unsigned int)bindPort);
}

WebServer::~WebServer()
{
  m_clientManager->setWebPort(0);
  // Connection threads use this object until they finish or hand their
  // browser over to an RFB session; their sockets time out within 30 s.
  for (int i = 0; i < 700 && m_activeClients > 0; i++) {
    Sleep(50);
  }
  CertFreeCertificateContext(m_cert);
  m_log->message(_T("Web server stopped"));
}

void WebServer::onClientStarted()
{
  InterlockedIncrement(&m_activeClients);
}

void WebServer::onClientFinished()
{
  InterlockedDecrement(&m_activeClients);
}

void WebServer::onAcceptConnection(SocketIPv4 *socket)
{
  try {
    SocketAddressIPv4 peerAddr;
    socket->getPeerAddr(&peerAddr);
    StringStorage peerHost;
    peerAddr.toString(&peerHost);

    // The same access control rules as for viewers.
    struct sockaddr_in addr_in = peerAddr.getSockAddr();
    ServerConfig *config = Configurator::getInstance()->getServerConfig();
    IpAccessRule::ActionType action =
      config->getActionByAddress((unsigned long)addr_in.sin_addr.S_un.S_addr);
    if (action == IpAccessRule::ACTION_TYPE_DENY) {
      m_log->message(_T("Web connection from %s rejected by access control rules"),
                     peerHost.getString());
      delete socket;
      return;
    }

    // Stop slow or idle requests from holding a thread.
    int timeout = 30000;
    socket->setSocketOptions(SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout));
    socket->setSocketOptions(SOL_SOCKET, SO_SNDTIMEO, (char *)&timeout, sizeof(timeout));
    socket->enableNaggleAlgorithm(false);

    onClientStarted();
    TcpClientThread *client = new WebClient(socket, this, m_log);
    client->resume();
    ZombieKiller::getInstance()->addZombie(client);
  } catch (Exception &e) {
    m_log->error(_T("Cannot accept a web connection: %s"), e.getMessage());
    delete socket;
  }
}

void WebServer::createSession(const Session *session, std::string *token)
{
  UINT8 random[32];
  PasswordRecord::generateRandom(random, sizeof(random));
  static const char HEX[] = "0123456789abcdef";
  token->clear();
  for (size_t i = 0; i < sizeof(random); i++) {
    *token += HEX[random[i] >> 4];
    *token += HEX[random[i] & 0xF];
  }
  SecureZeroMemory(random, sizeof(random));

  AutoLock al(&m_sessionMutex);
  DWORD now = GetTickCount();
  // Drop expired sessions, and the oldest one if there are too many.
  for (std::map<std::string, Session>::iterator it = m_sessions.begin();
       it != m_sessions.end();) {
    if (now - it->second.createdTicks > SESSION_LIFETIME_MS) {
      m_sessions.erase(it++);
    } else {
      ++it;
    }
  }
  if (m_sessions.size() >= MAX_SESSIONS) {
    std::map<std::string, Session>::iterator oldest = m_sessions.begin();
    for (std::map<std::string, Session>::iterator it = m_sessions.begin();
         it != m_sessions.end(); ++it) {
      if (it->second.createdTicks < oldest->second.createdTicks) {
        oldest = it;
      }
    }
    m_sessions.erase(oldest);
  }
  Session stored = *session;
  stored.createdTicks = now;
  m_sessions[*token] = stored;
}

bool WebServer::findSession(const std::string &token, Session *session)
{
  if (token.size() != 64) {
    return false;
  }
  AutoLock al(&m_sessionMutex);
  std::map<std::string, Session>::iterator it = m_sessions.find(token);
  if (it == m_sessions.end()) {
    return false;
  }
  if (GetTickCount() - it->second.createdTicks > SESSION_LIFETIME_MS) {
    m_sessions.erase(it);
    return false;
  }
  *session = it->second;
  return true;
}

void WebServer::removeSession(const std::string &token)
{
  AutoLock al(&m_sessionMutex);
  m_sessions.erase(token);
}
