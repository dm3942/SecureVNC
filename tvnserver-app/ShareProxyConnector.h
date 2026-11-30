// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef __SHAREPROXYCONNECTOR_H__
#define __SHAREPROXYCONNECTOR_H__

#include "util/CommonHeader.h"
#include "thread/Thread.h"
#include "thread/LocalMutex.h"
#include "win-system/WindowsEvent.h"
#include "log-writer/LogWriter.h"
#include "fb-update-sender/ViewPortState.h"
#include "network/socket/SocketIPv4.h"
#include "server-config-lib/ServerConfig.h"
#include "util/MiniJson.h"
#include "ProxyRecordings.h"
#include <string>
#include <map>
#include <vector>

class RfbClientManager;
class TlsChannel;
class ShareProxyManager;

//
// One outbound channel to one SecureVNC Share Proxy (spec sections 3 and 4).
// The server dials out over TLS 1.3 with its own certificate, checks the
// proxy's certificate against the pinned SHA-256 thumbprint, then polls for
// session requests (long poll). For each accepted request it opens a second
// TLS connection that carries that session.
//
class ShareProxyConnector : public Thread
{
public:
  ShareProxyConnector(ShareProxyManager *manager, const StringStorage *host,
                      unsigned short port, const StringStorage *thumbprint,
                      RfbClientManager *clients, ViewPortState *viewPort,
                      bool runAsService, LogWriter *log);
  virtual ~ShareProxyConnector();

  // Tells the proxy that this server's settings changed.
  void sendOptions();

  void getStatus(StringStorage *link, StringStorage *status);

  // Live proxied clients (session ID -> client ID), for limits and sharing.
  int countLiveSessions();
  bool hasLiveSession(const std::string &sessionId);

  const StringStorage *getHost() const { return &m_host; }

protected:
  virtual void execute();
  virtual void onTerminate();

private:
  void runOnce();
  // Connects and completes the TLS handshake, checking the pinned thumbprint.
  // The caller owns *socket and the returned channel.
  Channel *connectToProxy(SocketIPv4 **socket, bool controlChannel);

  void writeFrame(Channel *channel, unsigned char type, const std::string &json);
  unsigned char readFrame(Channel *channel, JsonValue *body);
  std::string helloJson();
  std::string optionsJson();

  // Handles a session request on a thread of its own.
  void startSessionRequest(const JsonValue &request);
  void onSessionRequest(const JsonValue &request);
  // A frame on the control channel, from any thread; dropped when closed.
  void sendControl(unsigned char type, const std::string &json);
  // In the "Connect like Remote Desktop Connection" mode: the account's own
  // Windows session, signed in with its password through the service's
  // hidden Remote Desktop connection when it has none. Fills sid. True
  // outside that mode; false with the reason for the user.
  bool prepareUserSession(const StringStorage *userName, const StringStorage *password,
                          std::vector<BYTE> *sid, StringStorage *reason);
  void onSessionEnd(const JsonValue &body);
  void onPolicyUpdate(const JsonValue &body);
  void deny(const std::string &sessionId, const std::string &message);
  // The user name and password of a "prompted" or "saved" logon. A saved
  // logon may carry a .vnc credentials blob (SavedCredentials) that the
  // proxy imported: it is opened for the proxy computer's MachineGuid and
  // the proxy's address. False with a reason if it cannot be opened.
  bool logonCredentials(const JsonValue &logon, StringStorage *user, StringStorage *password,
                        StringStorage *reason);
  void setStatus(const TCHAR *status, const TCHAR *link = 0);

  ShareProxyManager *m_manager;
  StringStorage m_host;
  unsigned short m_port;
  StringStorage m_thumbprint;       // SHA-256, normalized (64 hex digits)
  RfbClientManager *m_clients;
  ViewPortState *m_viewPort;
  bool m_runAsService;
  LogWriter *m_log;

  WindowsEvent m_sleeper;
  LocalMutex m_writeMutex;
  LocalMutex m_stateMutex;
  SocketIPv4 *m_controlSocket;
  Channel *m_control;
  bool m_connected;
  volatile LONG m_requestThreads;   // session request threads still running
  StringStorage m_link;
  StringStorage m_status;
  std::map<std::string, unsigned int> m_sessions;   // proxy session ID -> client ID
  std::map<std::string, ProxyRecordingsSession *> m_recordings;  // Recordings Viewer sessions
  std::vector<ProxyRecordingsSession *> m_recordingsEnding;      // ended, thread still finishing

  void startRecordingsSession(const std::string &sessionId, const std::string &streamToken,
                              const JsonValue &logon, const StringStorage &proxyUser,
                              const ServerConfig::ShareProxySettings &sp);
  void reapRecordings(bool all);
};

//
// Starts one connector per configured proxy and restarts them when the Share
// Proxy settings change. Publishes link and status into the server settings.
//
class ShareProxyManager
{
public:
  ShareProxyManager(RfbClientManager *clients, bool runAsService, LogWriter *log);
  ~ShareProxyManager();

  // Applies the current settings (starts, stops or restarts connectors).
  void reload();

  // Called by connectors whenever their link or status changes.
  void onStatusChanged();

  // Proxied clients across all proxies.
  int countLiveSessions();

private:
  void stopAll();

  RfbClientManager *m_clients;
  bool m_runAsService;
  LogWriter *m_log;
  ViewPortState m_viewPort;
  LocalMutex m_mutex;
  std::vector<ShareProxyConnector *> m_connectors;
  StringStorage m_appliedHosts;
  bool m_appliedEnabled;
};

#endif // __SHAREPROXYCONNECTOR_H__
