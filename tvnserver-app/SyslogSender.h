// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef __SYSLOGSENDER_H__
#define __SYSLOGSENDER_H__

#include "util/CommonHeader.h"
#include "thread/LocalMutex.h"

#include <winsock2.h>
#include <ws2tcpip.h>

//
// Sends server log lines to the syslog server in the configuration
// (SyslogServer: "host", "host:port" or "[IPv6]:port"; UDP, port 514 by
// default) as RFC 5424 messages: facility local0, app name "SecureVNC".
// Empty: nothing is sent. Sending never blocks or fails the caller.
//
class SyslogSender
{
public:
  SyslogSender();
  virtual ~SyslogSender();

  // severity: 3 error, 4 warning, 6 informational (RFC 5424).
  void send(int severity, const TCHAR *line);

private:
  bool target(const StringStorage *setting);

  LocalMutex m_lock;
  StringStorage m_setting;   // the setting the socket was made for
  SOCKET m_socket;
  sockaddr_storage m_address;
  int m_addressLength;
  bool m_resolved;
  DWORD m_retryAfter;        // GetTickCount time to try resolving again (0: now)
  StringStorage m_hostName;
};

#endif // __SYSLOGSENDER_H__
