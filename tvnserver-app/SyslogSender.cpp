// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "SyslogSender.h"
#include "server-config-lib/Configurator.h"
#include "thread/AutoLock.h"

#include <string>

#pragma comment(lib, "ws2_32.lib")

static const int FACILITY_LOCAL0 = 16;
static const size_t MAX_MESSAGE = 2048;

static std::string toUtf8(const TCHAR *text)
{
  int length = WideCharToMultiByte(CP_UTF8, 0, text, -1, 0, 0, 0, 0);
  if (length <= 1) return std::string();
  std::string out(length - 1, '\0');
  WideCharToMultiByte(CP_UTF8, 0, text, -1, &out[0], length, 0, 0);
  return out;
}

SyslogSender::SyslogSender()
: m_socket(INVALID_SOCKET),
  m_addressLength(0),
  m_resolved(false),
  m_retryAfter(0)
{
  ZeroMemory(&m_address, sizeof(m_address));
  TCHAR name[MAX_COMPUTERNAME_LENGTH + 1];
  DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
  if (GetComputerName(name, &size)) {
    m_hostName.setString(name);
  } else {
    m_hostName.setString(_T("-"));
  }
}

SyslogSender::~SyslogSender()
{
  if (m_socket != INVALID_SOCKET) {
    closesocket(m_socket);
  }
}

bool SyslogSender::target(const StringStorage *setting)
{
  if (!m_setting.isEqualTo(setting)) {
    m_setting = *setting;
    m_resolved = false;
    m_retryAfter = 0;
    if (m_socket != INVALID_SOCKET) {
      closesocket(m_socket);
      m_socket = INVALID_SOCKET;
    }
  }
  if (m_setting.isEmpty()) return false;
  if (m_resolved) return true;
  if (m_retryAfter != 0 && (LONG)(GetTickCount() - m_retryAfter) < 0) return false;
  m_retryAfter = GetTickCount() + 60 * 1000;

  StringStorage host;
  unsigned short port;
  if (!ServerConfig::parseSyslogServer(m_setting.getString(), &host, &port)) return false;
  addrinfo hints;
  ZeroMemory(&hints, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_protocol = IPPROTO_UDP;
  char service[8];
  sprintf_s(service, sizeof(service), "%u", (unsigned int)port);
  addrinfo *result = 0;
  if (getaddrinfo(toUtf8(host.getString()).c_str(), service, &hints, &result) != 0 || result == 0) return false;
  bool ok = false;
  for (addrinfo *a = result; a != 0 && !ok; a = a->ai_next) {
    SOCKET s = socket(a->ai_family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) continue;
    m_socket = s;
    memcpy(&m_address, a->ai_addr, a->ai_addrlen);
    m_addressLength = (int)a->ai_addrlen;
    ok = true;
  }
  freeaddrinfo(result);
  m_resolved = ok;
  return ok;
}

void SyslogSender::send(int severity, const TCHAR *line)
{
  StringStorage setting;
  Configurator::getInstance()->getServerConfig()->getSyslogServer(&setting);
  AutoLock al(&m_lock);
  if (!target(&setting)) return;

  SYSTEMTIME now;
  GetSystemTime(&now);
  char stamp[40];
  sprintf_s(stamp, sizeof(stamp), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
            now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, now.wMilliseconds);
  char header[200];
  sprintf_s(header, sizeof(header), "<%d>1 %s %s SecureVNC %lu - - ",
            FACILITY_LOCAL0 * 8 + severity, stamp, toUtf8(m_hostName.getString()).c_str(),
            (unsigned long)GetCurrentProcessId());
  std::string message = std::string(header) + toUtf8(line);
  while (!message.empty() && (message[message.size() - 1] == '\n' || message[message.size() - 1] == '\r')) {
    message.erase(message.size() - 1);
  }
  if (message.size() > MAX_MESSAGE) message.resize(MAX_MESSAGE);
  sendto(m_socket, message.data(), (int)message.size(), 0, (sockaddr *)&m_address, m_addressLength);
}
