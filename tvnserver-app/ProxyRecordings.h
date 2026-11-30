// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef __PROXYRECORDINGS_H__
#define __PROXYRECORDINGS_H__

#include "thread/Thread.h"
#include "thread/LocalMutex.h"
#include "network/socket/SocketIPv4.h"
#include "io-lib/Channel.h"
#include "log-writer/LogWriter.h"
#include <string>
#include <vector>

//
// Serves this server's session recordings (the screenshots SessionRecorder
// saves) to the Share Proxy's web Recordings Viewer, over one session stream
// (spec section 10, decision D27). The viewer has already logged on to the
// server with an account in ShareProxyRecordingsGroup.
//
// Frames: type (u8) | length (u32, big-endian) | payload.
//   1 LIST {from, to} (YYYYMMDD)  -> 2 the sessions, as JSON
//   3 OPEN {key}                  -> 4 that session's screenshots (time, reason)
//   5 IMAGE {key, index}          -> 6 the PNG file
//   any error                     -> 7 {message}
// Only files named by the server's own recordings index are ever read.
//
class ProxyRecordingsSession : public Thread
{
public:
  // Takes ownership of the socket and the channel.
  ProxyRecordingsSession(SocketIPv4 *socket, Channel *stream, const TCHAR *who, LogWriter *log);
  virtual ~ProxyRecordingsSession();

protected:
  virtual void execute();
  virtual void onTerminate();

private:
  struct Shot {
    std::wstring path;
    std::string time;
    std::string reason;
  };

  void handleList(const std::string &from, const std::string &to);
  void handleOpen(const std::string &key);
  void handleImage(const std::string &key, int index);
  void sendFrame(unsigned char type, const std::string &payload);
  void sendError(const std::string &message);

  // Reads one index file; false if it is not a recording index.
  bool readIndex(const std::wstring &dayFolder, const std::wstring &file, std::string *json,
                 std::vector<Shot> *shots);

  SocketIPv4 *m_socket;
  Channel *m_stream;
  StringStorage m_who;
  LogWriter *m_log;
  LocalMutex m_closeMutex;
  std::wstring m_root;
  std::string m_openKey;
  std::vector<Shot> m_openShots;
  unsigned int m_imagesSent;
};

#endif // __PROXYRECORDINGS_H__
