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

#ifndef __WEBSOCKETCHANNEL_H__
#define __WEBSOCKETCHANNEL_H__

#include "io-lib/Channel.h"
#include "io-lib/IOException.h"
#include "network/socket/SocketStream.h"
#include "network/TlsChannel.h"
#include "thread/LocalMutex.h"

#include <vector>

//
// RFB bytes carried in binary WebSocket messages (RFC 6455) over HTTPS,
// server side: frames from the browser are masked, ours are not.
//
class WebSocketChannel : public Channel
{
public:
  // Takes ownership of both; tls must have completed its handshake.
  WebSocketChannel(SocketStream *socketStream, TlsChannel *tls);
  virtual ~WebSocketChannel();

  // Largest message the browser may send (it sends only small RFB messages).
  static const UINT64 MAX_FRAME_SIZE = 1024 * 1024;

  //
  // Inherited from Channel.
  //
  virtual size_t read(void *buffer, size_t len) throw(IOException);
  virtual size_t write(const void *buffer, size_t len) throw(IOException);
  virtual size_t available();
  virtual void close();
  virtual void flush();

private:
  // Reads frame headers until a data frame with payload starts, answering
  // pings and closing on a close frame.
  void nextDataFrame();
  void readFully(void *buffer, size_t len);
  void writeFrame(UINT8 opcode, const void *payload, size_t len);

  SocketStream *m_socketStream;
  TlsChannel *m_tls;

  UINT64 m_payloadLeft;
  UINT8 m_mask[4];
  size_t m_maskPos;

  LocalMutex m_writeMutex;
};

#endif // __WEBSOCKETCHANNEL_H__
