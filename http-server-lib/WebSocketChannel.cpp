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

#include "WebSocketChannel.h"
#include "thread/AutoLock.h"

static const UINT8 OPCODE_CONTINUATION = 0x0;
static const UINT8 OPCODE_TEXT = 0x1;
static const UINT8 OPCODE_BINARY = 0x2;
static const UINT8 OPCODE_CLOSE = 0x8;
static const UINT8 OPCODE_PING = 0x9;
static const UINT8 OPCODE_PONG = 0xA;

WebSocketChannel::WebSocketChannel(SocketStream *socketStream, TlsChannel *tls)
: m_socketStream(socketStream),
  m_tls(tls),
  m_payloadLeft(0),
  m_maskPos(0)
{
  memset(m_mask, 0, sizeof(m_mask));
}

WebSocketChannel::~WebSocketChannel()
{
  delete m_tls;
  delete m_socketStream;
}

void WebSocketChannel::readFully(void *buffer, size_t len)
{
  char *p = (char *)buffer;
  while (len > 0) {
    size_t n = m_tls->read(p, len);
    p += n;
    len -= n;
  }
}

void WebSocketChannel::nextDataFrame()
{
  while (m_payloadLeft == 0) {
    UINT8 header[2];
    readFully(header, sizeof(header));
    UINT8 opcode = header[0] & 0x0F;
    bool masked = (header[1] & 0x80) != 0;
    UINT64 length = header[1] & 0x7F;
    if (length == 126) {
      UINT8 ext[2];
      readFully(ext, sizeof(ext));
      length = ((UINT64)ext[0] << 8) | ext[1];
    } else if (length == 127) {
      UINT8 ext[8];
      readFully(ext, sizeof(ext));
      length = 0;
      for (int i = 0; i < 8; i++) {
        length = (length << 8) | ext[i];
      }
    }
    if (!masked) {
      throw IOException(_T("WebSocket: unmasked frame from the browser"));
    }
    if (length > MAX_FRAME_SIZE) {
      throw IOException(_T("WebSocket: frame too large"));
    }
    readFully(m_mask, sizeof(m_mask));
    m_maskPos = 0;

    if (opcode == OPCODE_BINARY || opcode == OPCODE_TEXT ||
        opcode == OPCODE_CONTINUATION) {
      m_payloadLeft = length;
      continue;
    }

    // Control frames are short and handled here.
    if (length > 125) {
      throw IOException(_T("WebSocket: invalid control frame"));
    }
    std::vector<UINT8> payload((size_t)length + 1);
    if (length > 0) {
      readFully(&payload.front(), (size_t)length);
      for (size_t i = 0; i < (size_t)length; i++) {
        payload[i] ^= m_mask[i % 4];
      }
    }
    if (opcode == OPCODE_PING) {
      writeFrame(OPCODE_PONG, &payload.front(), (size_t)length);
    } else if (opcode == OPCODE_CLOSE) {
      try {
        writeFrame(OPCODE_CLOSE, &payload.front(), length >= 2 ? 2 : 0);
      } catch (...) {
      }
      throw IOException(_T("The browser closed the connection"));
    } else if (opcode != OPCODE_PONG) {
      throw IOException(_T("WebSocket: unknown frame type"));
    }
  }
}

size_t WebSocketChannel::read(void *buffer, size_t len) throw(IOException)
{
  if (len == 0) {
    return 0;
  }
  nextDataFrame();
  size_t n = len;
  if ((UINT64)n > m_payloadLeft) {
    n = (size_t)m_payloadLeft;
  }
  n = m_tls->read(buffer, n);
  UINT8 *p = (UINT8 *)buffer;
  for (size_t i = 0; i < n; i++) {
    p[i] ^= m_mask[m_maskPos];
    m_maskPos = (m_maskPos + 1) % 4;
  }
  m_payloadLeft -= n;
  return n;
}

size_t WebSocketChannel::write(const void *buffer, size_t len) throw(IOException)
{
  writeFrame(OPCODE_BINARY, buffer, len);
  return len;
}

void WebSocketChannel::writeFrame(UINT8 opcode, const void *payload, size_t len)
{
  std::vector<UINT8> frame;
  frame.reserve(len + 10);
  frame.push_back(0x80 | opcode);
  if (len < 126) {
    frame.push_back((UINT8)len);
  } else if (len <= 0xFFFF) {
    frame.push_back(126);
    frame.push_back((UINT8)(len >> 8));
    frame.push_back((UINT8)len);
  } else {
    frame.push_back(127);
    for (int shift = 56; shift >= 0; shift -= 8) {
      frame.push_back((UINT8)((UINT64)len >> shift));
    }
  }
  const UINT8 *bytes = (const UINT8 *)payload;
  frame.insert(frame.end(), bytes, bytes + len);

  AutoLock al(&m_writeMutex);
  size_t written = 0;
  while (written < frame.size()) {
    written += m_tls->write(&frame.front() + written, frame.size() - written);
  }
}

size_t WebSocketChannel::available()
{
  if (m_payloadLeft == 0) {
    return 0;
  }
  size_t n = m_tls->available();
  if ((UINT64)n > m_payloadLeft) {
    n = (size_t)m_payloadLeft;
  }
  return n;
}

void WebSocketChannel::close()
{
  m_tls->close();
}

void WebSocketChannel::flush()
{
  m_tls->flush();
}
