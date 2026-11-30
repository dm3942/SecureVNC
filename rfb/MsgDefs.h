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

#ifndef __RFB_MSG_DEFS_H_INCLUDED__
#define __RFB_MSG_DEFS_H_INCLUDED__

#include "util/inttypes.h"

class ClientMsgDefs
{
public:
  static const UINT32 SET_PIXEL_FORMAT = 0;
  static const UINT32 FIX_COLOR_MAP_ENTRIES = 1;
  static const UINT32 SET_ENCODINGS = 2;
  static const UINT32 FB_UPDATE_REQUEST = 3;
  static const UINT32 KEYBOARD_EVENT = 4;
  static const UINT32 POINTER_EVENT = 5;
  static const UINT32 CLIENT_CUT_TEXT = 6;
  static const UINT32 CLIENT_CUT_TEXT_UTF8 = 0xFC000200;
  static const UINT32 ENABLE_CUT_TEXT_UTF8 = 0xFC000201;
  static const UINT32 ECHO_REQUEST = 0xFC000300;
  static const UINT32 SHARE_SESSION_REQUEST = 0xFC000400;
  static const UINT32 LIST_SESSIONS_REQUEST = 0xFC000401;
  static const UINT32 SWITCH_SESSION_REQUEST = 0xFC000402;
  static const UINT32 SAVE_CREDENTIALS_REQUEST = 0xFC000403;
  static const UINT32 AUDIO_REQUEST = 0xFC000500;
  static const UINT32 MONITORS_REQUEST = 0xFC000600;
};

class ServerMsgDefs
{
public:
  static const UINT32 FB_UPDATE = 0;
  static const UINT32 SET_COLOR_MAP_ENTRIES = 1;
  static const UINT32 BELL = 2;
  static const UINT32 SERVER_CUT_TEXT = 3;
  static const UINT32 SERVER_CUT_TEXT_UTF8 = 0xFC000200;
  static const UINT32 ECHO_RESPONSE = 0xFC000300;
  static const UINT32 SHARE_SESSION_REPLY = 0xFC000400;
  static const UINT32 SESSION_LIST = 0xFC000401;
  static const UINT32 SAVED_CREDENTIALS = 0xFC000403;
  static const UINT32 AUDIO = 0xFC000500;
  static const UINT32 MONITOR_LIST = 0xFC000600;
};

class Utf8CutTextDefs
{
public: 
    static const char *const CLIENT_CUT_TEXT_UTF8_SIG;
    static const char *const SERVER_CUT_TEXT_UTF8_SIG;
    static const char *const ENABLE_CUT_TEXT_UTF8_SIG;
};
class EchoExtensionDefs
{
public:
  static const char *const ECHO_REQUEST_SIG;
  static const char *const ECHO_RESPONSE_SIG;
};

// "Share session": a viewer asks for a link that lets anyone watch its
// session in a web browser, view-only and without a logon, for as long as
// the session lasts.
//
// SHARE_SESSION_REQUEST: U8 action (SHARE_START or SHARE_STOP).
// SHARE_SESSION_REPLY: U8 status, U16 HTTPS port of the server's web access,
// U32 length and UTF-8 text: the link's token for SHARE_STARTED (the link is
// https://<server>:<port>/share/<token>), the reason for SHARE_FAILED, empty
// for SHARE_STOPPED.
class SessionShareDefs
{
public:
  static const char *const SHARE_REQUEST_SIG;
  static const char *const SHARE_REPLY_SIG;

  static const UINT8 SHARE_STOP = 0;
  static const UINT8 SHARE_START = 1;

  static const UINT8 SHARE_STARTED = 0;
  static const UINT8 SHARE_STOPPED = 1;
  static const UINT8 SHARE_FAILED = 2;

  static const UINT32 MAX_TEXT_LENGTH = 1024;
};

// Windows sessions (the console, RDP sessions): which one the server shows,
// and switching to another.
//
// LIST_SESSIONS_REQUEST: no data.
// SWITCH_SESSION_REQUEST: U32 session ID, AUTOMATIC to follow the active
// session, or CONSOLE for whatever session the console has. Otherwise the
// server stays on the session it showed when the first viewer connected. A
// choice lasts until every viewer has disconnected.
// SESSION_LIST (the answer to both): U8 flags (LIST_*), U32 the shown
// session, U16 count, then per session U32 ID, U8 flags (SESSION_*), and two
// strings: its name and its user (DOMAIN\user, empty if nobody has logged
// on); last a string with a note (why switching is not possible, or what a
// switch did). Strings are U32 length and UTF-8.
class SessionSwitchDefs
{
public:
  static const char *const LIST_REQUEST_SIG;
  static const char *const SWITCH_REQUEST_SIG;
  static const char *const LIST_SIG;

  static const UINT32 AUTOMATIC = 0xFFFFFFFF;
  static const UINT32 CONSOLE = 0xFFFFFFFE;

  static const UINT8 LIST_CAN_SWITCH = 1;
  static const UINT8 LIST_AUTOMATIC = 2;     // the server follows the active session
  static const UINT8 LIST_SWITCH_REPLY = 4;  // the answer to SWITCH_SESSION_REQUEST
  static const UINT8 LIST_ERROR = 8;         // the note says why the switch failed
  static const UINT8 LIST_CONSOLE_CHOSEN = 16; // a viewer chose CONSOLE

  static const UINT8 SESSION_ACTIVE = 1;
  static const UINT8 SESSION_CONSOLE = 2;

  static const UINT32 MAX_SESSIONS = 256;
  static const UINT32 MAX_TEXT_LENGTH = 1024;
};

// Saving the logon in a .vnc file (see SavedCredentials): the viewer sends
// the credentials and its MachineGuid; the server checks the logon and
// answers with credentials only it can open, accepted later only with that
// MachineGuid and from the IP address it saw now. Only over TLS.
//
// SAVE_CREDENTIALS_REQUEST: three strings (U32 length, UTF-8): user (empty
// for the VNC password), password, machine ID.
// SAVED_CREDENTIALS: U8 status (SAVED or FAILED), U32 length and the
// encrypted credentials (SAVED) or the reason (FAILED, UTF-8).
class SavedCredentialsDefs
{
public:
  static const char *const REQUEST_SIG;
  static const char *const REPLY_SIG;

  static const UINT8 SAVED = 0;
  static const UINT8 FAILED = 1;

  static const UINT32 MAX_TEXT_LENGTH = 256;
  static const UINT32 MAX_REPLY_LENGTH = 8192;
};

// Audio: the sound the shown Windows session plays, sent to viewers that
// ask for it. Off unless the server allows it (and, through a Share Proxy,
// the grant); a viewer only gets it after asking. Audio has its own
// messages: losing or stopping it never affects the screen session.
//
// AUDIO_REQUEST: U8 action (STOP or START), U8 codec (PCM16 or IMA_ADPCM),
// U8 channels (1 or 2), U32 sample rate (RATE_FULL or RATE_HALF).
// AUDIO: U8 type, then
//   STARTED: U8 codec, U8 channels, U32 sample rate (what the server sends);
//   DATA: U32 length and a block (see AudioCodec), at most MAX_BLOCK bytes;
//   STOPPED: U32 length and UTF-8 text: why (empty when the viewer asked).
// A block: U16 frame count (big endian), then for PCM16 the samples as
// little-endian S16, channels interleaved; for IMA_ADPCM per channel S16
// first sample (little endian), U8 step index, U8 0, then for each further
// frame one 4-bit code per channel, low nibble first.
class AudioDefs
{
public:
  static const char *const REQUEST_SIG;
  static const char *const AUDIO_SIG;

  static const UINT8 STOP = 0;
  static const UINT8 START = 1;

  static const UINT8 PCM16 = 0;
  static const UINT8 IMA_ADPCM = 1;

  static const UINT32 RATE_FULL = 24000;
  static const UINT32 RATE_HALF = 12000;

  static const UINT8 STARTED = 0;
  static const UINT8 DATA = 1;
  static const UINT8 STOPPED = 2;

  static const UINT32 MAX_BLOCK = 65536;
  static const UINT32 MAX_TEXT_LENGTH = 1024;
};

// Monitors: the layout of the remote computer's monitors, so that a viewer
// can show all of them or one (it then asks for updates of that area only).
// Every viewer may ask; it is the same for all of them.
//
// MONITORS_REQUEST: no data.
// MONITOR_LIST: U16 count (at most MAX_COUNT), then per monitor U16 x,
// U16 y, U16 width, U16 height in framebuffer coordinates and U8 flags
// (PRIMARY), ordered left to right, then top to bottom. Sent in answer to a
// request; viewers ask again when the desktop size changes.
class MonitorDefs
{
public:
  static const char *const REQUEST_SIG;
  static const char *const LIST_SIG;

  static const UINT8 PRIMARY = 1;
  static const UINT16 MAX_COUNT = 16;
};

#endif // __RFB_MSG_DEFS_H_INCLUDED__
