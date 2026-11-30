// Copyright (C) 2010,2011,2012 GlavSoft LLC.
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

#ifndef __SECUREVNCPROTOCOL_H__
#define __SECUREVNCPROTOCOL_H__

//
// SecureVNC opens a connection with its own 12-byte version message, sent by
// the server and echoed by the viewer, instead of RFB's "RFB 003.008\n".
// TightVNC and other VNC viewers and servers therefore cannot connect to
// SecureVNC or be connected to: only SecureVNC Viewer, SecureVNC Server and
// its web viewer talk to each other. After this message the session follows
// RFB 3.8 with the Tight security type and SecureVNC's extensions.
//
class SecureVncProtocol
{
public:
  static const size_t VERSION_LENGTH = 12;
  // "SecureVNC 1\n": SecureVNC protocol 1 (12 bytes, like RFB's).
  static const char *versionMessage() { return "SecureVNC 1\n"; }
  // True for any RFB version message ("RFB xxx.yyy\n"), from TightVNC or
  // other VNC software.
  static bool isRfbVersion(const char *message)
  {
    return message[0] == 'R' && message[1] == 'F' && message[2] == 'B' && message[3] == ' ';
  }
};

#endif // __SECUREVNCPROTOCOL_H__
