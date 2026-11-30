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

#ifndef __RFB_AUTH_DEFS_H_INCLUDED__
#define __RFB_AUTH_DEFS_H_INCLUDED__

#include "util/inttypes.h"

class SecurityDefs
{
public:
  static const UINT32 INVALID = 0;
  static const UINT32 NONE = 1;
  static const UINT32 VNC = 2;
  static const UINT32 TIGHT = 16;
  static UINT32 convertFromAuthType(UINT32 authType);
};

// SecurityResult of the RFB handshake (U32, then for anything but OK a
// reason: U32 length and text).
class SecurityResultDefs
{
public:
  static const UINT32 OK = 0;
  static const UINT32 FAILED = 1;
  // The Windows logon (SSPI) succeeded, but the account has no Windows
  // session that can be shown, and the server needs the account's password
  // to start one: the reason says so, and the viewer connects again with
  // AuthDefs::SESSION_LOGON. Only sent to viewers that chose
  // TunnelDefs::TLS_IDENTITY_SIGN_IN.
  static const UINT32 SIGN_IN_NEEDED = 0x5349;
};

class AuthDefs
{
public:
  static const UINT32 NONE = 1;
  static const UINT32 VNC = 2;
  static const UINT32 EXTERNAL = 130;
  // Windows logon via SSPI "Negotiate" (Kerberos, falling back to NTLM).
  // Only offered inside the Tight security type.
  static const UINT32 SSPI = 140;
  // Password of up to 48 characters, checked in full (see LongPassAuthDefs).
  // Only offered inside the Tight security type.
  static const UINT32 LONGPASS = 141;
  // Credentials saved in a .vnc file, made by this server for the viewer's
  // MachineGuid and IP address (see SavedCredentials, SavedCredentialsDefs).
  // The viewer sends U32 length and the blob, U32 length and its machine ID
  // (UTF-8). Only offered over TLS.
  static const UINT32 SAVED_CREDENTIALS = 142;
  // A Windows user name and password, so the server can start the account's
  // Windows session if it has none (see rfb-sconn/RdpSessionHost.h). The
  // viewer sends two strings, U32 length and UTF-8: "DOMAIN\user" (or
  // user@domain) and the password. Only offered over TLS, by the service in
  // the "Connect like Remote Desktop Connection" mode, to viewers that chose
  // TunnelDefs::TLS_IDENTITY_SIGN_IN.
  static const UINT32 SESSION_LOGON = 143;

  static const char *const SIG_NONE;
  static const char *const SIG_VNC;
  static const char *const SIG_EXTERNAL;
  static const char *const SIG_SSPI;
  static const char *const SIG_LONGPASS;
  static const char *const SIG_SAVED_CREDENTIALS;
  static const char *const SIG_SESSION_LOGON;

  // Return TightVNC authentication method corresponding to a VNC-style
  // security type. Returns 0 if the specified security type does not map
  // to any valid authentication type supported in TightVNC.
  static UINT32 convertFromSecurityType(UINT32 securityType);
};

//
// Wire format of the AuthDefs::SSPI exchange (all integers big-endian):
//
//   client -> server: UINT32 tokenLength, tokenLength bytes of SSPI token.
//                     A zero length means the client gives up.
//   server -> client: UINT8 status, then
//                       STATUS_CONTINUE / STATUS_OK: UINT32 length + token
//                       STATUS_RETRY / STATUS_FAILED: UINT32 length + reason
//
// STATUS_RETRY lets the client start over with a new security context
// (typically after prompting for explicit credentials). After STATUS_OK or
// STATUS_FAILED the regular RFB SecurityResult message follows.
//
class SspiAuthDefs
{
public:
  static const UINT8 STATUS_OK = 0;
  static const UINT8 STATUS_CONTINUE = 1;
  static const UINT8 STATUS_RETRY = 2;
  static const UINT8 STATUS_FAILED = 3;

  // Upper bound for a single token or reason string on the wire.
  static const UINT32 MAX_MESSAGE_SIZE = 65536;
};

//
// Wire format of the AuthDefs::LONGPASS exchange (all integers big-endian):
//
//   server -> client: UINT8 count (1 or 2, one per configured password),
//                     count x { UINT32 iterations, 16 bytes salt },
//                     16 bytes random challenge
//   client -> server: count x 32 bytes
//                     HMAC-SHA256(PBKDF2-HMAC-SHA256(UTF-8 password, salt,
//                                                    iterations), challenge)
//
// The regular RFB SecurityResult message follows. See util/PasswordRecord.h.
//
class LongPassAuthDefs
{
public:
  static const UINT8 MAX_PASSWORDS = 2;
};

#endif // __RFB_AUTH_DEFS_H_INCLUDED__
