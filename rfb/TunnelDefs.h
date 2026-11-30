// Copyright (C) 2013 GlavSoft LLC.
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

#ifndef __TUNNELDEFS_H__
#define __TUNNELDEFS_H__

#include "util/inttypes.h"

class TunnelDefs
{
public:
  static const UINT32 NOTUNNEL = 0;
  // TLS 1.2 started right after the viewer picks this tunnel; everything
  // after it (logon, screen, input) is encrypted. Vendor VendorDefs::WINAUTH.
  static const UINT32 TLS = 140;
  // Like TLS, then the viewer reports its Windows user and computer name
  // (two UTF-8 strings, each a UINT32 length and the bytes).
  static const UINT32 TLS_IDENTITY = 141;
  // No encryption, then the same viewer report.
  static const UINT32 IDENTITY = 142;
  // Like TLS_IDENTITY, from a viewer that can give the server its password
  // to start a Windows session: a Windows logon (SSPI) refused only because
  // the account has no session ends with SecurityResult SIGN_IN_NEEDED, and
  // the viewer connects again with AuthDefs::SESSION_LOGON. Offered only by
  // the service in the "Connect like Remote Desktop Connection" mode.
  static const UINT32 TLS_IDENTITY_SIGN_IN = 143;
  static const char *const SIG_NONE;
  static const char *const SIG_TLS;
  static const char *const SIG_TLS_IDENTITY;
  static const char *const SIG_IDENTITY;
  static const char *const SIG_TLS_IDENTITY_SIGN_IN;
  // Longest user or computer name accepted from a viewer, in bytes.
  static const UINT32 MAX_IDENTITY_LENGTH = 512;
private:
};

#endif // __TUNNELDEFS_H__
