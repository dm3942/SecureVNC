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

#ifndef _SERVER_IDENTITY_VERIFIER_H_
#define _SERVER_IDENTITY_VERIFIER_H_

#include "util/CommonHeader.h"

//
// Decides whether to trust a server, the way SSH checks known host keys.
// Both methods are called before any password is sent.
//
class ServerIdentityVerifier
{
public:
  virtual ~ServerIdentityVerifier() {}

  // Called after the TLS handshake with the SHA-1 thumbprint of the server
  // certificate (as Windows certificate tools show it) and its SHA-256
  // fingerprint (what older versions remembered). Returns false to disconnect.
  virtual bool verifyServerCertificate(const TCHAR *thumbprint,
                                       const TCHAR *sha256Fingerprint) = 0;

  // Called after a TLS handshake that fell back to TLS 1.2 because the
  // server's Windows has no TLS 1.3 (this computer has it). Returns false to
  // disconnect.
  virtual bool allowTls12Connection() = 0;
};

#endif
