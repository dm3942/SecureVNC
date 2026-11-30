// Copyright (C) 2011,2012 GlavSoft LLC.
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

#ifndef __KNOWNHOSTSVERIFIER_H__
#define __KNOWNHOSTSVERIFIER_H__

#include "viewer-core/ServerIdentityVerifier.h"
#include "ConnectionData.h"

//
// SSH-style trust for server certificates: the fingerprint of each server
// ("host:port") is remembered in
// HKCU\Software\SecureVNC\Viewer\KnownHosts after the user accepts it once.
// A changed fingerprint is reported with a warning. (Unencrypted servers are
// refused outright: SecureVNC always encrypts.)
//
class KnownHostsVerifier : public ServerIdentityVerifier
{
public:
  KnownHostsVerifier(ConnectionData *connectionData);
  virtual ~KnownHostsVerifier();

  virtual bool verifyServerCertificate(const TCHAR *thumbprint,
                                       const TCHAR *sha256Fingerprint);
  virtual bool allowTls12Connection();

  static const TCHAR KNOWN_HOSTS_PATH[];

private:
  // "host:port", or empty when the server's address is unknown (incoming
  // connections), in which case nothing is remembered.
  void getHostKey(StringStorage *key);
  bool getKnownFingerprint(const TCHAR *key, StringStorage *fingerprint);
  void rememberFingerprint(const TCHAR *key, const TCHAR *fingerprint);
  // How a remembered value is shown: a thumbprint as it is, an older
  // SHA-256 fingerprint split over two lines.
  static void formatFingerprint(const TCHAR *fingerprint, StringStorage *out);
  static bool ask(const TCHAR *message, bool warning);

  ConnectionData *m_connectionData;
};

#endif // __KNOWNHOSTSVERIFIER_H__
