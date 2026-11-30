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

#ifndef __TLSCERTIFICATE_H__
#define __TLSCERTIFICATE_H__

#include "util/CommonHeader.h"

#include <wincrypt.h>

//
// Self-signed TLS certificates kept in the Windows "My" certificate store:
// one for the server computer and one for the viewer's user. A certificate
// is created the first time it is needed, reused while it is valid and
// replaced by a new one once it has expired.
//
class TlsCertificate
{
public:
  enum Role {
    SERVER,
    USER
  };

  // How long a new certificate is valid.
  static const int VALIDITY_DAYS = 365;
  // RSA key size of new certificates; self-signed certificates with smaller
  // keys are replaced like expired ones.
  static const DWORD KEY_BITS = 4096;

  // Returns a valid certificate with a private key, creating one if there is
  // none or the existing one has expired. machineStore selects the local
  // machine store (service) instead of the current user's store.
  // The caller frees the result with CertFreeCertificateContext().
  // @throw Exception on failure.
  static PCCERT_CONTEXT getOrCreate(Role role, bool machineStore);

  // Like getOrCreate(), but never creates or deletes anything.
  // Returns NULL if there is no valid certificate.
  static PCCERT_CONTEXT find(Role role, bool machineStore);

  // SHA-256 fingerprint of the encoded certificate, as "AB:CD:...".
  static void getFingerprint(PCCERT_CONTEXT cert, StringStorage *fingerprint);

  // Finds a certificate installed by the administrator (for example from a
  // company PKI or a public certificate authority) in the Personal store of
  // the computer (machineStore) or of the current user, by its SHA-1
  // thumbprint as Windows shows it (spaces and colons are ignored).
  // Returns NULL and explains why in *problem if it is missing, not valid
  // now or its private key cannot be used.
  // The caller frees the result with CertFreeCertificateContext().
  static PCCERT_CONTEXT findByThumbprint(const TCHAR *thumbprint, bool machineStore,
                                         StringStorage *problem);

  // SHA-1 thumbprint of the certificate, as 40 hex digits.
  static void getThumbprint(PCCERT_CONTEXT cert, StringStorage *thumbprint);

  // Where the server's TLS certificate (viewer sessions and web access) came
  // from, see selectServerCertificate().
  enum ServerCertificateSource {
    CONFIGURED,   // the thumbprint set by the administrator
    CA_ISSUED,    // a CA-issued computer certificate found automatically
    SELF_SIGNED   // this computer's own "SecureVNC Server" certificate
  };

  // The certificate the server encrypts with:
  // - the configured thumbprint, if one is set; when that certificate cannot
  //   be used, returns NULL with the reason in *problem;
  // - otherwise a CA-issued computer certificate fit for this server
  //   (findCaIssuedComputerCertificate());
  // - otherwise the self-signed certificate, created if create is true (else
  //   NULL until it exists).
  // machineStore: the service (computer store) rather than the application.
  // The caller frees the result with CertFreeCertificateContext().
  static PCCERT_CONTEXT selectServerCertificate(const TCHAR *configuredThumbprint,
                                                bool machineStore, bool create,
                                                ServerCertificateSource *source,
                                                StringStorage *problem);

  // Finds the CA-issued certificate, valid the longest, that passes
  // checkCaIssuedServerCertificate() in the Local Computer Personal store
  // and, for the application (not machineStore), also in the current user's.
  // Returns NULL if there is none.
  static PCCERT_CONTEXT findCaIssuedComputerCertificate(bool machineStore);

  // True if the certificate can encrypt this server's connections: issued
  // by a certificate authority (not self-signed) that the chain engine
  // trusts, valid now, for server authentication, naming this computer (its
  // DNS host name or full DNS name), with a private key this process can
  // use. Revocation is not checked. Otherwise explains why in *problem.
  // engine: HCCE_LOCAL_MACHINE, NULL (current user) or a custom one.
  static bool checkCaIssuedServerCertificate(PCCERT_CONTEXT cert, HCERTCHAINENGINE engine,
                                             StringStorage *problem);

  // Deletes this program's own certificates for the role (the self-signed
  // "SecureVNC Server" / "SecureVNC Viewer" ones) and their private keys from
  // the store; certificates issued by a CA are never touched. Returns how
  // many were deleted, or -1 if the store cannot be opened.
  static int deleteOwnCertificates(Role role, bool machineStore);

private:
  static HCERTSTORE openStore(bool machineStore);
  // Finds the newest valid certificate; optionally deletes expired ones.
  static PCCERT_CONTEXT findValid(HCERTSTORE store, Role role,
                                  bool machineStore, bool deleteExpired);
  static PCCERT_CONTEXT create(HCERTSTORE store, Role role, bool machineStore);
  static void deleteKeyContainer(PCCERT_CONTEXT cert, bool machineStore);
  static const WCHAR *getFriendlyName(Role role);
};

#endif // __TLSCERTIFICATE_H__
