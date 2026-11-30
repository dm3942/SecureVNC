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

#ifndef __TLSCHANNEL_H__
#define __TLSCHANNEL_H__

#include "io-lib/Channel.h"
#include "io-lib/IOException.h"
#include "thread/LocalMutex.h"

#include <wincrypt.h>
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <security.h>

#include <vector>

//
// Channel that passes data through to the transport unchanged until
// startServer() or startClient() completes a TLS handshake (Windows
// SChannel); from then on everything written and read is encrypted.
//
// This class asks SChannel for TLS 1.3 only. TLS 1.2 needs a provider set
// with setTls12Provider(): the viewer sets one compiled in from
// tls12/Tls12Credentials.cpp, the server one from SecureVNCTls12.dll, which
// it loads only on Windows without TLS 1.3 (tvnserver-app/Tls12Library).
//
// One thread may read while another writes, as the RFB code does.
//
class TlsChannel : public Channel
{
public:
  TlsChannel(Channel *transport);
  virtual ~TlsChannel();

  // Protocol versions a handshake may use. SChannel supports TLS 1.3 from
  // Windows 11 and Windows Server 2022 (Environment::isTls13Supported()).
  enum Protocols {
    // TLS 1.3, and TLS 1.2 if a TLS 1.2 provider is set (callers warn about
    // it): on Windows with TLS 1.3 also for peers without it, on older
    // Windows TLS 1.2 only. Without a provider, TLS 1.3 only, and older
    // Windows cannot connect at all. Viewer connections.
    TLS13_PREFERRED,
    // TLS 1.3 and nothing else; fails on older Windows. Web access.
    TLS13_ONLY
  };

  // Gets an SChannel credentials handle that allows TLS 1.2 (and TLS 1.3
  // as well when tls13Windows is TRUE). See tls12/Tls12Credentials.h.
  typedef SECURITY_STATUS (WINAPI *Tls12Provider)(unsigned long direction, PCCERT_CONTEXT cert,
                                                  DWORD flags, BOOL tls13Windows,
                                                  PCredHandle cred, PTimeStamp expiry);

  // Sets the TLS 1.2 provider for all TLS channels of this process, once at
  // start-up before any connection; 0 (the default) means TLS 1.3 only.
  static void setTls12Provider(Tls12Provider provider);
  static bool hasTls12Provider();

  // Server side handshake with the given certificate. Unless
  // requestClientCert is false (web browsers), asks the client for its
  // certificate but does not require a trusted one.
  // @throw IOException on failure.
  void startServer(PCCERT_CONTEXT serverCert, bool requestClientCert = true,
                   Protocols protocols = TLS13_PREFERRED);

  // Client side handshake. The server certificate is not validated here;
  // the caller checks getPeerFingerprint() itself (like SSH known hosts).
  // clientCert may be NULL.
  // @throw IOException on failure.
  void startClient(PCCERT_CONTEXT clientCert, const TCHAR *serverName,
                   Protocols protocols = TLS13_PREFERRED);

  bool isEncrypted() const { return m_isEncrypted; }

  // SHA-256 fingerprint of the peer certificate, or false if it sent none.
  bool getPeerFingerprint(StringStorage *fingerprint);

  // SHA-1 thumbprint of the peer certificate (40 hex digits, as Windows
  // certificate tools show it), or false if it sent none.
  bool getPeerThumbprint(StringStorage *thumbprint);

  // Describes the negotiated protocol and cipher, for logging.
  void getConnectionInfo(StringStorage *info);

  // True once the handshake negotiated TLS 1.3.
  bool isTls13();

  //
  // Inherited from Channel.
  //
  virtual size_t read(void *buffer, size_t len) throw(IOException);
  virtual size_t write(const void *buffer, size_t len) throw(IOException);
  virtual size_t available();
  virtual void close();
  virtual void flush();

private:
  void writeRaw(const void *buffer, size_t len);
  // Appends at least one byte read from the transport to m_received.
  void receiveMore();
  void finishHandshake();
  // Gets a credentials handle for the given direction (SECPKG_CRED_INBOUND
  // or SECPKG_CRED_OUTBOUND) allowing the protocols wanted.
  SECURITY_STATUS acquireCredentials(unsigned long direction, PCCERT_CONTEXT *cert,
                                     DWORD flags, Protocols protocols);
  // Hands a TLS 1.3 post-handshake message (session ticket, key update)
  // that DecryptMessage reported with SEC_I_RENEGOTIATE back to SChannel.
  void processPostHandshake(const std::vector<char> &token);
  void releaseHandles();
  static void throwStatus(const TCHAR *what, SECURITY_STATUS status);

  static Tls12Provider s_tls12Provider;

  Channel *m_transport;
  bool m_isEncrypted;

  CredHandle m_cred;
  bool m_hasCred;
  CtxtHandle m_ctx;
  bool m_hasCtx;
  bool m_isServer;
  unsigned long m_requestFlags;
  SecPkgContext_StreamSizes m_sizes;

  // Encrypted bytes received but not yet decrypted.
  std::vector<char> m_received;
  // Decrypted bytes not yet returned by read().
  std::vector<char> m_plain;
  size_t m_plainPos;

  LocalMutex m_readMutex;
  LocalMutex m_writeMutex;
};

#endif // __TLSCHANNEL_H__
