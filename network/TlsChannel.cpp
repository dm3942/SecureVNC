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

#include "TlsChannel.h"
#include "TlsCertificate.h"
#include "thread/AutoLock.h"
#include "win-system/Environment.h"

// SCH_CREDENTIALS, which TLS 1.3 needs, is declared only with this.
#define SCHANNEL_USE_BLACKLISTS
#include <subauth.h>
#include <schannel.h>

#pragma comment(lib, "secur32.lib")

static const size_t RECEIVE_CHUNK_SIZE = 16384;

TlsChannel::TlsChannel(Channel *transport)
: m_transport(transport),
  m_isEncrypted(false),
  m_hasCred(false),
  m_hasCtx(false),
  m_isServer(false),
  m_requestFlags(0),
  m_plainPos(0)
{
  SecInvalidateHandle(&m_cred);
  SecInvalidateHandle(&m_ctx);
  memset(&m_sizes, 0, sizeof(m_sizes));
}

TlsChannel::~TlsChannel()
{
  releaseHandles();
}

void TlsChannel::releaseHandles()
{
  if (m_hasCtx) {
    DeleteSecurityContext(&m_ctx);
    m_hasCtx = false;
  }
  if (m_hasCred) {
    FreeCredentialsHandle(&m_cred);
    m_hasCred = false;
  }
}

void TlsChannel::throwStatus(const TCHAR *what, SECURITY_STATUS status)
{
  StringStorage message;
  if (status == SEC_E_ALGORITHM_MISMATCH || status == SEC_E_UNSUPPORTED_FUNCTION) {
    message.format(_T("%s: the two computers have no TLS version in common; this ")
                   _T("connection needs TLS 1.3 (Windows 11, Windows Server 2022 or later) ")
                   _T("or TLS 1.2 (SChannel error 0x%08X)"), what, (unsigned int)status);
  } else {
    message.format(_T("%s (SChannel error 0x%08X)"), what, (unsigned int)status);
  }
  throw IOException(message.getString());
}

void TlsChannel::writeRaw(const void *buffer, size_t len)
{
  const char *bytes = (const char *)buffer;
  while (len > 0) {
    size_t written = m_transport->write(bytes, len);
    bytes += written;
    len -= written;
  }
}

void TlsChannel::receiveMore()
{
  char buffer[RECEIVE_CHUNK_SIZE];
  size_t received = m_transport->read(buffer, sizeof(buffer));
  m_received.insert(m_received.end(), buffer, buffer + received);
}

TlsChannel::Tls12Provider TlsChannel::s_tls12Provider = 0;

void TlsChannel::setTls12Provider(Tls12Provider provider)
{
  s_tls12Provider = provider;
}

bool TlsChannel::hasTls12Provider()
{
  return s_tls12Provider != 0;
}

SECURITY_STATUS TlsChannel::acquireCredentials(unsigned long direction, PCCERT_CONTEXT *cert,
                                               DWORD flags, Protocols protocols)
{
  bool tls13 = Environment::isTls13Supported();
  bool tls12 = protocols == TLS13_PREFERRED && s_tls12Provider != 0;
  if (!tls13 && !tls12) {
    if (protocols == TLS13_ONLY) {
      throw IOException(_T("TLS 1.3 is required, but this version of Windows does not support it ")
                        _T("(it needs Windows 11, Windows Server 2022 or later)"));
    }
    throw IOException(_T("This version of Windows has no TLS 1.3, and TLS 1.2 support ")
                      _T("(SecureVNCTls12.dll next to the program) is not installed: ")
                      _T("repair or reinstall SecureVNC"));
  }
  PCCERT_CONTEXT certificate = cert != NULL ? *cert : NULL;
  TimeStamp expiry;
  if (tls12) {
    return s_tls12Provider(direction, certificate, flags, tls13 ? TRUE : FALSE,
                           &m_cred, &expiry);
  }
  // TLS 1.3 only. SCH_CREDENTIALS lists the protocols to turn off.
  TLS_PARAMETERS tlsParameters;
  memset(&tlsParameters, 0, sizeof(tlsParameters));
  tlsParameters.grbitDisabledProtocols = ~(DWORD)SP_PROT_TLS1_3;
  SCH_CREDENTIALS cred;
  memset(&cred, 0, sizeof(cred));
  cred.dwVersion = SCH_CREDENTIALS_VERSION;
  if (certificate != NULL) {
    cred.cCreds = 1;
    cred.paCred = cert;
  }
  cred.dwFlags = flags;
  cred.cTlsParameters = 1;
  cred.pTlsParameters = &tlsParameters;
  return AcquireCredentialsHandle(NULL, (LPTSTR)UNISP_NAME, direction, NULL,
                                  &cred, NULL, NULL, &m_cred, &expiry);
}

void TlsChannel::startServer(PCCERT_CONTEXT serverCert, bool requestClientCert,
                             Protocols protocols)
{
  // The client certificate is self-signed; it is not mapped to an account.
  TimeStamp expiry;
  SECURITY_STATUS status =
    acquireCredentials(SECPKG_CRED_INBOUND, &serverCert,
                       SCH_CRED_NO_SYSTEM_MAPPER | SCH_USE_STRONG_CRYPTO, protocols);
  if (status != SEC_E_OK) {
    throwStatus(_T("Cannot load the server TLS certificate"), status);
  }
  m_hasCred = true;

  const unsigned long requestFlags =
    ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
    ASC_REQ_EXTENDED_ERROR | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM |
    (requestClientCert ? ASC_REQ_MUTUAL_AUTH : 0);
  m_isServer = true;
  m_requestFlags = requestFlags;

  for (;;) {
    if (m_received.empty()) {
      receiveMore();
    }

    SecBuffer inBuffers[2];
    inBuffers[0].BufferType = SECBUFFER_TOKEN;
    inBuffers[0].cbBuffer = (unsigned long)m_received.size();
    inBuffers[0].pvBuffer = &m_received.front();
    inBuffers[1].BufferType = SECBUFFER_EMPTY;
    inBuffers[1].cbBuffer = 0;
    inBuffers[1].pvBuffer = NULL;
    SecBufferDesc inDesc = { SECBUFFER_VERSION, 2, inBuffers };

    SecBuffer outBuffer = { 0, SECBUFFER_TOKEN, NULL };
    SecBufferDesc outDesc = { SECBUFFER_VERSION, 1, &outBuffer };

    unsigned long contextAttrs = 0;
    status = AcceptSecurityContext(&m_cred, m_hasCtx ? &m_ctx : NULL, &inDesc,
                                   requestFlags, 0, &m_ctx, &outDesc,
                                   &contextAttrs, &expiry);
    if (status == SEC_E_INCOMPLETE_MESSAGE) {
      receiveMore();
      continue;
    }
    if (status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED) {
      m_hasCtx = true;
    }
    // Send the handshake reply, or the alert describing a failure.
    if (outBuffer.pvBuffer != NULL) {
      if (outBuffer.cbBuffer != 0) {
        writeRaw(outBuffer.pvBuffer, outBuffer.cbBuffer);
      }
      FreeContextBuffer(outBuffer.pvBuffer);
    }
    if (FAILED(status)) {
      throwStatus(_T("TLS handshake with the viewer failed"), status);
    }

    if (inBuffers[1].BufferType == SECBUFFER_EXTRA && inBuffers[1].cbBuffer != 0) {
      m_received.erase(m_received.begin(), m_received.end() - inBuffers[1].cbBuffer);
    } else {
      m_received.clear();
    }

    if (status == SEC_E_OK) {
      break;
    }
  }
  finishHandshake();
}

void TlsChannel::startClient(PCCERT_CONTEXT clientCert, const TCHAR *serverName,
                             Protocols protocols)
{
  // The server certificate is self-signed and checked by fingerprint.
  TimeStamp expiry;
  SECURITY_STATUS status =
    acquireCredentials(SECPKG_CRED_OUTBOUND, &clientCert,
                       SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS |
                       SCH_USE_STRONG_CRYPTO, protocols);
  if (status != SEC_E_OK) {
    throwStatus(_T("Cannot prepare the TLS connection"), status);
  }
  m_hasCred = true;

  const unsigned long requestFlags =
    ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
    ISC_REQ_EXTENDED_ERROR | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM |
    ISC_REQ_USE_SUPPLIED_CREDS;
  m_isServer = false;
  m_requestFlags = requestFlags;
  StringStorage target(serverName != 0 ? serverName : _T(""));
  TCHAR *targetName = target.isEmpty() ? NULL : (TCHAR *)target.getString();

  bool firstCall = true;
  bool needInput = false;
  for (;;) {
    if (!firstCall && (needInput || m_received.empty())) {
      receiveMore();
    }
    needInput = false;

    SecBuffer inBuffers[2];
    inBuffers[0].BufferType = SECBUFFER_TOKEN;
    inBuffers[0].cbBuffer = (unsigned long)m_received.size();
    inBuffers[0].pvBuffer = m_received.empty() ? NULL : &m_received.front();
    inBuffers[1].BufferType = SECBUFFER_EMPTY;
    inBuffers[1].cbBuffer = 0;
    inBuffers[1].pvBuffer = NULL;
    SecBufferDesc inDesc = { SECBUFFER_VERSION, 2, inBuffers };

    SecBuffer outBuffer = { 0, SECBUFFER_TOKEN, NULL };
    SecBufferDesc outDesc = { SECBUFFER_VERSION, 1, &outBuffer };

    unsigned long contextAttrs = 0;
    status = InitializeSecurityContext(&m_cred, firstCall ? NULL : &m_ctx, targetName,
                                       requestFlags, 0, 0,
                                       firstCall ? NULL : &inDesc, 0,
                                       firstCall ? &m_ctx : NULL,
                                       &outDesc, &contextAttrs, &expiry);
    if (status == SEC_E_INCOMPLETE_MESSAGE) {
      needInput = true;
      continue;
    }
    if (firstCall && (status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED)) {
      m_hasCtx = true;
    }
    if (outBuffer.pvBuffer != NULL) {
      if (outBuffer.cbBuffer != 0) {
        writeRaw(outBuffer.pvBuffer, outBuffer.cbBuffer);
      }
      FreeContextBuffer(outBuffer.pvBuffer);
    }
    if (status == SEC_I_INCOMPLETE_CREDENTIALS) {
      // The server asked for a certificate we cannot give; go on without.
      firstCall = false;
      continue;
    }
    if (FAILED(status)) {
      throwStatus(_T("TLS handshake with the server failed"), status);
    }

    if (!firstCall) {
      if (inBuffers[1].BufferType == SECBUFFER_EXTRA && inBuffers[1].cbBuffer != 0) {
        m_received.erase(m_received.begin(), m_received.end() - inBuffers[1].cbBuffer);
      } else {
        m_received.clear();
      }
    }
    firstCall = false;

    if (status == SEC_E_OK) {
      break;
    }
  }
  finishHandshake();
}

void TlsChannel::processPostHandshake(const std::vector<char> &token)
{
  std::vector<char> input(token);
  SecBuffer inBuffers[2];
  inBuffers[0].BufferType = SECBUFFER_TOKEN;
  inBuffers[0].cbBuffer = (unsigned long)input.size();
  inBuffers[0].pvBuffer = input.empty() ? NULL : &input.front();
  inBuffers[1].BufferType = SECBUFFER_EMPTY;
  inBuffers[1].cbBuffer = 0;
  inBuffers[1].pvBuffer = NULL;
  SecBufferDesc inDesc = { SECBUFFER_VERSION, 2, inBuffers };

  SecBuffer outBuffer = { 0, SECBUFFER_TOKEN, NULL };
  SecBufferDesc outDesc = { SECBUFFER_VERSION, 1, &outBuffer };

  unsigned long contextAttrs = 0;
  TimeStamp expiry;
  SECURITY_STATUS status;
  if (m_isServer) {
    status = AcceptSecurityContext(&m_cred, &m_ctx, &inDesc, m_requestFlags, 0, NULL,
                                   &outDesc, &contextAttrs, &expiry);
  } else {
    status = InitializeSecurityContext(&m_cred, &m_ctx, NULL, m_requestFlags, 0, 0,
                                       &inDesc, 0, NULL, &outDesc, &contextAttrs, &expiry);
  }
  if (outBuffer.pvBuffer != NULL) {
    if (outBuffer.cbBuffer != 0) {
      AutoLock al(&m_writeMutex);
      writeRaw(outBuffer.pvBuffer, outBuffer.cbBuffer);
    }
    FreeContextBuffer(outBuffer.pvBuffer);
  }
  if (FAILED(status)) {
    throwStatus(_T("TLS post-handshake message failed"), status);
  }
  // Records after the handshake message are application data again.
  if (inBuffers[1].BufferType == SECBUFFER_EXTRA && inBuffers[1].cbBuffer != 0) {
    m_received.assign(input.end() - inBuffers[1].cbBuffer, input.end());
  } else {
    m_received.clear();
  }
}

void TlsChannel::finishHandshake()
{
  SECURITY_STATUS status = QueryContextAttributes(&m_ctx, SECPKG_ATTR_STREAM_SIZES, &m_sizes);
  if (status != SEC_E_OK) {
    throwStatus(_T("Cannot query the TLS stream sizes"), status);
  }
  // Bytes left over from the handshake are already application data.
  m_isEncrypted = true;
}

bool TlsChannel::getPeerFingerprint(StringStorage *fingerprint)
{
  if (!m_hasCtx) {
    return false;
  }
  PCCERT_CONTEXT peerCert = NULL;
  if (QueryContextAttributes(&m_ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &peerCert) != SEC_E_OK ||
      peerCert == NULL) {
    return false;
  }
  TlsCertificate::getFingerprint(peerCert, fingerprint);
  CertFreeCertificateContext(peerCert);
  return true;
}

bool TlsChannel::getPeerThumbprint(StringStorage *thumbprint)
{
  if (!m_hasCtx) {
    return false;
  }
  PCCERT_CONTEXT peerCert = NULL;
  if (QueryContextAttributes(&m_ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &peerCert) != SEC_E_OK ||
      peerCert == NULL) {
    return false;
  }
  TlsCertificate::getThumbprint(peerCert, thumbprint);
  CertFreeCertificateContext(peerCert);
  return !thumbprint->isEmpty();
}

void TlsChannel::getConnectionInfo(StringStorage *info)
{
  SecPkgContext_ConnectionInfo connectionInfo;
  if (!m_hasCtx ||
      QueryContextAttributes(&m_ctx, SECPKG_ATTR_CONNECTION_INFO, &connectionInfo) != SEC_E_OK) {
    info->setString(_T("unknown"));
    return;
  }
  const TCHAR *protocol = _T("TLS");
  if (connectionInfo.dwProtocol & SP_PROT_TLS1_3) {
    protocol = _T("TLS 1.3");
  } else if (connectionInfo.dwProtocol & SP_PROT_TLS1_2) {
    protocol = _T("TLS 1.2");
  }
  info->format(_T("%s, cipher 0x%04X (%u bits)"), protocol,
               (unsigned int)connectionInfo.aiCipher,
               (unsigned int)connectionInfo.dwCipherStrength);
}

bool TlsChannel::isTls13()
{
  SecPkgContext_ConnectionInfo connectionInfo;
  return m_hasCtx &&
         QueryContextAttributes(&m_ctx, SECPKG_ATTR_CONNECTION_INFO, &connectionInfo) == SEC_E_OK &&
         (connectionInfo.dwProtocol & SP_PROT_TLS1_3) != 0;
}

size_t TlsChannel::write(const void *buffer, size_t len)
{
  if (!m_isEncrypted) {
    return m_transport->write(buffer, len);
  }

  AutoLock al(&m_writeMutex);
  const char *data = (const char *)buffer;
  size_t left = len;
  std::vector<char> message(m_sizes.cbHeader + m_sizes.cbMaximumMessage + m_sizes.cbTrailer);
  while (left > 0) {
    size_t chunk = left < m_sizes.cbMaximumMessage ? left : m_sizes.cbMaximumMessage;
    memcpy(&message[m_sizes.cbHeader], data, chunk);

    SecBuffer buffers[4];
    buffers[0].BufferType = SECBUFFER_STREAM_HEADER;
    buffers[0].cbBuffer = m_sizes.cbHeader;
    buffers[0].pvBuffer = &message[0];
    buffers[1].BufferType = SECBUFFER_DATA;
    buffers[1].cbBuffer = (unsigned long)chunk;
    buffers[1].pvBuffer = &message[m_sizes.cbHeader];
    buffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
    buffers[2].cbBuffer = m_sizes.cbTrailer;
    buffers[2].pvBuffer = &message[m_sizes.cbHeader + chunk];
    buffers[3].BufferType = SECBUFFER_EMPTY;
    buffers[3].cbBuffer = 0;
    buffers[3].pvBuffer = NULL;
    SecBufferDesc desc = { SECBUFFER_VERSION, 4, buffers };

    SECURITY_STATUS status = EncryptMessage(&m_ctx, 0, &desc, 0);
    if (status != SEC_E_OK) {
      throwStatus(_T("TLS encryption failed"), status);
    }
    writeRaw(&message[0], buffers[0].cbBuffer + buffers[1].cbBuffer + buffers[2].cbBuffer);

    data += chunk;
    left -= chunk;
  }
  return len;
}

size_t TlsChannel::read(void *buffer, size_t len)
{
  if (!m_isEncrypted) {
    return m_transport->read(buffer, len);
  }

  AutoLock al(&m_readMutex);
  while (m_plainPos >= m_plain.size()) {
    m_plain.clear();
    m_plainPos = 0;
    if (m_received.empty()) {
      receiveMore();
    }

    SecBuffer buffers[4];
    buffers[0].BufferType = SECBUFFER_DATA;
    buffers[0].cbBuffer = (unsigned long)m_received.size();
    buffers[0].pvBuffer = &m_received.front();
    for (int i = 1; i < 4; i++) {
      buffers[i].BufferType = SECBUFFER_EMPTY;
      buffers[i].cbBuffer = 0;
      buffers[i].pvBuffer = NULL;
    }
    SecBufferDesc desc = { SECBUFFER_VERSION, 4, buffers };

    SECURITY_STATUS status = DecryptMessage(&m_ctx, &desc, 0, NULL);
    if (status == SEC_E_INCOMPLETE_MESSAGE) {
      receiveMore();
      continue;
    }
    if (status == SEC_I_CONTEXT_EXPIRED) {
      throw IOException(_T("The TLS connection was closed by the other side"));
    }
    if (status == SEC_I_RENEGOTIATE) {
      // TLS 1.3 post-handshake message: SChannel returns it, and what
      // follows, in the extra buffer.
      std::vector<char> token;
      for (int i = 1; i < 4; i++) {
        if (buffers[i].BufferType == SECBUFFER_EXTRA && buffers[i].cbBuffer != 0) {
          const char *extra = (const char *)buffers[i].pvBuffer;
          token.assign(extra, extra + buffers[i].cbBuffer);
        }
      }
      processPostHandshake(token);
      continue;
    }
    if (status != SEC_E_OK) {
      throwStatus(_T("TLS decryption failed"), status);
    }

    // Decryption happens in place, so copy the data out before the
    // receive buffer is reshaped.
    SecBuffer *dataBuffer = NULL;
    SecBuffer *extraBuffer = NULL;
    for (int i = 1; i < 4; i++) {
      if (buffers[i].BufferType == SECBUFFER_DATA) {
        dataBuffer = &buffers[i];
      } else if (buffers[i].BufferType == SECBUFFER_EXTRA) {
        extraBuffer = &buffers[i];
      }
    }
    if (dataBuffer != NULL && dataBuffer->cbBuffer != 0) {
      const char *plain = (const char *)dataBuffer->pvBuffer;
      m_plain.assign(plain, plain + dataBuffer->cbBuffer);
    }
    if (extraBuffer != NULL && extraBuffer->cbBuffer != 0) {
      const char *extra = (const char *)extraBuffer->pvBuffer;
      std::vector<char> rest(extra, extra + extraBuffer->cbBuffer);
      m_received.swap(rest);
    } else {
      m_received.clear();
    }
  }

  size_t count = m_plain.size() - m_plainPos;
  if (count > len) {
    count = len;
  }
  memcpy(buffer, &m_plain[m_plainPos], count);
  m_plainPos += count;
  return count;
}

size_t TlsChannel::available()
{
  if (!m_isEncrypted) {
    return m_transport->available();
  }
  return m_plain.size() - m_plainPos;
}

void TlsChannel::close()
{
  m_transport->close();
}

void TlsChannel::flush()
{
  m_transport->flush();
}
