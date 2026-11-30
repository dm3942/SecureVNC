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

#include "SspiClientContext.h"

#pragma comment(lib, "secur32.lib")

static TCHAR SSPI_PACKAGE_NAME[] = _T("Negotiate");

SspiClientContext::SspiClientContext(const TCHAR *targetName,
                                     const TCHAR *userName,
                                     const TCHAR *domain,
                                     const TCHAR *password)
: m_useCurrentLogon(userName == 0),
  m_hasCred(false),
  m_hasCtx(false),
  m_isComplete(false)
{
  SecInvalidateHandle(&m_cred);
  SecInvalidateHandle(&m_ctx);
  if (targetName != 0) {
    m_targetName.setString(targetName);
  }
  if (!m_useCurrentLogon) {
    m_userName.setString(userName);
    m_domain.setString(domain != 0 ? domain : _T(""));
    m_password.setString(password != 0 ? password : _T(""));
  }
}

SspiClientContext::~SspiClientContext()
{
  if (m_hasCtx) {
    DeleteSecurityContext(&m_ctx);
  }
  if (m_hasCred) {
    FreeCredentialsHandle(&m_cred);
  }
  // Best effort: do not leave the password lying around in the heap.
  if (!m_password.isEmpty()) {
    SecureZeroMemory((void *)m_password.getString(),
                     m_password.getLength() * sizeof(TCHAR));
  }
}

bool SspiClientContext::isComplete() const
{
  return m_isComplete;
}

SspiClientContext::Status SspiClientContext::acquireCredentials(StringStorage *reason)
{
  SEC_WINNT_AUTH_IDENTITY identity;
  SEC_WINNT_AUTH_IDENTITY *identityPtr = NULL;
  if (!m_useCurrentLogon) {
    memset(&identity, 0, sizeof(identity));
#ifdef UNICODE
    identity.User = (unsigned short *)m_userName.getString();
    identity.Domain = (unsigned short *)m_domain.getString();
    identity.Password = (unsigned short *)m_password.getString();
    identity.Flags = SEC_WINNT_AUTH_IDENTITY_UNICODE;
#else
    identity.User = (unsigned char *)m_userName.getString();
    identity.Domain = (unsigned char *)m_domain.getString();
    identity.Password = (unsigned char *)m_password.getString();
    identity.Flags = SEC_WINNT_AUTH_IDENTITY_ANSI;
#endif
    identity.UserLength = (unsigned long)m_userName.getLength();
    identity.DomainLength = (unsigned long)m_domain.getLength();
    identity.PasswordLength = (unsigned long)m_password.getLength();
    identityPtr = &identity;
  }

  TimeStamp expiry;
  SECURITY_STATUS status =
    AcquireCredentialsHandle(NULL, SSPI_PACKAGE_NAME, SECPKG_CRED_OUTBOUND,
                             NULL, identityPtr, NULL, NULL, &m_cred, &expiry);
  if (status != SEC_E_OK) {
    formatStatus(status, reason);
    return REJECTED;
  }
  m_hasCred = true;
  return CONTINUE;
}

SspiClientContext::Status SspiClientContext::step(const std::vector<UINT8> *input,
                                                  std::vector<UINT8> *output,
                                                  StringStorage *reason)
{
  output->clear();

  if (!m_hasCred && acquireCredentials(reason) == REJECTED) {
    return REJECTED;
  }

  SecBuffer inBuffer;
  inBuffer.BufferType = SECBUFFER_TOKEN;
  inBuffer.cbBuffer = 0;
  inBuffer.pvBuffer = NULL;
  SecBufferDesc inDesc;
  inDesc.ulVersion = SECBUFFER_VERSION;
  inDesc.cBuffers = 1;
  inDesc.pBuffers = &inBuffer;
  if (input != 0 && !input->empty()) {
    inBuffer.cbBuffer = (unsigned long)input->size();
    inBuffer.pvBuffer = (void *)&input->front();
  }

  SecBuffer outBuffer;
  outBuffer.BufferType = SECBUFFER_TOKEN;
  outBuffer.cbBuffer = 0;
  outBuffer.pvBuffer = NULL;
  SecBufferDesc outDesc;
  outDesc.ulVersion = SECBUFFER_VERSION;
  outDesc.cBuffers = 1;
  outDesc.pBuffers = &outBuffer;

  TCHAR *targetName = m_targetName.isEmpty() ? NULL : (TCHAR *)m_targetName.getString();
  unsigned long contextAttrs = 0;
  TimeStamp expiry;
  SECURITY_STATUS status =
    InitializeSecurityContext(&m_cred, m_hasCtx ? &m_ctx : NULL, targetName,
                              ISC_REQ_CONNECTION | ISC_REQ_MUTUAL_AUTH |
                              ISC_REQ_ALLOCATE_MEMORY,
                              0, SECURITY_NATIVE_DREP,
                              m_hasCtx ? &inDesc : NULL, 0,
                              &m_ctx, &outDesc, &contextAttrs, &expiry);
  if (status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED ||
      status == SEC_I_COMPLETE_NEEDED ||
      status == SEC_I_COMPLETE_AND_CONTINUE) {
    m_hasCtx = true;
  }

  if (outBuffer.pvBuffer != NULL) {
    UINT8 *token = (UINT8 *)outBuffer.pvBuffer;
    output->assign(token, token + outBuffer.cbBuffer);
    FreeContextBuffer(outBuffer.pvBuffer);
  }

  if (status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE) {
    SECURITY_STATUS completeStatus = CompleteAuthToken(&m_ctx, &outDesc);
    if (completeStatus != SEC_E_OK) {
      formatStatus(completeStatus, reason);
      return REJECTED;
    }
    status = (status == SEC_I_COMPLETE_NEEDED) ? SEC_E_OK : SEC_I_CONTINUE_NEEDED;
  }

  if (status == SEC_I_CONTINUE_NEEDED) {
    return CONTINUE;
  }
  if (status != SEC_E_OK) {
    formatStatus(status, reason);
    return REJECTED;
  }
  m_isComplete = true;
  return COMPLETE;
}

void SspiClientContext::formatStatus(SECURITY_STATUS status, StringStorage *reason)
{
  switch (status) {
  case SEC_E_LOGON_DENIED:
    reason->setString(_T("Unknown user name or bad password"));
    break;
  case SEC_E_NO_CREDENTIALS:
    reason->setString(_T("No Windows credentials are available"));
    break;
  case SEC_E_TARGET_UNKNOWN:
    reason->setString(_T("The server is not known to the domain"));
    break;
  case SEC_E_TIME_SKEW:
    reason->setString(_T("Client and server clocks differ too much"));
    break;
#ifdef SEC_E_MUTUAL_AUTH_FAILED
  case SEC_E_MUTUAL_AUTH_FAILED:
    reason->setString(_T("The server could not prove its identity"));
    break;
#endif
  default:
    reason->format(_T("Windows logon failed (SSPI error 0x%08X)"), (unsigned int)status);
    break;
  }
}
