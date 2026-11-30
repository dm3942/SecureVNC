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

#include "SspiServerContext.h"
#include "WindowsAccess.h"
#include "win-system/SystemException.h"

#pragma comment(lib, "secur32.lib")

static TCHAR SSPI_PACKAGE_NAME[] = _T("Negotiate");

SspiServerContext::SspiServerContext()
: m_hasCred(false),
  m_hasCtx(false),
  m_token(NULL)
{
  SecInvalidateHandle(&m_cred);
  SecInvalidateHandle(&m_ctx);
}

SspiServerContext::~SspiServerContext()
{
  if (m_token != NULL) {
    CloseHandle(m_token);
  }
  if (m_hasCtx) {
    DeleteSecurityContext(&m_ctx);
  }
  if (m_hasCred) {
    FreeCredentialsHandle(&m_cred);
  }
}

SspiServerContext::Status
SspiServerContext::accept(const std::vector<UINT8> *input,
                          std::vector<UINT8> *output,
                          StringStorage *reason)
{
  output->clear();

  TimeStamp expiry;
  if (!m_hasCred) {
    SECURITY_STATUS status =
      AcquireCredentialsHandle(NULL, SSPI_PACKAGE_NAME, SECPKG_CRED_INBOUND,
                               NULL, NULL, NULL, NULL, &m_cred, &expiry);
    if (status != SEC_E_OK) {
      formatStatus(status, reason);
      return REJECTED;
    }
    m_hasCred = true;
  }

  SecBuffer inBuffer;
  inBuffer.BufferType = SECBUFFER_TOKEN;
  inBuffer.cbBuffer = (unsigned long)input->size();
  inBuffer.pvBuffer = input->empty() ? NULL : (void *)&input->front();
  SecBufferDesc inDesc;
  inDesc.ulVersion = SECBUFFER_VERSION;
  inDesc.cBuffers = 1;
  inDesc.pBuffers = &inBuffer;

  SecBuffer outBuffer;
  outBuffer.BufferType = SECBUFFER_TOKEN;
  outBuffer.cbBuffer = 0;
  outBuffer.pvBuffer = NULL;
  SecBufferDesc outDesc;
  outDesc.ulVersion = SECBUFFER_VERSION;
  outDesc.cBuffers = 1;
  outDesc.pBuffers = &outBuffer;

  unsigned long contextAttrs = 0;
  SECURITY_STATUS status =
    AcceptSecurityContext(&m_cred, m_hasCtx ? &m_ctx : NULL, &inDesc,
                          ASC_REQ_CONNECTION | ASC_REQ_ALLOCATE_MEMORY,
                          SECURITY_NATIVE_DREP, &m_ctx, &outDesc,
                          &contextAttrs, &expiry);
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

  status = QuerySecurityContextToken(&m_ctx, &m_token);
  if (status != SEC_E_OK) {
    m_token = NULL;
    formatStatus(status, reason);
    return REJECTED;
  }
  return COMPLETE;
}

void SspiServerContext::getUserName(StringStorage *name)
{
  WindowsAccess::getUserName(m_token, name);
}

bool SspiServerContext::isMemberOf(const TCHAR *accountName)
{
  return WindowsAccess::isMemberOf(m_token, accountName);
}

bool SspiServerContext::isMemberOfWellKnown(WELL_KNOWN_SID_TYPE group)
{
  return WindowsAccess::isMemberOfWellKnown(m_token, group);
}

void SspiServerContext::formatStatus(SECURITY_STATUS status, StringStorage *reason)
{
  switch (status) {
  case SEC_E_LOGON_DENIED:
    reason->setString(_T("Windows logon denied: unknown user name or bad password"));
    break;
  case SEC_E_NO_CREDENTIALS:
    reason->setString(_T("Windows logon failed: no credentials are available"));
    break;
  case SEC_E_TIME_SKEW:
    reason->setString(_T("Windows logon failed: client and server clocks differ too much"));
    break;
  case SEC_E_WRONG_PRINCIPAL:
    reason->setString(_T("Windows logon failed: the Kerberos ticket was issued for a different server"));
    break;
  default:
    reason->format(_T("Windows logon failed (SSPI error 0x%08X)"), (unsigned int)status);
    break;
  }
}
