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

#ifndef _SSPI_CLIENT_CONTEXT_H_
#define _SSPI_CLIENT_CONTEXT_H_

#include "util/CommonHeader.h"
#include "util/inttypes.h"

#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <security.h>

#include <vector>

// Client side of one Windows logon attempt through the SSPI "Negotiate"
// package. Use a new object for every attempt.
class SspiClientContext
{
public:
  enum Status {
    COMPLETE,
    CONTINUE,
    REJECTED
  };

  // targetName is the server's service principal name ("HOST/name") or NULL
  // when it is unknown, which limits the logon to NTLM.
  // A NULL userName means "use the current Windows logon"; otherwise the
  // given credentials are used. A domain may be NULL or empty.
  SspiClientContext(const TCHAR *targetName,
                    const TCHAR *userName,
                    const TCHAR *domain,
                    const TCHAR *password);
  virtual ~SspiClientContext();

  // Produces the next token for the server from the server's last token
  // ("input" is NULL for the first call). Returns COMPLETE when the client
  // side is done, CONTINUE when a server token is expected next, and REJECTED
  // with a human-readable "reason" on failure.
  Status step(const std::vector<UINT8> *input, std::vector<UINT8> *output,
              StringStorage *reason);

  bool isComplete() const;

private:
  Status acquireCredentials(StringStorage *reason);
  static void formatStatus(SECURITY_STATUS status, StringStorage *reason);

  StringStorage m_targetName;
  bool m_useCurrentLogon;
  StringStorage m_userName;
  StringStorage m_domain;
  StringStorage m_password;

  CredHandle m_cred;
  bool m_hasCred;
  CtxtHandle m_ctx;
  bool m_hasCtx;
  bool m_isComplete;
};

#endif
