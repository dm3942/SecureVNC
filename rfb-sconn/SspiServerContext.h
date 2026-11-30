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

#ifndef __SSPISERVERCONTEXT_H__
#define __SSPISERVERCONTEXT_H__

#include "util/CommonHeader.h"
#include "util/inttypes.h"

#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <security.h>

#include <vector>

// Server side of one Windows logon attempt through the SSPI "Negotiate"
// package. Use a new object for every attempt.
class SspiServerContext
{
public:
  enum Status {
    COMPLETE,
    CONTINUE,
    REJECTED
  };

  SspiServerContext();
  virtual ~SspiServerContext();

  // Processes a token received from the client and fills "output" with the
  // token to send back (may be empty). Returns COMPLETE when the user is
  // logged on, CONTINUE when another client token is needed, and REJECTED
  // with a human-readable "reason" when the logon failed.
  Status accept(const std::vector<UINT8> *input, std::vector<UINT8> *output,
                StringStorage *reason);

  //
  // Methods below are valid only after accept() returned COMPLETE.
  //

  // Returns the logged on user as "DOMAIN\user".
  void getUserName(StringStorage *name);

  // Returns true if the logged on user is the given account or a member
  // of the given group. An empty name checks the local Administrators group.
  // @throw SystemException if the account name cannot be resolved.
  bool isMemberOf(const TCHAR *accountName);

  // Returns true if the logged on user is a member of a built-in group,
  // such as WinBuiltinRemoteDesktopUsersSid (independent of the language).
  // @throw SystemException on error.
  bool isMemberOfWellKnown(WELL_KNOWN_SID_TYPE group);

  // The logon token, owned by this object.
  HANDLE getToken() const { return m_token; }

private:
  static void formatStatus(SECURITY_STATUS status, StringStorage *reason);

  CredHandle m_cred;
  bool m_hasCred;
  CtxtHandle m_ctx;
  bool m_hasCtx;
  HANDLE m_token;
};

#endif // __SSPISERVERCONTEXT_H__
