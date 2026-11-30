// Copyright (C) 2010,2011,2012 GlavSoft LLC.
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

#include "SecurityAttributes.h"

#include <sddl.h>

#pragma comment(lib, "advapi32.lib")

SecurityAttributes::SecurityAttributes()
: m_isDefaultAttributes(true),
  m_sddlSd(NULL)
{
  ZeroMemory(&m_securityAttributes, sizeof(SECURITY_ATTRIBUTES));
  m_securityAttributes.nLength = sizeof(SECURITY_ATTRIBUTES);
}

SecurityAttributes::~SecurityAttributes()
{
  if (m_sddlSd != NULL) {
    LocalFree(m_sddlSd);
  }
}

void SecurityAttributes::restrictToLocalUsers(bool interactiveUsers)
{
  // This process's user (SYSTEM for the service, the user for the
  // application).
  StringStorage userSid;
  HANDLE token = NULL;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    UINT8 buffer[256];
    DWORD size = 0;
    LPTSTR sidText = NULL;
    if (GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &size) &&
        ConvertSidToStringSid(((TOKEN_USER *)buffer)->User.Sid, &sidText)) {
      userSid.setString(sidText);
      LocalFree(sidText);
    }
    CloseHandle(token);
  }
  // Network logons (NU) are denied first; deny entries win.
  StringStorage sddl(_T("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)"));
  if (!userSid.isEmpty()) {
    StringStorage ace;
    ace.format(_T("(A;;GA;;;%s)"), userSid.getString());
    sddl.appendString(ace.getString());
  }
  if (interactiveUsers) {
    sddl.appendString(_T("(A;;GRGW;;;IU)"));
  }
  if (m_sddlSd != NULL) {
    LocalFree(m_sddlSd);
    m_sddlSd = NULL;
  }
  if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl.getString(), SDDL_REVISION_1,
                                                           &m_sddlSd, NULL)) {
    // Never fall back to an open ACL: no access but the default (owner and
    // SYSTEM) is safer than everyone.
    m_isDefaultAttributes = true;
    return;
  }
  m_securityAttributes.lpSecurityDescriptor = m_sddlSd;
  m_isDefaultAttributes = false;
}

void SecurityAttributes::setDefaultAttributes()
{
  m_isDefaultAttributes = true;
}

void SecurityAttributes::shareToAllUsers()
{
  SecurityIdentifier localUsers(_T("S-1-1-0"));

  EXPLICIT_ACCESS explisitAccess;
  ZeroMemory(&explisitAccess, sizeof(EXPLICIT_ACCESS));

  // All access for local users.
  explisitAccess.grfAccessPermissions = GENERIC_ALL;
  explisitAccess.grfAccessMode = SET_ACCESS;
  explisitAccess.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
  explisitAccess.Trustee.TrusteeForm = TRUSTEE_IS_SID;
  explisitAccess.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
  explisitAccess.Trustee.ptstrName  = (LPTSTR)localUsers.getSid();

  try {
    m_sd.setRulesAsDacl(1, &explisitAccess);
  } catch (...) {
    m_isDefaultAttributes = true;
  }

  m_securityAttributes.lpSecurityDescriptor = m_sd.getSD();

  m_isDefaultAttributes = false;
}

SECURITY_ATTRIBUTES *SecurityAttributes::getSecurityAttributes()
{
  if (m_isDefaultAttributes) {
    return 0;
  } else {
    return &m_securityAttributes;
  }
}

void SecurityAttributes::setInheritable()
{
  m_isDefaultAttributes = false;
  m_securityAttributes.bInheritHandle = TRUE;
}
