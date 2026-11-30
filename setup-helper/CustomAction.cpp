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

#include "win-system/RegistryKey.h"
#include "win-system/Environment.h"
#include "MsiProperties.h"
#include "util/AnsiStringStorage.h"
#include "util/VncPassCrypt.h"
#include "server-config-lib/Configurator.h"
#include "config-lib/RegistrySettingsManager.h"
#include "tvnserver-app/NamingDefs.h"

#include <msiquery.h>
#include <lm.h>

#pragma comment(lib, "netapi32.lib")
#include <shlwapi.h>
#include <algorithm>
//#include <wcautil.h>

const TCHAR SAS_REG_ENTRY[] = _T("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System");
const TCHAR SAS_REG_KEY[] = _T("SoftwareSASGeneration");

void allowSas()
{
  RegistryKey regKey(HKEY_LOCAL_MACHINE,
                     SAS_REG_ENTRY,
                     true);
  int sasValue = 0;
  regKey.getValueAsInt32(SAS_REG_KEY, &sasValue);
  sasValue |= 1;
  regKey.setValueAsInt32(SAS_REG_KEY, sasValue);
}

UINT __stdcall AllowSas(MSIHANDLE hInstall)
{
  allowSas();
  return ERROR_SUCCESS;
}

// Shown (or, in a silent install, logged) when this Windows has no TLS 1.3.
// Never stops the installation.
UINT __stdcall WarnIfNoTls13(MSIHANDLE hInstall)
{
  if (Environment::isTls13Supported()) {
    return ERROR_SUCCESS;
  }
  StringStorage message;
  message.format(_T("This version of Windows (build %u) does not support TLS 1.3, which needs ")
                 _T("Windows 11, Windows Server 2022 or later.\n\n")
                 _T("The SecureVNC Viewer on this computer only supports TLS 1.2. It is ")
                 _T("recommended that clients use the web viewer, as it still supports TLS 1.3.\n\n")
                 _T("SecureVNC Server on this computer will accept viewers with TLS 1.2 only, ")
                 _T("and its web access, which requires TLS 1.3, will not start."),
                 (unsigned int)Environment::getWindowsBuild());
  PMSIHANDLE record = MsiCreateRecord(0);
  MsiRecordSetString(record, 0, message.getString());
  MsiProcessMessage(hInstall, INSTALLMESSAGE(INSTALLMESSAGE_WARNING | MB_OK | MB_ICONWARNING), record);
  return ERROR_SUCCESS;
}

// The server's default Windows logon groups (ServerConfig::DEFAULT_FULL_ACCESS_GROUP and
// DEFAULT_VIEW_ONLY_GROUP; that library is not linked here).
static const TCHAR FULL_ACCESS_GROUP[] = _T("SecureVNC Users");
static const TCHAR VIEW_ONLY_GROUP[] = _T("SecureVNC View-only Users");
// WindowsAccess::ADMINS_GROUP: who may change the server settings and read the service log.
static const TCHAR ADMINS_GROUP[] = _T("SecureVNC Admins");

// Creates those local groups and sets their descriptions; an
// existing group keeps its members. If nobody may connect yet, asks the
// installing user to add accounts (logged in a silent install).
static bool createLocalGroup(MSIHANDLE hInstall, const TCHAR *name, const TCHAR *comment)
{
  LOCALGROUP_INFO_1 info;
  info.lgrpi1_name = (LPWSTR)name;
  info.lgrpi1_comment = (LPWSTR)comment;
  NET_API_STATUS status = NetLocalGroupAdd(NULL, 1, (LPBYTE)&info, NULL);
  if (status == NERR_GroupExists || status == ERROR_ALIAS_EXISTS) {
    LOCALGROUP_INFO_1002 description;
    description.lgrpi1002_comment = (LPWSTR)comment;
    status = NetLocalGroupSetInfo(NULL, name, 1002, (LPBYTE)&description, NULL);
  }
  if (status != NERR_Success) {
    StringStorage message;
    message.format(_T("SecureVNC: cannot create the local group \"%s\" (error %u)."),
                   name, (unsigned int)status);
    PMSIHANDLE record = MsiCreateRecord(0);
    MsiRecordSetString(record, 0, message.getString());
    MsiProcessMessage(hInstall, INSTALLMESSAGE_INFO, record);
    return false;
  }
  return true;
}

static bool hasMembers(const TCHAR *group)
{
  LPBYTE buffer = NULL;
  DWORD read = 0;
  DWORD total = 0;
  NET_API_STATUS status = NetLocalGroupGetMembers(NULL, group, 0, &buffer, MAX_PREFERRED_LENGTH,
                                                  &read, &total, NULL);
  if (buffer != NULL) {
    NetApiBufferFree(buffer);
  }
  return status == NERR_Success && total > 0;
}

UINT __stdcall CreateAccessGroups(MSIHANDLE hInstall)
{
  bool created = createLocalGroup(hInstall, FULL_ACCESS_GROUP,
    _T("Members can connect to SecureVNC Server on this computer with full control."));
  createLocalGroup(hInstall, VIEW_ONLY_GROUP,
    _T("Members can connect to SecureVNC Server on this computer to view only. ")
    _T("Members of SecureVNC Users get full control instead."));
  createLocalGroup(hInstall, ADMINS_GROUP,
    _T("Members can change the SecureVNC Server settings and read its service log. ")
    _T("While it has no members, elevated administrators can."));
  if (created && !hasMembers(FULL_ACCESS_GROUP)) {
    StringStorage message;
    message.format(_T("Please add users to \"%s\" to allow access.\n\n")
                   _T("Members of \"%s\" can connect with full control, and members of ")
                   _T("\"%s\" can only view. Add accounts or domain groups in Computer ")
                   _T("Management (Local Users and Groups), or from an elevated ")
                   _T("command prompt:\n\n")
                   _T("net localgroup \"%s\" DOMAIN\\user /add"),
                   FULL_ACCESS_GROUP,
                   FULL_ACCESS_GROUP,
                   VIEW_ONLY_GROUP,
                   FULL_ACCESS_GROUP);
    PMSIHANDLE record = MsiCreateRecord(0);
    MsiRecordSetString(record, 0, message.getString());
    MsiProcessMessage(hInstall, INSTALLMESSAGE(INSTALLMESSAGE_USER | MB_OK | MB_ICONINFORMATION),
                      record);
  }
  return ERROR_SUCCESS;
}

// The installer's password properties are deprecated: SecureVNC has no VNC
// passwords and no control password. Nothing is read or saved; the install
// log says so, and the installation goes on.
static void logIgnoredPassword(MSIHANDLE hInstall, const TCHAR *what)
{
  StringStorage message;
  message.format(_T("SecureVNC: the %s property is deprecated and ignored: no password was ")
                 _T("saved, and SecureVNC does not use one."), what);
  PMSIHANDLE record = MsiCreateRecord(0);
  MsiRecordSetString(record, 0, message.getString());
  MsiProcessMessage(hInstall, INSTALLMESSAGE_INFO, record);
}

UINT __stdcall SetRfbPassword(MSIHANDLE hInstall)
{
  logIgnoredPassword(hInstall, _T("VALUE_OF_PASSWORD"));
  return ERROR_SUCCESS;
}

UINT __stdcall SetViewOnlyPassword(MSIHANDLE hInstall)
{
  logIgnoredPassword(hInstall, _T("VALUE_OF_VIEWONLYPASSWORD"));
  return ERROR_SUCCESS;
}

UINT __stdcall SetControlPassword(MSIHANDLE hInstall)
{
  logIgnoredPassword(hInstall, _T("VALUE_OF_CONTROLPASSWORD"));
  return ERROR_SUCCESS;
}

extern "C" BOOL WINAPI DllMain(
                               __in HINSTANCE hInst,
                               __in ULONG ulReason,
                               __in LPVOID
                               )
{
  return TRUE;
}
