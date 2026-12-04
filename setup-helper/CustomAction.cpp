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
#include <string>
#include <vector>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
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

// Post-quantum TLS (installer option ENABLE_PQC_TLS).
//
// SecureVNC's TLS is Windows' own (Schannel), and so is the Share Proxy's.
// Windows 11 24H2/25H2 (KB5089573 or later) and Windows Server 2025
// (KB5099536 or later) can agree the hybrid key exchange X25519MLKEM768
// (X25519 plus ML-KEM-768) in TLS 1.3, but it is off until the group is in
// the computer's TLS group list. This puts "X25519_MLKEM768" at the top of
// that list, as Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0 does,
// and keeps the other groups, so clients without ML-KEM still connect with
// X25519. The cipher suites are not changed (AES-256-GCM stays first). The
// list is computer-wide and takes effect for new connections at once.
static const TCHAR TLS_GROUPS_KEY[] =
  _T("SYSTEM\\CurrentControlSet\\Control\\Cryptography\\Configuration\\Local\\SSL\\00010002");
static const TCHAR TLS_GROUPS_POLICY_KEY[] =
  _T("SOFTWARE\\Policies\\Microsoft\\Cryptography\\Configuration\\SSL\\00010002");
static const TCHAR TLS_GROUPS_VALUE[] = _T("EccCurves");
static const TCHAR PQC_GROUP[] = _T("X25519_MLKEM768");
// Remembers that setup added the group, so uninstalling removes only what
// setup added.
static const TCHAR SETUP_STATE_KEY[] = _T("SOFTWARE\\SecureVNC\\Installer");
static const TCHAR PQC_ADDED_VALUE[] = _T("PqcTlsGroupAdded");

static void logMessage(MSIHANDLE hInstall, const TCHAR *text)
{
  PMSIHANDLE record = MsiCreateRecord(0);
  MsiRecordSetString(record, 0, text);
  MsiProcessMessage(hInstall, INSTALLMESSAGE_INFO, record);
}

// Reads a REG_MULTI_SZ value as a list of strings. Returns false if missing.
static bool readMultiString(HKEY root, const TCHAR *keyName, const TCHAR *valueName,
                            std::vector<std::wstring> *list)
{
  list->clear();
  HKEY key;
  if (RegOpenKeyEx(root, keyName, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
    return false;
  }
  DWORD type = 0, size = 0;
  LONG status = RegQueryValueEx(key, valueName, NULL, &type, NULL, &size);
  if (status != ERROR_SUCCESS || type != REG_MULTI_SZ) {
    RegCloseKey(key);
    return false;
  }
  std::vector<wchar_t> buffer(size / sizeof(wchar_t) + 2, L'\0');
  status = RegQueryValueEx(key, valueName, NULL, &type, (LPBYTE)&buffer[0], &size);
  RegCloseKey(key);
  if (status != ERROR_SUCCESS) {
    return false;
  }
  for (const wchar_t *p = &buffer[0]; *p != L'\0'; p += wcslen(p) + 1) {
    list->push_back(p);
  }
  return true;
}

static bool writeMultiString(HKEY root, const TCHAR *keyName, const TCHAR *valueName,
                             const std::vector<std::wstring> &list)
{
  if (list.empty()) {
    // An empty list would turn every group off; delete it so Windows uses
    // its defaults.
    HKEY key;
    if (RegOpenKeyEx(root, keyName, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
      return false;
    }
    LONG deleted = RegDeleteValue(key, valueName);
    RegCloseKey(key);
    return deleted == ERROR_SUCCESS;
  }
  std::vector<wchar_t> buffer;
  for (size_t i = 0; i < list.size(); i++) {
    buffer.insert(buffer.end(), list[i].begin(), list[i].end());
    buffer.push_back(L'\0');
  }
  buffer.push_back(L'\0');
  HKEY key;
  if (RegCreateKeyEx(root, keyName, 0, NULL, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &key,
                     NULL) != ERROR_SUCCESS) {
    return false;
  }
  LONG status = RegSetValueEx(key, valueName, 0, REG_MULTI_SZ, (const BYTE *)&buffer[0],
                              (DWORD)(buffer.size() * sizeof(wchar_t)));
  RegCloseKey(key);
  return status == ERROR_SUCCESS;
}

static bool sameName(const std::wstring &a, const TCHAR *b)
{
  return _wcsicmp(a.c_str(), b) == 0;
}

// Windows' ML-KEM (CNG) arrived with the same updates as hybrid TLS.
static bool isMlKemAvailable()
{
  BCRYPT_ALG_HANDLE alg = NULL;
  if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, L"ML-KEM", NULL, 0))) {
    return false;
  }
  BCryptCloseAlgorithmProvider(alg, 0);
  return true;
}

static void setSetupFlag(const TCHAR *name, DWORD value)
{
  HKEY key;
  if (RegCreateKeyEx(HKEY_LOCAL_MACHINE, SETUP_STATE_KEY, 0, NULL, 0,
                     KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &key, NULL) == ERROR_SUCCESS) {
    if (value != 0) {
      RegSetValueEx(key, name, 0, REG_DWORD, (const BYTE *)&value, sizeof(value));
    } else {
      RegDeleteValue(key, name);
    }
    RegCloseKey(key);
  }
}

static bool getSetupFlag(const TCHAR *name)
{
  DWORD value = 0, size = sizeof(value), type = 0;
  HKEY key;
  if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, SETUP_STATE_KEY, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                   &key) != ERROR_SUCCESS) {
    return false;
  }
  LONG status = RegQueryValueEx(key, name, NULL, &type, (LPBYTE)&value, &size);
  RegCloseKey(key);
  return status == ERROR_SUCCESS && type == REG_DWORD && value != 0;
}

UINT __stdcall EnablePqcTls(MSIHANDLE hInstall)
{
  if (!isMlKemAvailable()) {
    logMessage(hInstall, _T("SecureVNC: post-quantum TLS (X25519MLKEM768) was not enabled: this ")
                         _T("Windows has no ML-KEM. It needs Windows 11 24H2 or later with the ")
                         _T("May 2026 update (KB5089573), or Windows Server 2025 with KB5099536."));
    return ERROR_SUCCESS;
  }
  std::vector<std::wstring> policy;
  if (readMultiString(HKEY_LOCAL_MACHINE, TLS_GROUPS_POLICY_KEY, TLS_GROUPS_VALUE, &policy)) {
    logMessage(hInstall, _T("SecureVNC: Group Policy sets this computer's TLS groups (ECC Curve ")
                         _T("Order), which overrides the local list. Add X25519_MLKEM768 at ")
                         _T("the top of that policy to use post-quantum TLS."));
  }
  std::vector<std::wstring> groups;
  if (!readMultiString(HKEY_LOCAL_MACHINE, TLS_GROUPS_KEY, TLS_GROUPS_VALUE, &groups) ||
      groups.empty()) {
    // No list yet: Windows' default groups.
    groups.clear();
    groups.push_back(L"curve25519");
    groups.push_back(L"NistP256");
    groups.push_back(L"NistP384");
  }
  if (!groups.empty() && sameName(groups[0], PQC_GROUP)) {
    logMessage(hInstall, _T("SecureVNC: post-quantum TLS (X25519_MLKEM768) is already enabled."));
    return ERROR_SUCCESS;
  }
  bool wasListed = false;
  for (size_t i = 0; i < groups.size(); i++) {
    if (sameName(groups[i], PQC_GROUP)) {
      groups.erase(groups.begin() + i);
      wasListed = true;
      break;
    }
  }
  groups.insert(groups.begin(), PQC_GROUP);
  if (!writeMultiString(HKEY_LOCAL_MACHINE, TLS_GROUPS_KEY, TLS_GROUPS_VALUE, groups)) {
    logMessage(hInstall, _T("SecureVNC: could not enable post-quantum TLS (X25519_MLKEM768)."));
    return ERROR_SUCCESS;
  }
  if (!wasListed) {
    setSetupFlag(PQC_ADDED_VALUE, 1);
  }
  logMessage(hInstall, _T("SecureVNC: post-quantum TLS enabled: X25519_MLKEM768 is first in the ")
                       _T("computer's TLS group list, with X25519 and the others as fallback."));
  return ERROR_SUCCESS;
}

// Uninstall: removes the group again if setup added it.
UINT __stdcall DisablePqcTls(MSIHANDLE hInstall)
{
  if (!getSetupFlag(PQC_ADDED_VALUE)) {
    return ERROR_SUCCESS;
  }
  std::vector<std::wstring> groups;
  if (readMultiString(HKEY_LOCAL_MACHINE, TLS_GROUPS_KEY, TLS_GROUPS_VALUE, &groups)) {
    for (size_t i = 0; i < groups.size(); i++) {
      if (sameName(groups[i], PQC_GROUP)) {
        groups.erase(groups.begin() + i);
        writeMultiString(HKEY_LOCAL_MACHINE, TLS_GROUPS_KEY, TLS_GROUPS_VALUE, groups);
        logMessage(hInstall, _T("SecureVNC: post-quantum TLS group X25519_MLKEM768 removed."));
        break;
      }
    }
  }
  setSetupFlag(PQC_ADDED_VALUE, 0);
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
