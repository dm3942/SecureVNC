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

#include "WindowsAccess.h"
#include "server-config-lib/Configurator.h"
#include "win-system/SystemException.h"
#include "thread/LocalMutex.h"
#include "thread/AutoLock.h"

#include <vector>
#include <lm.h>
#include <dsgetdc.h>
#include <authz.h>
#include <sddl.h>

#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "authz.lib")

const TCHAR WindowsAccess::ADMINS_GROUP[] = _T("SecureVNC Admins");
const TCHAR WindowsAccess::BUILTIN_ADMIN_REFUSAL[] =
  _T("The built-in Administrator account cannot be used here: Windows never locks it out ")
  _T("after failed logons. Use a named account in the SecureVNC groups.");

namespace {
  struct Failures {
    std::vector<DWORD> ticks;
  };
  LocalMutex g_lockoutMutex;
  std::map<std::wstring, Failures> g_failures;
  const size_t MAX_TRACKED_ACCOUNTS = 10000;

  // Failures within the last LOCKOUT_MINUTES.
  void prune(Failures *f)
  {
    DWORD now = GetTickCount();
    DWORD window = WindowsAccess::LOCKOUT_MINUTES * 60 * 1000;
    std::vector<DWORD> kept;
    for (size_t i = 0; i < f->ticks.size(); i++) {
      if (now - f->ticks[i] < window) {
        kept.push_back(f->ticks[i]);
      }
    }
    f->ticks.swap(kept);
  }
}

std::wstring WindowsAccess::accountKey(const TCHAR *typedName)
{
  if (typedName == 0 || typedName[0] == 0) {
    return L"";
  }
  StringStorage name(typedName);
  if (name.getLength() > 2 && name.getString()[0] == _T('.') && name.getString()[1] == _T('\\')) {
    TCHAR computer[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerName(computer, &size)) {
      StringStorage rest;
      name.getSubstring(&rest, 1, name.getLength() - 1);
      name.format(_T("%s%s"), computer, rest.getString());
    }
  }
  std::vector<BYTE> sid;
  if (!lookupAccountSid(name.getString(), &sid)) {
    return L"";
  }
  LPWSTR text = NULL;
  if (!ConvertSidToStringSidW((PSID)&sid.front(), &text)) {
    return L"";
  }
  std::wstring key(text);
  LocalFree(text);
  return key;
}

bool WindowsAccess::isAccountLockedOut(const TCHAR *typedName, unsigned int *minutesLeft)
{
  std::wstring key = accountKey(typedName);
  if (key.empty()) {
    return false;
  }
  AutoLock al(&g_lockoutMutex);
  std::map<std::wstring, Failures>::iterator it = g_failures.find(key);
  if (it == g_failures.end()) {
    return false;
  }
  prune(&it->second);
  if (it->second.ticks.size() < LOCKOUT_FAILURES) {
    return false;
  }
  if (minutesLeft != 0) {
    DWORD elapsed = GetTickCount() - it->second.ticks.back();
    DWORD left = LOCKOUT_MINUTES * 60 * 1000 - elapsed;
    *minutesLeft = (unsigned int)((left + 59999) / 60000);
  }
  return true;
}

void WindowsAccess::recordAccountLogon(const TCHAR *typedName, bool success)
{
  std::wstring key = accountKey(typedName);
  if (key.empty()) {
    return;
  }
  AutoLock al(&g_lockoutMutex);
  if (success) {
    g_failures.erase(key);
    return;
  }
  if (g_failures.find(key) == g_failures.end() && g_failures.size() >= MAX_TRACKED_ACCOUNTS) {
    // Drop counters that have no recent failures; if none, the address
    // lockout still applies.
    for (std::map<std::wstring, Failures>::iterator it = g_failures.begin(); it != g_failures.end();) {
      prune(&it->second);
      if (it->second.ticks.empty()) {
        it = g_failures.erase(it);
      } else {
        ++it;
      }
    }
    if (g_failures.size() >= MAX_TRACKED_ACCOUNTS) {
      return;
    }
  }
  Failures &f = g_failures[key];
  prune(&f);
  f.ticks.push_back(GetTickCount());
  if (f.ticks.size() > 50) {
    f.ticks.erase(f.ticks.begin());
  }
}

void WindowsAccess::lockoutReason(unsigned int minutesLeft, StringStorage *reason)
{
  reason->format(_T("Too many failed logons for this account. Try again in %u minute%s."),
                 minutesLeft, minutesLeft == 1 ? _T("") : _T("s"));
}

bool WindowsAccess::isBuiltinAdministratorSid(PSID sid)
{
  if (sid == 0 || !IsValidSid(sid)) {
    return false;
  }
  PSID_IDENTIFIER_AUTHORITY authority = GetSidIdentifierAuthority(sid);
  static const BYTE NT[6] = { 0, 0, 0, 0, 0, 5 };
  UCHAR count = *GetSidSubAuthorityCount(sid);
  // S-1-5-21-<domain>-500: an account domain (this computer's or a domain's).
  return memcmp(authority->Value, NT, 6) == 0 && count >= 2 &&
         *GetSidSubAuthority(sid, 0) == SECURITY_NT_NON_UNIQUE &&
         *GetSidSubAuthority(sid, count - 1) == DOMAIN_USER_RID_ADMIN;
}

bool WindowsAccess::isBuiltinAdministratorName(const TCHAR *typedName)
{
  std::wstring key = accountKey(typedName);
  if (key.empty()) {
    return false;
  }
  PSID sid = NULL;
  if (!ConvertStringSidToSidW(key.c_str(), &sid)) {
    return false;
  }
  bool result = isBuiltinAdministratorSid(sid);
  LocalFree(sid);
  return result;
}

bool WindowsAccess::groupSid(const TCHAR *name, std::vector<BYTE> *sid)
{
  return lookupAccountSid(name, sid);
}

bool WindowsAccess::adminsGroupInUse()
{
  LPBYTE buffer = NULL;
  DWORD read = 0;
  DWORD total = 0;
  NET_API_STATUS status = NetLocalGroupGetMembers(NULL, ADMINS_GROUP, 0, &buffer,
                                                  MAX_PREFERRED_LENGTH, &read, &total, NULL);
  if (buffer != NULL) {
    NetApiBufferFree(buffer);
  }
  return status == NERR_Success && total > 0;
}

bool WindowsAccess::isSecureVncAdmin(HANDLE token, StringStorage *reason)
{
  std::vector<BYTE> sid;
  if (adminsGroupInUse() && groupSid(ADMINS_GROUP, &sid)) {
    if (isMemberOfSid(token, (PSID)&sid.front())) {
      return true;
    }
    if (reason != 0) {
      StringStorage who;
      getUserName(token, &who);
      reason->format(_T("%s is not a member of \"%s\"."), who.getString(), ADMINS_GROUP);
    }
    return false;
  }
  // No SecureVNC Admins yet: elevated administrators, as before.
  bool isAdmin = isMemberOfWellKnown(token, WinBuiltinAdministratorsSid);
  if (!isAdmin) {
    // With UAC the logon token is the filtered one: check the full token.
    HANDLE linked = NULL;
    DWORD size = 0;
    if (GetTokenInformation(token, TokenLinkedToken, &linked, sizeof(linked), &size) &&
        linked != NULL) {
      isAdmin = isMemberOfWellKnown(linked, WinBuiltinAdministratorsSid);
      CloseHandle(linked);
    }
  }
  if (!isAdmin && reason != 0) {
    StringStorage who;
    getUserName(token, &who);
    reason->format(_T("%s is not a member of \"%s\" (and, while that group has no ")
                   _T("members, of the local Administrators group)."),
                   who.getString(), ADMINS_GROUP);
  }
  return isAdmin;
}

WindowsAccess::AccountCheck WindowsAccess::checkAccountNow(const std::vector<BYTE> &sid,
                                                           StringStorage *reason)
{
  if (sid.empty()) {
    return ACCOUNT_UNKNOWN;
  }
  PSID userSid = (PSID)&sid.front();
  TCHAR user[256];
  TCHAR domain[256];
  DWORD userLen = sizeof(user) / sizeof(TCHAR);
  DWORD domainLen = sizeof(domain) / sizeof(TCHAR);
  SID_NAME_USE use;
  if (!LookupAccountSid(NULL, userSid, user, &userLen, domain, &domainLen, &use)) {
    if (GetLastError() == ERROR_NONE_MAPPED) {
      reason->setString(_T("the account was deleted"));
      return ACCOUNT_DENIED;
    }
    return ACCOUNT_UNKNOWN;
  }
  StringStorage who;
  who.format(_T("%s\\%s"), domain, user);

  // Disabled or locked out: from this computer's accounts or a domain controller.
  TCHAR computer[MAX_COMPUTERNAME_LENGTH + 1];
  DWORD computerSize = MAX_COMPUTERNAME_LENGTH + 1;
  GetComputerName(computer, &computerSize);
  bool local = _tcsicmp(domain, computer) == 0;
  LPCWSTR server = NULL;
  PDOMAIN_CONTROLLER_INFOW dc = NULL;
  if (!local) {
    if (DsGetDcNameW(NULL, domain, NULL, NULL, DS_RETURN_FLAT_NAME, &dc) != ERROR_SUCCESS) {
      return ACCOUNT_UNKNOWN;
    }
    server = dc->DomainControllerName;
  }
  LPBYTE info = NULL;
  NET_API_STATUS status = NetUserGetInfo(server, user, 1, &info);
  if (dc != NULL) {
    NetApiBufferFree(dc);
  }
  if (status == NERR_UserNotFound) {
    reason->format(_T("%s was deleted"), who.getString());
    return ACCOUNT_DENIED;
  }
  if (status != NERR_Success) {
    return ACCOUNT_UNKNOWN;
  }
  DWORD flags = ((USER_INFO_1 *)info)->usri1_flags;
  NetApiBufferFree(info);
  if (flags & UF_ACCOUNTDISABLE) {
    reason->format(_T("%s is disabled"), who.getString());
    return ACCOUNT_DENIED;
  }
  if (flags & UF_LOCKOUT) {
    reason->format(_T("%s is locked out"), who.getString());
    return ACCOUNT_DENIED;
  }

  // Its groups now (nested, domain and local), without a logon.
  AUTHZ_RESOURCE_MANAGER_HANDLE rm = NULL;
  if (!AuthzInitializeResourceManager(AUTHZ_RM_FLAG_NO_AUDIT, NULL, NULL, NULL, NULL, &rm)) {
    return ACCOUNT_UNKNOWN;
  }
  AUTHZ_CLIENT_CONTEXT_HANDLE ctx = NULL;
  LUID luid = { 0, 0 };
  AccountCheck result = ACCOUNT_UNKNOWN;
  if (AuthzInitializeContextFromSid(0, userSid, rm, NULL, luid, NULL, &ctx)) {
    DWORD size = 0;
    AuthzGetInformationFromContext(ctx, AuthzContextInfoGroupsSids, 0, &size, NULL);
    std::vector<BYTE> buffer(size == 0 ? 1 : size);
    if (size != 0 &&
        AuthzGetInformationFromContext(ctx, AuthzContextInfoGroupsSids, size, &size,
                                       &buffer.front())) {
      TOKEN_GROUPS *groups = (TOKEN_GROUPS *)&buffer.front();
      ServerConfig *srvConf = Configurator::getInstance()->getServerConfig();
      StringStorage fullGroup;
      StringStorage viewGroup;
      srvConf->getWindowsAuthFullAccessGroup(&fullGroup);
      srvConf->getWindowsAuthViewOnlyGroup(&viewGroup);
      std::vector<BYTE> full;
      std::vector<BYTE> view;
      if (fullGroup.isEmpty()) {
        DWORD adminSize = SECURITY_MAX_SID_SIZE;
        full.resize(adminSize);
        CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, &full.front(), &adminSize);
      } else {
        groupSid(fullGroup.getString(), &full);
      }
      if (!viewGroup.isEmpty()) {
        groupSid(viewGroup.getString(), &view);
      }
      bool inFull = false;
      bool inView = false;
      for (DWORD i = 0; i < groups->GroupCount; i++) {
        PSID g = groups->Groups[i].Sid;
        if (!full.empty() && EqualSid(g, (PSID)&full.front())) inFull = true;
        if (!view.empty() && EqualSid(g, (PSID)&view.front())) inView = true;
      }
      if (inFull) {
        result = ACCOUNT_FULL;
      } else if (inView) {
        result = ACCOUNT_VIEW_ONLY;
        reason->format(_T("%s is now only in the view-only group"), who.getString());
      } else {
        result = ACCOUNT_DENIED;
        reason->format(_T("%s is no longer a member of the SecureVNC access groups"),
                       who.getString());
      }
    }
    AuthzFreeContext(ctx);
  }
  AuthzFreeResourceManager(rm);
  return result;
}


bool WindowsAccess::check(HANDLE token, bool *viewOnly, StringStorage *reason)
{
  ServerConfig *srvConf = Configurator::getInstance()->getServerConfig();
  StringStorage fullAccessGroup;
  StringStorage viewOnlyGroup;
  srvConf->getWindowsAuthFullAccessGroup(&fullAccessGroup);
  srvConf->getWindowsAuthViewOnlyGroup(&viewOnlyGroup);

  // The full-control group comes first, so a member of both groups gets
  // full control.
  bool fullMissing = false;
  bool viewMissing = false;
  bool fullAccess = isMemberOrMissing(token, fullAccessGroup.getString(), &fullMissing);
  bool limited = false;
  if (!fullAccess && !viewOnlyGroup.isEmpty()) {
    limited = isMemberOrMissing(token, viewOnlyGroup.getString(), &viewMissing);
  }
  *viewOnly = !fullAccess;
  if (fullAccess || limited) {
    return true;
  }

  if (reason != 0) {
    StringStorage who;
    getUserName(token, &who);
    StringStorage full;
    if (fullAccessGroup.isEmpty()) {
      full.setString(_T("the local Administrators group (full control)"));
    } else {
      full.format(_T("\"%s\" (full control)"), fullAccessGroup.getString());
    }
    if (viewOnlyGroup.isEmpty()) {
      reason->format(_T("%s is not a member of %s, and no view-only group is set."),
                     who.getString(), full.getString());
    } else {
      reason->format(_T("%s is not a member of %s or \"%s\" (view-only)."),
                     who.getString(), full.getString(), viewOnlyGroup.getString());
    }
    if (fullMissing) {
      StringStorage more;
      more.format(_T("%s The group \"%s\" does not exist on this computer."),
                  reason->getString(), fullAccessGroup.getString());
      *reason = more;
    }
    if (viewMissing) {
      StringStorage more;
      more.format(_T("%s The group \"%s\" does not exist on this computer."),
                  reason->getString(), viewOnlyGroup.getString());
      *reason = more;
    }
  }
  return false;
}

bool WindowsAccess::isMemberOrMissing(HANDLE token, const TCHAR *accountName, bool *missing)
{
  *missing = false;
  if (accountName == 0 || accountName[0] == 0) {
    return isMemberOfWellKnown(token, WinBuiltinAdministratorsSid);
  }
  DWORD sidSize = 0;
  DWORD domainSize = 0;
  SID_NAME_USE use;
  LookupAccountName(NULL, accountName, NULL, &sidSize, NULL, &domainSize, &use);
  std::vector<UINT8> sidBuffer(sidSize == 0 ? 1 : sidSize);
  std::vector<TCHAR> domain(domainSize + 1);
  if (sidSize == 0 ||
      !LookupAccountName(NULL, accountName, &sidBuffer.front(), &sidSize,
                         &domain.front(), &domainSize, &use)) {
    // Not created yet, or a domain group the computer cannot look up now:
    // nobody is a member.
    *missing = true;
    return false;
  }
  return isMemberOfSid(token, &sidBuffer.front());
}

void WindowsAccess::getUserName(HANDLE token, StringStorage *name)
{
  name->setString(_T("<unknown user>"));

  DWORD size = 0;
  GetTokenInformation(token, TokenUser, NULL, 0, &size);
  if (size == 0) {
    return;
  }
  std::vector<UINT8> buffer(size);
  if (!GetTokenInformation(token, TokenUser, &buffer.front(), size, &size)) {
    return;
  }
  PSID sid = ((TOKEN_USER *)&buffer.front())->User.Sid;

  TCHAR user[256];
  TCHAR domain[256];
  DWORD userLen = sizeof(user) / sizeof(TCHAR);
  DWORD domainLen = sizeof(domain) / sizeof(TCHAR);
  SID_NAME_USE use;
  if (LookupAccountSid(NULL, sid, user, &userLen, domain, &domainLen, &use)) {
    name->format(_T("%s\\%s"), domain, user);
  }
}

bool WindowsAccess::isMemberOf(HANDLE token, const TCHAR *accountName)
{
  if (accountName == 0 || accountName[0] == 0) {
    return isMemberOfWellKnown(token, WinBuiltinAdministratorsSid);
  }
  DWORD sidSize = 0;
  DWORD domainSize = 0;
  SID_NAME_USE use;
  LookupAccountName(NULL, accountName, NULL, &sidSize, NULL, &domainSize, &use);
  if (sidSize == 0) {
    StringStorage message;
    message.format(_T("Cannot find the account \"%s\""), accountName);
    throw SystemException(message.getString());
  }
  std::vector<UINT8> sidBuffer(sidSize);
  std::vector<TCHAR> domain(domainSize + 1);
  if (!LookupAccountName(NULL, accountName, &sidBuffer.front(), &sidSize,
                         &domain.front(), &domainSize, &use)) {
    StringStorage message;
    message.format(_T("Cannot find the account \"%s\""), accountName);
    throw SystemException(message.getString());
  }
  return isMemberOfSid(token, &sidBuffer.front());
}

bool WindowsAccess::isMemberOfWellKnown(HANDLE token, WELL_KNOWN_SID_TYPE group)
{
  DWORD sidSize = SECURITY_MAX_SID_SIZE;
  std::vector<UINT8> sidBuffer(sidSize);
  if (!CreateWellKnownSid(group, NULL, &sidBuffer.front(), &sidSize)) {
    throw SystemException(_T("Cannot build a built-in group SID"));
  }
  return isMemberOfSid(token, &sidBuffer.front());
}

bool WindowsAccess::checkAdministratorLogon(const StringStorage *userName,
                                            const StringStorage *password,
                                            StringStorage *who, StringStorage *reason)
{
  unsigned int minutesLeft = 0;
  if (isAccountLockedOut(userName->getString(), &minutesLeft)) {
    lockoutReason(minutesLeft, reason);
    return false;
  }
  StringStorage fullName(*userName);
  StringStorage user(fullName);
  StringStorage domain(_T("."));
  bool upn = false;
  size_t separator = fullName.findChar(_T('\\'));
  if (separator != (size_t)-1) {
    if (separator + 1 >= fullName.getLength()) {
      reason->setString(_T("Enter a user name."));
      return false;
    }
    if (separator > 0) {
      fullName.getSubstring(&domain, 0, separator - 1);
    }
    fullName.getSubstring(&user, separator + 1, fullName.getLength() - 1);
  } else if (fullName.findChar(_T('@')) != (size_t)-1) {
    upn = true;
  }
  if (user.isEmpty()) {
    reason->setString(_T("Enter a user name."));
    return false;
  }

  // An interactive logon gives the full token of an administrator, as a
  // linked token when UAC is on; network logons of local accounts lose the
  // Administrators group.
  HANDLE token = NULL;
  BOOL loggedOn = LogonUser(user.getString(), upn ? NULL : domain.getString(),
                            password->getString(), LOGON32_LOGON_INTERACTIVE,
                            LOGON32_PROVIDER_DEFAULT, &token);
  if (!loggedOn && GetLastError() == ERROR_LOGON_TYPE_NOT_GRANTED) {
    loggedOn = LogonUser(user.getString(), upn ? NULL : domain.getString(),
                         password->getString(), LOGON32_LOGON_NETWORK,
                         LOGON32_PROVIDER_DEFAULT, &token);
  }
  if (!loggedOn) {
    DWORD error = GetLastError();
    if (error == ERROR_LOGON_FAILURE) {
      recordAccountLogon(userName->getString(), false);
    }
    switch (error) {
    case ERROR_LOGON_FAILURE:
      reason->setString(_T("Unknown user name or bad password."));
      break;
    case ERROR_ACCOUNT_DISABLED:
      reason->setString(_T("This account is disabled."));
      break;
    case ERROR_ACCOUNT_LOCKED_OUT:
      reason->setString(_T("This account is locked out."));
      break;
    case ERROR_PASSWORD_EXPIRED:
    case ERROR_PASSWORD_MUST_CHANGE:
      reason->setString(_T("The password of this account has expired."));
      break;
    default:
      reason->format(_T("Windows logon failed (error %u)."), (unsigned int)error);
    }
    return false;
  }

  recordAccountLogon(userName->getString(), true);
  bool isAdmin = false;
  try {
    getUserName(token, who);
    isAdmin = isSecureVncAdmin(token, reason);
  } catch (Exception &e) {
    reason->setString(e.getMessage());
    CloseHandle(token);
    return false;
  }
  CloseHandle(token);
  return isAdmin;
}

bool WindowsAccess::checkLogon(const StringStorage *userName, const StringStorage *password,
                               StringStorage *who, bool *viewOnly, StringStorage *reason,
                               const TCHAR *requiredGroup, HANDLE *tokenOut)
{
  StringStorage fullName(*userName);
  StringStorage user(fullName);
  StringStorage domain(_T("."));
  bool upn = false;
  size_t separator = fullName.findChar(_T('\\'));
  if (separator != (size_t)-1) {
    if (separator > 0) {
      fullName.getSubstring(&domain, 0, separator - 1);
    }
    if (separator + 1 < fullName.getLength()) {
      fullName.getSubstring(&user, separator + 1, fullName.getLength() - 1);
    } else {
      user.setString(_T(""));
    }
  } else if (fullName.findChar(_T('@')) != (size_t)-1) {
    upn = true;
  }
  if (user.isEmpty()) {
    reason->setString(_T("No user name."));
    return false;
  }
  if (isBuiltinAdministratorName(userName->getString())) {
    reason->setString(BUILTIN_ADMIN_REFUSAL);
    return false;
  }
  unsigned int minutesLeft = 0;
  if (isAccountLockedOut(userName->getString(), &minutesLeft)) {
    lockoutReason(minutesLeft, reason);
    return false;
  }

  HANDLE token = NULL;
  if (!LogonUser(user.getString(), upn ? NULL : domain.getString(), password->getString(),
                 LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &token)) {
    DWORD error = GetLastError();
    if (error == ERROR_LOGON_FAILURE) {
      recordAccountLogon(userName->getString(), false);
    }
    switch (error) {
    case ERROR_LOGON_FAILURE:
      reason->setString(_T("Unknown user name or bad password."));
      break;
    case ERROR_LOGON_TYPE_NOT_GRANTED:
      reason->setString(_T("This account may not log on to this computer over the network."));
      break;
    case ERROR_ACCOUNT_DISABLED:
      reason->setString(_T("This account is disabled."));
      break;
    case ERROR_ACCOUNT_LOCKED_OUT:
      reason->setString(_T("This account is locked out."));
      break;
    case ERROR_PASSWORD_EXPIRED:
    case ERROR_PASSWORD_MUST_CHANGE:
      reason->setString(_T("The password of this account has expired."));
      break;
    default:
      reason->format(_T("Windows logon failed (error %u)."), (unsigned int)error);
    }
    return false;
  }

  recordAccountLogon(userName->getString(), true);
  bool allowed = false;
  try {
    getUserName(token, who);
    std::vector<BYTE> loggedOnSid;
    if (getUserSid(token, &loggedOnSid) && isBuiltinAdministratorSid((PSID)&loggedOnSid.front())) {
      reason->setString(BUILTIN_ADMIN_REFUSAL);
      CloseHandle(token);
      return false;
    }
    if (requiredGroup != 0) {
      *viewOnly = true;
      allowed = isMemberOf(token, requiredGroup);
      if (!allowed) {
        if (requiredGroup[0] == 0) {
          reason->format(_T("%s is not a member of the local Administrators group."),
                         who->getString());
        } else {
          reason->format(_T("%s is not a member of \"%s\"."), who->getString(), requiredGroup);
        }
      }
    } else {
      allowed = check(token, viewOnly, reason);
    }
  } catch (Exception &e) {
    reason->setString(e.getMessage());
    CloseHandle(token);
    return false;
  }
  if (allowed && tokenOut != 0) {
    *tokenOut = token;
  } else {
    CloseHandle(token);
  }
  return allowed;
}

bool WindowsAccess::getUserSid(HANDLE token, std::vector<BYTE> *sid)
{
  sid->clear();
  DWORD size = 0;
  GetTokenInformation(token, TokenUser, NULL, 0, &size);
  if (size == 0) {
    return false;
  }
  std::vector<BYTE> buffer(size);
  if (!GetTokenInformation(token, TokenUser, &buffer.front(), size, &size)) {
    return false;
  }
  PSID userSid = ((TOKEN_USER *)&buffer.front())->User.Sid;
  sid->assign((BYTE *)userSid, (BYTE *)userSid + GetLengthSid(userSid));
  return true;
}

bool WindowsAccess::lookupAccountSid(const TCHAR *accountName, std::vector<BYTE> *sid)
{
  sid->clear();
  DWORD sidSize = 0;
  DWORD domainSize = 0;
  SID_NAME_USE use;
  LookupAccountName(NULL, accountName, NULL, &sidSize, NULL, &domainSize, &use);
  if (sidSize == 0) {
    return false;
  }
  std::vector<BYTE> buffer(sidSize);
  std::vector<TCHAR> domain(domainSize + 1);
  if (!LookupAccountName(NULL, accountName, &buffer.front(), &sidSize, &domain.front(),
                         &domainSize, &use)) {
    return false;
  }
  *sid = buffer;
  return true;
}

bool WindowsAccess::isPipeClientAdministrator(HANDLE pipe)
{
  if (!ImpersonateNamedPipeClient(pipe)) {
    return false;
  }
  HANDLE token = NULL;
  BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_DUPLICATE,
                                TRUE, &token);
  RevertToSelf();
  if (!opened) {
    return false;
  }
  bool isAdmin = false;
  try {
    // Members of SecureVNC Admins; while it has no members, an elevated
    // token (only that has the Administrators group enabled).
    if (adminsGroupInUse()) {
      isAdmin = isSecureVncAdmin(token);
    } else {
      isAdmin = isMemberOfWellKnown(token, WinBuiltinAdministratorsSid);
    }
  } catch (...) {
  }
  CloseHandle(token);
  return isAdmin;
}

bool WindowsAccess::isMemberOfSid(HANDLE token, PSID sid)
{
  // CheckTokenMembership() wants an impersonation token.
  HANDLE impersonationToken = NULL;
  if (!DuplicateToken(token, SecurityIdentification, &impersonationToken)) {
    throw SystemException(_T("Cannot duplicate the logon token"));
  }
  BOOL isMember = FALSE;
  BOOL checked = CheckTokenMembership(impersonationToken, sid, &isMember);
  DWORD lastError = GetLastError();
  CloseHandle(impersonationToken);
  if (!checked) {
    throw SystemException(_T("Cannot check group membership"), lastError);
  }
  return isMember != FALSE;
}
