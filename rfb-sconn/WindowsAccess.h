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

#ifndef __WINDOWSACCESS_H__
#define __WINDOWSACCESS_H__

#include "util/CommonHeader.h"

#include <vector>
#include <map>
#include <string>

//
// Who may connect with a Windows account, shared by Windows logon in viewers
// (SSPI) and web logon. "token" is the logon token of the user.
//
class WindowsAccess
{
public:
  // Applies the server rules: members of the full-control group (by default
  // "SecureVNC Users"; empty means local Administrators) get full control,
  // otherwise members of the view-only group (by default "SecureVNC
  // View-only Users"; empty means nobody) get view-only access. A group
  // that does not exist has no members.
  // Returns false if the user may not connect, then sets *reason (if not
  // null) to the groups the user is not a member of.
  // @throw SystemException on error.
  static bool check(HANDLE token, bool *viewOnly, StringStorage *reason = 0);

  // Returns the user as "DOMAIN\user".
  static void getUserName(HANDLE token, StringStorage *name);

  // True if the user is the given account or a member of the given group.
  // An empty name checks the local Administrators group.
  // @throw SystemException if the account name cannot be resolved.
  static bool isMemberOf(HANDLE token, const TCHAR *accountName);

  // True if the user is a member of a built-in group, such as
  // WinBuiltinRemoteDesktopUsersSid (independent of the language).
  // @throw SystemException on error.
  static bool isMemberOfWellKnown(HANDLE token, WELL_KNOWN_SID_TYPE group);

  // Checks that the user name and password belong to a member of the local
  // Administrators group, for changing the server settings. userName may be
  // DOMAIN\user, COMPUTER\user, .\user, user@domain or a plain name (an
  // account on this computer). On success sets *who to "DOMAIN\user".
  static bool checkAdministratorLogon(const StringStorage *userName,
                                      const StringStorage *password,
                                      StringStorage *who, StringStorage *reason);

  // Logs the user on with a password (a network logon) and applies check().
  // userName as for checkAdministratorLogon(). On success sets *who to
  // "DOMAIN\user" and *viewOnly.
  // With requiredGroup, the account must instead be a member of that group
  // ("" = local Administrators); used for the Share Proxy Recordings Viewer.
  // With tokenOut, a successful logon hands over its token (the caller
  // closes it).
  static bool checkLogon(const StringStorage *userName, const StringStorage *password,
                         StringStorage *who, bool *viewOnly, StringStorage *reason,
                         const TCHAR *requiredGroup = 0, HANDLE *tokenOut = 0);

  // The SID of the token's user. False on error.
  static bool getUserSid(HANDLE token, std::vector<BYTE> *sid);
  // The SID of an account name ("DOMAIN\user"). False if it is unknown.
  static bool lookupAccountSid(const TCHAR *accountName, std::vector<BYTE> *sid);

  // As isMemberOf(), but an account that cannot be found sets *missing and
  // counts as no membership.
  static bool isMemberOrMissing(HANDLE token, const TCHAR *accountName, bool *missing);

  // True if the program at the other end of the named pipe runs as a member
  // of "SecureVNC Admins" (see isSecureVncAdmin()).
  static bool isPipeClientAdministrator(HANDLE pipe);

  // The local group whose members may change the server settings and read
  // the service log. While it does not exist or has no members, elevated
  // members of the local Administrators group may (so an upgrade does not
  // lock everyone out); add members to end that.
  static const TCHAR ADMINS_GROUP[];
  // True if the token may change the settings; else sets *reason.
  static bool isSecureVncAdmin(HANDLE token, StringStorage *reason = 0);
  // True if ADMINS_GROUP exists and has at least one member.
  static bool adminsGroupInUse();

  // The built-in Administrator account (RID 500, of this computer or of a
  // domain). Windows never locks it out after failed logons, so password
  // guessing against it never stops: web logons and Share Proxy logons
  // refuse it.
  static bool isBuiltinAdministratorSid(PSID sid);
  // The same for a typed user name (DOMAIN\user, .\user, user@domain,
  // user); false if the name is not an account.
  static bool isBuiltinAdministratorName(const TCHAR *typedName);
  static const TCHAR BUILTIN_ADMIN_REFUSAL[];

  // Lockout per account, across all addresses, for logons that type a user
  // name and password (web logon, Share Proxy and session logons): after
  // LOCKOUT_FAILURES failed passwords within LOCKOUT_MINUTES the account is
  // refused for LOCKOUT_MINUTES after the last one. The account is found by
  // its SID, so "bob", "COMPUTER\bob", ".\bob" and "bob@domain" count
  // together; names that are not accounts are only limited per address.
  static const unsigned int LOCKOUT_FAILURES = 5;
  static const unsigned int LOCKOUT_MINUTES = 15;
  static bool isAccountLockedOut(const TCHAR *typedName, unsigned int *minutesLeft = 0);
  static void recordAccountLogon(const TCHAR *typedName, bool success);
  // Refusal text for a locked account.
  static void lockoutReason(unsigned int minutesLeft, StringStorage *reason);

  // The SID string for a typed name ("" if it is not an account).
  static std::wstring accountKey(const TCHAR *typedName);

  // Group membership check of a connected account without its logon token
  // (the account's groups as Windows reports them now, through Authz).
  enum AccountCheck { ACCOUNT_FULL, ACCOUNT_VIEW_ONLY, ACCOUNT_DENIED, ACCOUNT_UNKNOWN };
  static AccountCheck checkAccountNow(const std::vector<BYTE> &sid, StringStorage *reason);

private:
  static bool isMemberOfSid(HANDLE token, PSID sid);
  static bool groupSid(const TCHAR *name, std::vector<BYTE> *sid);
};

#endif // __WINDOWSACCESS_H__
