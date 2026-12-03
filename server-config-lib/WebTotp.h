// Copyright (C) 2026 SecureVNC project contributors (github.com/dm3942/SecureVNC).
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
//

#ifndef __WEBTOTP_H__
#define __WEBTOTP_H__

#include "util/CommonHeader.h"
#include "util/StringStorage.h"

#include <string>
#include <vector>

//
// Authenticator app codes (TOTP, RFC 6238: HMAC-SHA1, 6 digits, 30 seconds)
// for Web Access logons.
//
// Each Windows account has its own secret, kept under
// Software\SecureVNC\Server\WebTotp\<account SID> in HKLM (service) or HKCU
// (application). The key is readable by SYSTEM and Administrators only, and
// the secret is also encrypted with DPAPI (for the computer in the service,
// for the user in the application).
//
class WebTotp
{
public:
  struct Account {
    StringStorage sid;       // S-1-5-...
    StringStorage userName;  // DOMAIN\user, as it was set up
    FILETIME created;
  };

  enum Result {
    CODE_OK,
    NOT_SET_UP,       // the account has no authenticator
    WRONG_CODE,
    CODE_REUSED,      // right code, but it was already used to log on
    STORE_ERROR
  };

  static const size_t SECRET_SIZE = 20;
  static const unsigned int DIGITS = 6;
  static const unsigned int PERIOD_SECONDS = 30;

  // A new random secret.
  static void generateSecret(std::vector<BYTE> *secret);
  // RFC 4648 base32, no padding: the key people type into the app.
  static void toBase32(const std::vector<BYTE> &secret, StringStorage *text);
  // The otpauth:// address shown as a QR code.
  static void makeUri(const std::vector<BYTE> &secret, const TCHAR *userName,
                      StringStorage *uri);

  // Checks a code typed during set-up (no replay record yet).
  static bool isCurrentCode(const std::vector<BYTE> &secret, const std::string &code);

  // Looks up the SID and full DOMAIN\user name of an account.
  static bool resolveAccount(const TCHAR *typedName, StringStorage *sid,
                             StringStorage *userName, StringStorage *problem);

  // Stored accounts. "service" picks HKLM (service) or HKCU (application).
  static bool save(bool service, const TCHAR *sid, const TCHAR *userName,
                   const std::vector<BYTE> &secret, StringStorage *problem);
  static bool remove(bool service, const TCHAR *sid);
  static bool isSetUp(bool service, const TCHAR *sid);
  static void list(bool service, std::vector<Account> *accounts);

  // Checks a logon code of an account and records it as used.
  static Result verify(bool service, PSID sid, const std::string &code);

  // Removes spaces from a typed code; false unless 6 digits remain.
  static bool normalizeCode(const std::string &typed, std::string *code);

private:
  static UINT64 currentStep();
  static unsigned int computeCode(const std::vector<BYTE> &secret, UINT64 step);
  static bool codeMatches(const std::vector<BYTE> &secret, const std::string &code,
                          UINT64 step);
};

#endif // __WEBTOTP_H__
