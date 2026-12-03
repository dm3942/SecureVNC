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

#include "WebTotp.h"
#include "RegistrySecurityAttributes.h"
#include "tvnserver-app/NamingDefs.h"
#include "thread/LocalMutex.h"
#include "thread/AutoLock.h"
#include "util/Exception.h"

#include <bcrypt.h>
#include <wincrypt.h>
#include <sddl.h>
#include <shlwapi.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shlwapi.lib")

static const TCHAR STORE_SUBKEY[] = _T("WebTotp");
static const TCHAR VALUE_USER_NAME[] = _T("UserName");
static const TCHAR VALUE_SECRET[] = _T("Secret");
static const TCHAR VALUE_LAST_STEP[] = _T("LastStep");
static const TCHAR VALUE_CREATED[] = _T("Created");
// Ties the DPAPI blobs to this use.
static const char DPAPI_ENTROPY[] = "SecureVNC Web Access TOTP";

// One logon at a time checks and records a code, so two logons cannot use
// the same code.
static LocalMutex s_verifyLock;

static HKEY rootKey(bool service)
{
  return service ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
}

static void storePath(StringStorage *path)
{
  path->format(_T("%s\\%s"), RegistryPaths::SERVER_PATH, STORE_SUBKEY);
}

static void accountPath(const TCHAR *sid, StringStorage *path)
{
  path->format(_T("%s\\%s\\%s"), RegistryPaths::SERVER_PATH, STORE_SUBKEY, sid);
}

static bool isSidString(const TCHAR *sid)
{
  if (sid == 0 || _tcsncmp(sid, _T("S-1-"), 4) != 0) {
    return false;
  }
  for (const TCHAR *c = sid; *c != 0; c++) {
    if (!_istdigit(*c) && *c != _T('-') && *c != _T('S')) {
      return false;
    }
  }
  return _tcslen(sid) < 200;
}

static bool protect(bool service, const std::vector<BYTE> &plain, std::vector<BYTE> *blob)
{
  DATA_BLOB in = { (DWORD)plain.size(), (BYTE *)&plain.front() };
  DATA_BLOB entropy = { (DWORD)strlen(DPAPI_ENTROPY), (BYTE *)DPAPI_ENTROPY };
  DATA_BLOB out = { 0, 0 };
  DWORD flags = CRYPTPROTECT_UI_FORBIDDEN | (service ? CRYPTPROTECT_LOCAL_MACHINE : 0);
  if (!CryptProtectData(&in, L"SecureVNC TOTP", &entropy, NULL, NULL, flags, &out)) {
    return false;
  }
  blob->assign(out.pbData, out.pbData + out.cbData);
  LocalFree(out.pbData);
  return true;
}

static bool unprotect(const std::vector<BYTE> &blob, std::vector<BYTE> *plain)
{
  if (blob.empty()) {
    return false;
  }
  DATA_BLOB in = { (DWORD)blob.size(), (BYTE *)&blob.front() };
  DATA_BLOB entropy = { (DWORD)strlen(DPAPI_ENTROPY), (BYTE *)DPAPI_ENTROPY };
  DATA_BLOB out = { 0, 0 };
  if (!CryptUnprotectData(&in, NULL, &entropy, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
    return false;
  }
  plain->assign(out.pbData, out.pbData + out.cbData);
  SecureZeroMemory(out.pbData, out.cbData);
  LocalFree(out.pbData);
  return true;
}

static void wipe(std::vector<BYTE> *data)
{
  if (!data->empty()) {
    SecureZeroMemory(&data->front(), data->size());
  }
  data->clear();
}

void WebTotp::generateSecret(std::vector<BYTE> *secret)
{
  secret->resize(SECRET_SIZE);
  if (BCryptGenRandom(NULL, &secret->front(), (ULONG)secret->size(),
                      BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
    throw Exception(_T("Cannot make a random secret"));
  }
}

void WebTotp::toBase32(const std::vector<BYTE> &secret, StringStorage *text)
{
  static const char ALPHABET[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  std::basic_string<TCHAR> result;
  unsigned int buffer = 0;
  int bits = 0;
  for (size_t i = 0; i < secret.size(); i++) {
    buffer = (buffer << 8) | secret[i];
    bits += 8;
    while (bits >= 5) {
      result += (TCHAR)ALPHABET[(buffer >> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    result += (TCHAR)ALPHABET[(buffer << (5 - bits)) & 31];
  }
  text->setString(result.c_str());
}

// Percent-encodes everything but unreserved characters (RFC 3986).
static void appendEncoded(std::basic_string<TCHAR> *out, const TCHAR *text)
{
#ifdef UNICODE
  std::wstring wide(text);
  int size = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), (int)wide.size(), NULL, 0, NULL, NULL);
  std::string utf8(size, 0);
  if (size > 0) {
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), (int)wide.size(), &utf8[0], size, NULL, NULL);
  }
#else
  std::string utf8(text);
#endif
  for (size_t i = 0; i < utf8.size(); i++) {
    unsigned char c = (unsigned char)utf8[i];
    if (isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
      *out += (TCHAR)c;
    } else {
      TCHAR hex[4];
      _stprintf_s(hex, 4, _T("%%%02X"), (unsigned int)c);
      *out += hex;
    }
  }
}

void WebTotp::makeUri(const std::vector<BYTE> &secret, const TCHAR *userName, StringStorage *uri)
{
  // The app lists the account as "SecureVNC (COMPUTER): DOMAIN\user".
  TCHAR computer[MAX_COMPUTERNAME_LENGTH + 1];
  DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
  StringStorage issuer(_T("SecureVNC"));
  if (GetComputerName(computer, &size)) {
    issuer.format(_T("SecureVNC (%s)"), computer);
  }
  StringStorage key;
  toBase32(secret, &key);

  std::basic_string<TCHAR> result(_T("otpauth://totp/"));
  appendEncoded(&result, issuer.getString());
  result += _T(":");
  appendEncoded(&result, userName);
  result += _T("?secret=");
  result += key.getString();
  result += _T("&issuer=");
  appendEncoded(&result, issuer.getString());
  result += _T("&algorithm=SHA1&digits=6&period=30");
  uri->setString(result.c_str());
  key.setString(_T(""));
}

UINT64 WebTotp::currentStep()
{
  FILETIME now;
  GetSystemTimeAsFileTime(&now);
  ULARGE_INTEGER ticks;
  ticks.LowPart = now.dwLowDateTime;
  ticks.HighPart = now.dwHighDateTime;
  // 100 ns ticks since 1601 to seconds since 1970.
  UINT64 unixSeconds = (ticks.QuadPart - 116444736000000000ULL) / 10000000ULL;
  return unixSeconds / PERIOD_SECONDS;
}

unsigned int WebTotp::computeCode(const std::vector<BYTE> &secret, UINT64 step)
{
  BYTE message[8];
  for (int i = 7; i >= 0; i--) {
    message[i] = (BYTE)(step & 0xff);
    step >>= 8;
  }
  BYTE digest[20];
  BCRYPT_ALG_HANDLE alg = NULL;
  BCRYPT_HASH_HANDLE hash = NULL;
  bool ok = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, NULL,
                                        BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0 &&
            BCryptCreateHash(alg, &hash, NULL, 0, (PUCHAR)&secret.front(),
                             (ULONG)secret.size(), 0) == 0 &&
            BCryptHashData(hash, message, sizeof(message), 0) == 0 &&
            BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0;
  if (hash != NULL) BCryptDestroyHash(hash);
  if (alg != NULL) BCryptCloseAlgorithmProvider(alg, 0);
  if (!ok) {
    throw Exception(_T("Cannot compute an authenticator code"));
  }
  // Dynamic truncation (RFC 4226).
  int offset = digest[19] & 0x0f;
  unsigned int binary = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) |
                        (digest[offset + 2] << 8) | digest[offset + 3];
  SecureZeroMemory(digest, sizeof(digest));
  return binary % 1000000;
}

bool WebTotp::codeMatches(const std::vector<BYTE> &secret, const std::string &code,
                          UINT64 step)
{
  char expected[8];
  sprintf_s(expected, sizeof(expected), "%06u", computeCode(secret, step));
  // Compares every digit, whatever the first difference.
  int difference = 0;
  for (size_t i = 0; i < DIGITS; i++) {
    difference |= expected[i] ^ code[i];
  }
  SecureZeroMemory(expected, sizeof(expected));
  return difference == 0;
}

bool WebTotp::normalizeCode(const std::string &typed, std::string *code)
{
  code->clear();
  for (size_t i = 0; i < typed.size(); i++) {
    char c = typed[i];
    if (c == ' ' || c == '-') {
      continue;
    }
    if (c < '0' || c > '9' || code->size() >= DIGITS) {
      code->clear();
      return false;
    }
    *code += c;
  }
  return code->size() == DIGITS;
}

bool WebTotp::isCurrentCode(const std::vector<BYTE> &secret, const std::string &typed)
{
  std::string code;
  if (secret.empty() || !normalizeCode(typed, &code)) {
    return false;
  }
  UINT64 now = currentStep();
  // One step either side allows for clock drift.
  return codeMatches(secret, code, now - 1) || codeMatches(secret, code, now) ||
         codeMatches(secret, code, now + 1);
}

bool WebTotp::resolveAccount(const TCHAR *typedName, StringStorage *sid,
                             StringStorage *userName, StringStorage *problem)
{
  std::basic_string<TCHAR> typed(typedName);
  size_t begin = typed.find_first_not_of(_T(" \t"));
  size_t end = typed.find_last_not_of(_T(" \t"));
  typed = begin == std::basic_string<TCHAR>::npos ? std::basic_string<TCHAR>()
                                                  : typed.substr(begin, end - begin + 1);
  StringStorage name(typed.c_str());
  // ".\user" means an account on this computer.
  if (typed.compare(0, 2, _T(".\\")) == 0) {
    TCHAR computer[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerName(computer, &size)) {
      name.format(_T("%s\\%s"), computer, typed.substr(2).c_str());
    }
  }
  if (name.isEmpty()) {
    problem->setString(_T("Enter the Windows user name of the person to set up."));
    return false;
  }
  BYTE sidBuffer[SECURITY_MAX_SID_SIZE];
  DWORD sidSize = sizeof(sidBuffer);
  TCHAR domain[256];
  DWORD domainSize = sizeof(domain) / sizeof(TCHAR);
  SID_NAME_USE use;
  if (!LookupAccountName(NULL, name.getString(), sidBuffer, &sidSize, domain, &domainSize, &use)) {
    problem->format(_T("There is no Windows account named \"%s\"."), name.getString());
    return false;
  }
  if (use != SidTypeUser) {
    problem->format(_T("\"%s\" is not a user account (groups cannot be set up)."),
                    name.getString());
    return false;
  }
  TCHAR account[256];
  DWORD accountSize = sizeof(account) / sizeof(TCHAR);
  TCHAR accountDomain[256];
  DWORD accountDomainSize = sizeof(accountDomain) / sizeof(TCHAR);
  if (!LookupAccountSid(NULL, sidBuffer, account, &accountSize, accountDomain,
                        &accountDomainSize, &use)) {
    problem->format(_T("Cannot look up the account \"%s\"."), name.getString());
    return false;
  }
  userName->format(_T("%s\\%s"), accountDomain, account);
  LPTSTR sidText = NULL;
  if (!ConvertSidToStringSid(sidBuffer, &sidText)) {
    problem->format(_T("Cannot look up the account \"%s\"."), name.getString());
    return false;
  }
  sid->setString(sidText);
  LocalFree(sidText);
  return true;
}

bool WebTotp::save(bool service, const TCHAR *sid, const TCHAR *userName,
                   const std::vector<BYTE> &secret, StringStorage *problem)
{
  if (!isSidString(sid) || secret.empty()) {
    problem->setString(_T("Invalid account."));
    return false;
  }
  std::vector<BYTE> blob;
  if (!protect(service, secret, &blob)) {
    problem->format(_T("Cannot encrypt the secret (error %u)."), (unsigned int)GetLastError());
    return false;
  }
  RegistrySecurityAttributes securityAttributes;
  SECURITY_ATTRIBUTES *sa = service ? securityAttributes.getServiceSA()
                                    : securityAttributes.getApplicationSA();
  StringStorage path;
  storePath(&path);
  HKEY store = NULL;
  LONG error = RegCreateKeyEx(rootKey(service), path.getString(), 0, NULL, 0,
                              KEY_ALL_ACCESS, sa, &store, NULL);
  if (error != ERROR_SUCCESS) {
    problem->format(_T("Cannot write to the registry (error %d)."), (int)error);
    return false;
  }
  // A new secret replaces the old one: start afresh.
  SHDeleteKey(store, sid);
  HKEY key = NULL;
  error = RegCreateKeyEx(store, sid, 0, NULL, 0, KEY_ALL_ACCESS, sa, &key, NULL);
  RegCloseKey(store);
  if (error != ERROR_SUCCESS) {
    problem->format(_T("Cannot write to the registry (error %d)."), (int)error);
    return false;
  }
  FILETIME now;
  GetSystemTimeAsFileTime(&now);
  UINT64 lastStep = 0;
  error = RegSetValueEx(key, VALUE_USER_NAME, 0, REG_SZ, (const BYTE *)userName,
                        (DWORD)((_tcslen(userName) + 1) * sizeof(TCHAR)));
  if (error == ERROR_SUCCESS) {
    error = RegSetValueEx(key, VALUE_SECRET, 0, REG_BINARY, &blob.front(), (DWORD)blob.size());
  }
  if (error == ERROR_SUCCESS) {
    error = RegSetValueEx(key, VALUE_LAST_STEP, 0, REG_QWORD, (const BYTE *)&lastStep,
                          sizeof(lastStep));
  }
  if (error == ERROR_SUCCESS) {
    error = RegSetValueEx(key, VALUE_CREATED, 0, REG_QWORD, (const BYTE *)&now, sizeof(now));
  }
  RegCloseKey(key);
  if (error != ERROR_SUCCESS) {
    remove(service, sid);
    problem->format(_T("Cannot write to the registry (error %d)."), (int)error);
    return false;
  }
  return true;
}

bool WebTotp::remove(bool service, const TCHAR *sid)
{
  if (!isSidString(sid)) {
    return false;
  }
  StringStorage path;
  accountPath(sid, &path);
  LONG error = SHDeleteKey(rootKey(service), path.getString());
  return error == ERROR_SUCCESS || error == ERROR_FILE_NOT_FOUND;
}

bool WebTotp::isSetUp(bool service, const TCHAR *sid)
{
  if (!isSidString(sid)) {
    return false;
  }
  StringStorage path;
  accountPath(sid, &path);
  HKEY key = NULL;
  if (RegOpenKeyEx(rootKey(service), path.getString(), 0, KEY_READ, &key) != ERROR_SUCCESS) {
    return false;
  }
  DWORD size = 0;
  bool found = RegQueryValueEx(key, VALUE_SECRET, NULL, NULL, NULL, &size) == ERROR_SUCCESS &&
               size > 0;
  RegCloseKey(key);
  return found;
}

void WebTotp::list(bool service, std::vector<Account> *accounts)
{
  accounts->clear();
  StringStorage path;
  storePath(&path);
  HKEY store = NULL;
  if (RegOpenKeyEx(rootKey(service), path.getString(), 0, KEY_READ, &store) != ERROR_SUCCESS) {
    return;
  }
  for (DWORD index = 0;; index++) {
    TCHAR sid[256];
    DWORD sidSize = sizeof(sid) / sizeof(TCHAR);
    if (RegEnumKeyEx(store, index, sid, &sidSize, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) {
      break;
    }
    HKEY key = NULL;
    if (!isSidString(sid) || RegOpenKeyEx(store, sid, 0, KEY_READ, &key) != ERROR_SUCCESS) {
      continue;
    }
    Account account;
    account.sid.setString(sid);
    TCHAR name[512];
    DWORD size = sizeof(name) - sizeof(TCHAR);
    DWORD type = 0;
    if (RegQueryValueEx(key, VALUE_USER_NAME, NULL, &type, (BYTE *)name, &size) == ERROR_SUCCESS &&
        type == REG_SZ) {
      name[size / sizeof(TCHAR)] = 0;
      account.userName.setString(name);
    } else {
      account.userName.setString(sid);
    }
    ZeroMemory(&account.created, sizeof(account.created));
    size = sizeof(account.created);
    RegQueryValueEx(key, VALUE_CREATED, NULL, NULL, (BYTE *)&account.created, &size);
    RegCloseKey(key);
    accounts->push_back(account);
  }
  RegCloseKey(store);
}

WebTotp::Result WebTotp::verify(bool service, PSID sid, const std::string &typed)
{
  LPTSTR sidText = NULL;
  if (sid == 0 || !ConvertSidToStringSid(sid, &sidText)) {
    return STORE_ERROR;
  }
  StringStorage path;
  accountPath(sidText, &path);
  LocalFree(sidText);

  AutoLock lock(&s_verifyLock);
  HKEY key = NULL;
  LONG error = RegOpenKeyEx(rootKey(service), path.getString(), 0,
                            KEY_QUERY_VALUE | KEY_SET_VALUE, &key);
  if (error == ERROR_FILE_NOT_FOUND) {
    return NOT_SET_UP;
  }
  if (error != ERROR_SUCCESS) {
    return STORE_ERROR;
  }
  std::vector<BYTE> blob(4096);
  DWORD size = (DWORD)blob.size();
  DWORD type = 0;
  error = RegQueryValueEx(key, VALUE_SECRET, NULL, &type, &blob.front(), &size);
  if (error == ERROR_FILE_NOT_FOUND) {
    RegCloseKey(key);
    return NOT_SET_UP;
  }
  std::vector<BYTE> secret;
  if (error != ERROR_SUCCESS || type != REG_BINARY || size == 0) {
    RegCloseKey(key);
    return STORE_ERROR;
  }
  blob.resize(size);
  if (!unprotect(blob, &secret) || secret.empty()) {
    RegCloseKey(key);
    return STORE_ERROR;
  }
  UINT64 lastStep = 0;
  size = sizeof(lastStep);
  RegQueryValueEx(key, VALUE_LAST_STEP, NULL, NULL, (BYTE *)&lastStep, &size);

  Result result = WRONG_CODE;
  std::string code;
  if (normalizeCode(typed, &code)) {
    UINT64 now = currentStep();
    UINT64 steps[3] = { now - 1, now, now + 1 };
    for (int i = 0; i < 3; i++) {
      if (codeMatches(secret, code, steps[i])) {
        // A code works once: a code seen by someone else (shoulder, proxy)
        // is useless after its owner logged on with it.
        if (steps[i] <= lastStep) {
          result = CODE_REUSED;
        } else {
          result = CODE_OK;
          lastStep = steps[i];
          if (RegSetValueEx(key, VALUE_LAST_STEP, 0, REG_QWORD, (const BYTE *)&lastStep,
                            sizeof(lastStep)) != ERROR_SUCCESS) {
            result = STORE_ERROR;
          }
        }
        break;
      }
    }
  }
  wipe(&secret);
  RegCloseKey(key);
  return result;
}
