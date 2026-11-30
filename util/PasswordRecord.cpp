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

#include "PasswordRecord.h"
#include "Sha256.h"
#include "VncPassCrypt.h"
#include "AnsiStringStorage.h"
#include "Utf8StringStorage.h"
#include "Exception.h"

#include <wincrypt.h>

#pragma comment(lib, "advapi32.lib")

bool PasswordRecord::create(const TCHAR *password, UINT8 (&record)[SIZE])
{
  if (!hasValidLength(password)) {
    return false;
  }
  StringStorage plainText(password);
  size_t length = plainText.getLength();

  UINT8 newRecord[SIZE];
  memset(newRecord, 0, sizeof(newRecord));
  newRecord[OFFSET_VERSION] = FORMAT_VERSION;

  UINT32 iterations = DEFAULT_ITERATIONS;
  for (int i = 0; i < 4; i++) {
    newRecord[OFFSET_ITERATIONS + i] = (UINT8)(iterations >> (i * 8));
  }

  if (length <= CLASSIC_PASSWORD_LENGTH) {
    // Same conversion as classic VNC passwords always used.
    AnsiStringStorage ansiPassword(&plainText);
    UINT8 classicPlain[CLASSIC_PASSWORD_LENGTH];
    memset(classicPlain, 0, sizeof(classicPlain));
    size_t ansiLength = ansiPassword.getLength();
    memcpy(classicPlain, ansiPassword.getString(),
           ansiLength < sizeof(classicPlain) ? ansiLength : sizeof(classicPlain));
    VncPassCrypt::getEncryptedPass(&newRecord[OFFSET_CLASSIC], classicPlain);
    SecureZeroMemory(classicPlain, sizeof(classicPlain));
    newRecord[OFFSET_FLAGS] |= FLAG_CLASSIC;
  }

  generateRandom(&newRecord[OFFSET_SALT], SALT_SIZE);
  deriveKey(password, &newRecord[OFFSET_SALT], iterations, &newRecord[OFFSET_KEY]);

  memcpy(record, newRecord, SIZE);
  SecureZeroMemory(newRecord, sizeof(newRecord));
  return true;
}

void PasswordRecord::fromLegacy(const UINT8 legacy[CLASSIC_PASSWORD_LENGTH],
                                UINT8 (&record)[SIZE])
{
  char plain[CLASSIC_PASSWORD_LENGTH + 1];
  memset(plain, 0, sizeof(plain));
  VncPassCrypt::getPlainPass((UINT8 *)plain, legacy);

  AnsiStringStorage ansiPassword(plain);
  StringStorage password;
  ansiPassword.toStringStorage(&password);
  SecureZeroMemory(plain, sizeof(plain));

  if (!create(password.getString(), record)) {
    // An empty legacy password: keep a record that matches no response.
    memset(record, 0, SIZE);
  }
}

bool PasswordRecord::isValid(const UINT8 (&record)[SIZE])
{
  UINT32 iterations = getIterations(record);
  return record[OFFSET_VERSION] == FORMAT_VERSION &&
         iterations >= MIN_ITERATIONS && iterations <= MAX_ITERATIONS;
}

bool PasswordRecord::hasClassicPassword(const UINT8 (&record)[SIZE])
{
  return isValid(record) && (record[OFFSET_FLAGS] & FLAG_CLASSIC) != 0;
}

void PasswordRecord::getClassicPassword(const UINT8 (&record)[SIZE],
                                        UINT8 classic[CLASSIC_PASSWORD_LENGTH])
{
  memcpy(classic, &record[OFFSET_CLASSIC], CLASSIC_PASSWORD_LENGTH);
}

UINT32 PasswordRecord::getIterations(const UINT8 (&record)[SIZE])
{
  UINT32 iterations = 0;
  for (int i = 0; i < 4; i++) {
    iterations |= (UINT32)record[OFFSET_ITERATIONS + i] << (i * 8);
  }
  return iterations;
}

void PasswordRecord::getSalt(const UINT8 (&record)[SIZE], UINT8 salt[SALT_SIZE])
{
  memcpy(salt, &record[OFFSET_SALT], SALT_SIZE);
}

void PasswordRecord::deriveKey(const TCHAR *password, const UINT8 salt[SALT_SIZE],
                               UINT32 iterations, UINT8 key[KEY_SIZE])
{
  StringStorage plainText(password);
  Utf8StringStorage utf8Password(&plainText);
  Sha256::pbkdf2(utf8Password.getString(), utf8Password.getLength(),
                 salt, SALT_SIZE, iterations, key, KEY_SIZE);
}

void PasswordRecord::computeResponse(const UINT8 key[KEY_SIZE],
                                     const UINT8 challenge[CHALLENGE_SIZE],
                                     UINT8 response[RESPONSE_SIZE])
{
  Sha256::hmac(key, KEY_SIZE, challenge, CHALLENGE_SIZE, response);
}

void PasswordRecord::computeRecordResponse(const UINT8 (&record)[SIZE],
                                           const UINT8 challenge[CHALLENGE_SIZE],
                                           UINT8 response[RESPONSE_SIZE])
{
  computeResponse(&record[OFFSET_KEY], challenge, response);
}

bool PasswordRecord::isEmptyPassword(const UINT8 (&record)[SIZE])
{
  if (!isValid(record)) {
    return false;
  }
  UINT8 salt[SALT_SIZE];
  UINT8 key[KEY_SIZE];
  getSalt(record, salt);
  deriveKey(_T(""), salt, getIterations(record), key);
  UINT8 difference = 0;
  for (size_t i = 0; i < KEY_SIZE; i++) {
    difference |= key[i] ^ record[OFFSET_KEY + i];
  }
  SecureZeroMemory(key, sizeof(key));
  return difference == 0;
}

bool PasswordRecord::hasValidLength(const TCHAR *password)
{
  size_t length = _tcslen(password);
  return length >= MIN_PASSWORD_LENGTH && length <= MAX_PASSWORD_LENGTH;
}

bool PasswordRecord::isComplex(const TCHAR *password)
{
  if (!hasValidLength(password)) {
    return false;
  }
  bool hasLetter = false;
  bool hasDigit = false;
  bool hasSymbol = false;
  for (const TCHAR *c = password; *c != 0; c++) {
    if (_istalpha(*c)) {
      hasLetter = true;
    } else if (_istdigit(*c)) {
      hasDigit = true;
    } else if (!_istspace(*c) && !_istcntrl(*c)) {
      hasSymbol = true;
    }
  }
  return hasLetter && hasDigit && hasSymbol;
}

void PasswordRecord::generatePassword(TCHAR (&password)[RANDOM_PASSWORD_LENGTH + 1])
{
  // Printable ASCII only, so the password survives the ANSI conversion and
  // can be typed on any keyboard layout. No quotes or backslash, which
  // command lines and .ini files treat specially.
  static const TCHAR ALPHABET[] = _T("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
                                  _T("0123456789")
                                  _T("!#$%&()*+,-./:;<=>?@[]^_{|}~");
  const unsigned int count = sizeof(ALPHABET) / sizeof(TCHAR) - 1;
  // Random bytes at or above this are skipped, so every character is
  // equally likely.
  const unsigned int limit = 256 - 256 % count;

  do {
    size_t filled = 0;
    while (filled < RANDOM_PASSWORD_LENGTH) {
      UINT8 random[64];
      generateRandom(random, sizeof(random));
      for (size_t i = 0; i < sizeof(random) && filled < RANDOM_PASSWORD_LENGTH; i++) {
        if (random[i] < limit) {
          password[filled++] = ALPHABET[random[i] % count];
        }
      }
      SecureZeroMemory(random, sizeof(random));
    }
    password[RANDOM_PASSWORD_LENGTH] = 0;
    // Almost always true at once; try again in the rare case a class is missing.
  } while (!isComplex(password));
}

bool PasswordRecord::checkResponse(const UINT8 (&record)[SIZE],
                                   const UINT8 challenge[CHALLENGE_SIZE],
                                   const UINT8 response[RESPONSE_SIZE])
{
  if (!isValid(record)) {
    return false;
  }
  UINT8 expected[RESPONSE_SIZE];
  computeRecordResponse(record, challenge, expected);
  UINT8 difference = 0;
  for (size_t i = 0; i < RESPONSE_SIZE; i++) {
    difference |= expected[i] ^ response[i];
  }
  SecureZeroMemory(expected, sizeof(expected));
  return difference == 0;
}

void PasswordRecord::generateRandom(UINT8 *buffer, size_t length)
{
  HCRYPTPROV provider = 0;
  if (!CryptAcquireContext(&provider, NULL, NULL, PROV_RSA_FULL,
                           CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
    throw Exception(_T("Cannot initialize the random number generator"));
  }
  BOOL generated = CryptGenRandom(provider, (DWORD)length, buffer);
  CryptReleaseContext(provider, 0);
  if (!generated) {
    throw Exception(_T("Cannot generate random data"));
  }
}
