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

#ifndef __PASSWORDRECORD_H__
#define __PASSWORDRECORD_H__

#include "CommonHeader.h"
#include "inttypes.h"

//
// Stored form of a server password (primary, view-only or administrative)
// of up to MAX_PASSWORD_LENGTH characters. A record is SIZE bytes:
//
//   [0]      format version (1)
//   [1]      flags (FLAG_CLASSIC)
//   [2..3]   reserved, zero
//   [4..7]   PBKDF2 iteration count, little-endian
//   [8..15]  classic 8-byte VNC password, DES-obfuscated like before
//            (only when the password has 8 characters or less)
//   [16..31] random salt
//   [32..63] PBKDF2-HMAC-SHA256(UTF-8 password, salt, iterations)
//
// Logons that check the whole password send the salt and iteration count
// with a random challenge; the client answers with
// HMAC-SHA256(derived key, challenge).
//
class PasswordRecord
{
public:
  static const size_t SIZE = 64;
  static const size_t MAX_PASSWORD_LENGTH = 48;
  static const size_t MIN_PASSWORD_LENGTH = 16;
  // Length of passwords made by generatePassword().
  static const size_t RANDOM_PASSWORD_LENGTH = 48;
  static const size_t CLASSIC_PASSWORD_LENGTH = 8;
  static const size_t SALT_SIZE = 16;
  static const size_t KEY_SIZE = 32;
  static const size_t CHALLENGE_SIZE = 16;
  static const size_t RESPONSE_SIZE = 32;

  static const UINT32 DEFAULT_ITERATIONS = 200000;
  // Clients refuse other values, so a rogue server cannot ask for responses
  // that are cheap to brute-force or expensive to compute.
  static const UINT32 MIN_ITERATIONS = 100000;
  static const UINT32 MAX_ITERATIONS = 10000000;

  // Builds a record for a plain text password with a random salt.
  // Returns false if the password is shorter than MIN_PASSWORD_LENGTH or
  // longer than MAX_PASSWORD_LENGTH.
  static bool create(const TCHAR *password, UINT8 (&record)[SIZE]);

  // Converts an 8-byte DES-obfuscated password of older versions.
  static void fromLegacy(const UINT8 legacy[CLASSIC_PASSWORD_LENGTH],
                         UINT8 (&record)[SIZE]);

  static bool isValid(const UINT8 (&record)[SIZE]);

  // True if the password is short enough for classic VNC authentication.
  static bool hasClassicPassword(const UINT8 (&record)[SIZE]);

  // True if the record holds the empty password (set outside the settings
  // dialog, or an old blank 8-character value). Such records are ignored.
  // Costs one key derivation.
  static bool isEmptyPassword(const UINT8 (&record)[SIZE]);

  // True if the password has MIN_PASSWORD_LENGTH to MAX_PASSWORD_LENGTH
  // characters.
  static bool hasValidLength(const TCHAR *password);

  // True if the password has a valid length and holds letters, digits and
  // symbols. Required for default and installer passwords.
  static bool isComplex(const TCHAR *password);

  // Fills the buffer with a random password of RANDOM_PASSWORD_LENGTH
  // characters holding letters, digits and symbols. Clear it after use.
  static void generatePassword(TCHAR (&password)[RANDOM_PASSWORD_LENGTH + 1]);
  static void getClassicPassword(const UINT8 (&record)[SIZE],
                                 UINT8 classic[CLASSIC_PASSWORD_LENGTH]);

  static UINT32 getIterations(const UINT8 (&record)[SIZE]);
  static void getSalt(const UINT8 (&record)[SIZE], UINT8 salt[SALT_SIZE]);

  static void deriveKey(const TCHAR *password, const UINT8 salt[SALT_SIZE],
                        UINT32 iterations, UINT8 key[KEY_SIZE]);

  static void computeResponse(const UINT8 key[KEY_SIZE],
                              const UINT8 challenge[CHALLENGE_SIZE],
                              UINT8 response[RESPONSE_SIZE]);

  // Uses the key stored in the record.
  static void computeRecordResponse(const UINT8 (&record)[SIZE],
                              const UINT8 challenge[CHALLENGE_SIZE],
                              UINT8 response[RESPONSE_SIZE]);

  // Constant-time check of a client response against the record.
  static bool checkResponse(const UINT8 (&record)[SIZE],
                            const UINT8 challenge[CHALLENGE_SIZE],
                            const UINT8 response[RESPONSE_SIZE]);

  // Fills the buffer from the system cryptographic random generator.
  // @throw Exception on failure.
  static void generateRandom(UINT8 *buffer, size_t length);

private:
  static const UINT8 FORMAT_VERSION = 1;
  static const UINT8 FLAG_CLASSIC = 1;
  static const size_t OFFSET_VERSION = 0;
  static const size_t OFFSET_FLAGS = 1;
  static const size_t OFFSET_ITERATIONS = 4;
  static const size_t OFFSET_CLASSIC = 8;
  static const size_t OFFSET_SALT = 16;
  static const size_t OFFSET_KEY = 32;
};

#endif // __PASSWORDRECORD_H__
