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

#ifndef __SHA256_H__
#define __SHA256_H__

#include "inttypes.h"

#include <stddef.h>

// SHA-256 (FIPS 180-4) with HMAC (RFC 2104) and PBKDF2 (RFC 8018) helpers.
class Sha256
{
public:
  static const size_t DIGEST_SIZE = 32;
  static const size_t BLOCK_SIZE = 64;

  Sha256();

  void reset();
  void update(const void *data, size_t length);
  void finish(UINT8 digest[DIGEST_SIZE]);

  static void hash(const void *data, size_t length, UINT8 digest[DIGEST_SIZE]);

  static void hmac(const void *key, size_t keyLength,
                   const void *data, size_t dataLength,
                   UINT8 mac[DIGEST_SIZE]);

  // PBKDF2-HMAC-SHA256. outputLength may be any size.
  static void pbkdf2(const void *password, size_t passwordLength,
                     const void *salt, size_t saltLength,
                     UINT32 iterations,
                     UINT8 *output, size_t outputLength);

private:
  void transform(const UINT8 block[BLOCK_SIZE]);

  // Prepares hashers already fed with the HMAC inner and outer pads.
  static void initHmac(const void *key, size_t keyLength,
                       Sha256 *inner, Sha256 *outer);

  UINT32 m_state[8];
  UINT64 m_length;
  UINT8 m_buffer[BLOCK_SIZE];
  size_t m_bufferUsed;
};

#endif // __SHA256_H__
