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

#include "Sha256.h"

#include <string.h>

static const UINT32 ROUND_CONSTANTS[64] = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static inline UINT32 rotr(UINT32 x, int n)
{
  return (x >> n) | (x << (32 - n));
}

Sha256::Sha256()
{
  reset();
}

void Sha256::reset()
{
  m_state[0] = 0x6a09e667;
  m_state[1] = 0xbb67ae85;
  m_state[2] = 0x3c6ef372;
  m_state[3] = 0xa54ff53a;
  m_state[4] = 0x510e527f;
  m_state[5] = 0x9b05688c;
  m_state[6] = 0x1f83d9ab;
  m_state[7] = 0x5be0cd19;
  m_length = 0;
  m_bufferUsed = 0;
}

void Sha256::transform(const UINT8 block[BLOCK_SIZE])
{
  UINT32 w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = ((UINT32)block[i * 4] << 24) | ((UINT32)block[i * 4 + 1] << 16) |
           ((UINT32)block[i * 4 + 2] << 8) | (UINT32)block[i * 4 + 3];
  }
  for (int i = 16; i < 64; i++) {
    UINT32 s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
    UINT32 s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  UINT32 a = m_state[0], b = m_state[1], c = m_state[2], d = m_state[3];
  UINT32 e = m_state[4], f = m_state[5], g = m_state[6], h = m_state[7];
  for (int i = 0; i < 64; i++) {
    UINT32 s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
    UINT32 ch = (e & f) ^ (~e & g);
    UINT32 t1 = h + s1 + ch + ROUND_CONSTANTS[i] + w[i];
    UINT32 s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
    UINT32 maj = (a & b) ^ (a & c) ^ (b & c);
    UINT32 t2 = s0 + maj;
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  m_state[0] += a;
  m_state[1] += b;
  m_state[2] += c;
  m_state[3] += d;
  m_state[4] += e;
  m_state[5] += f;
  m_state[6] += g;
  m_state[7] += h;
}

void Sha256::update(const void *data, size_t length)
{
  const UINT8 *bytes = (const UINT8 *)data;
  m_length += length;
  while (length > 0) {
    size_t chunk = BLOCK_SIZE - m_bufferUsed;
    if (chunk > length) {
      chunk = length;
    }
    memcpy(m_buffer + m_bufferUsed, bytes, chunk);
    m_bufferUsed += chunk;
    bytes += chunk;
    length -= chunk;
    if (m_bufferUsed == BLOCK_SIZE) {
      transform(m_buffer);
      m_bufferUsed = 0;
    }
  }
}

void Sha256::finish(UINT8 digest[DIGEST_SIZE])
{
  UINT64 bitLength = m_length * 8;
  UINT8 padding = 0x80;
  update(&padding, 1);
  padding = 0;
  while (m_bufferUsed != BLOCK_SIZE - 8) {
    update(&padding, 1);
  }
  UINT8 lengthBytes[8];
  for (int i = 0; i < 8; i++) {
    lengthBytes[i] = (UINT8)(bitLength >> (56 - i * 8));
  }
  update(lengthBytes, sizeof(lengthBytes));

  for (int i = 0; i < 8; i++) {
    digest[i * 4] = (UINT8)(m_state[i] >> 24);
    digest[i * 4 + 1] = (UINT8)(m_state[i] >> 16);
    digest[i * 4 + 2] = (UINT8)(m_state[i] >> 8);
    digest[i * 4 + 3] = (UINT8)m_state[i];
  }
}

void Sha256::hash(const void *data, size_t length, UINT8 digest[DIGEST_SIZE])
{
  Sha256 hasher;
  hasher.update(data, length);
  hasher.finish(digest);
}

void Sha256::initHmac(const void *key, size_t keyLength,
                      Sha256 *inner, Sha256 *outer)
{
  UINT8 keyBlock[BLOCK_SIZE];
  memset(keyBlock, 0, sizeof(keyBlock));
  if (keyLength > BLOCK_SIZE) {
    hash(key, keyLength, keyBlock);
  } else if (keyLength != 0) {
    memcpy(keyBlock, key, keyLength);
  }

  UINT8 pad[BLOCK_SIZE];
  for (size_t i = 0; i < BLOCK_SIZE; i++) {
    pad[i] = keyBlock[i] ^ 0x36;
  }
  inner->reset();
  inner->update(pad, sizeof(pad));
  for (size_t i = 0; i < BLOCK_SIZE; i++) {
    pad[i] = keyBlock[i] ^ 0x5c;
  }
  outer->reset();
  outer->update(pad, sizeof(pad));

  memset(keyBlock, 0, sizeof(keyBlock));
  memset(pad, 0, sizeof(pad));
}

void Sha256::hmac(const void *key, size_t keyLength,
                  const void *data, size_t dataLength,
                  UINT8 mac[DIGEST_SIZE])
{
  Sha256 inner;
  Sha256 outer;
  initHmac(key, keyLength, &inner, &outer);

  UINT8 innerDigest[DIGEST_SIZE];
  inner.update(data, dataLength);
  inner.finish(innerDigest);
  outer.update(innerDigest, sizeof(innerDigest));
  outer.finish(mac);
}

void Sha256::pbkdf2(const void *password, size_t passwordLength,
                    const void *salt, size_t saltLength,
                    UINT32 iterations,
                    UINT8 *output, size_t outputLength)
{
  Sha256 innerPad;
  Sha256 outerPad;
  initHmac(password, passwordLength, &innerPad, &outerPad);

  for (UINT32 blockIndex = 1; outputLength > 0; blockIndex++) {
    UINT8 indexBytes[4] = {
      (UINT8)(blockIndex >> 24), (UINT8)(blockIndex >> 16),
      (UINT8)(blockIndex >> 8), (UINT8)blockIndex
    };

    // U1 = HMAC(password, salt || INT(blockIndex))
    UINT8 u[DIGEST_SIZE];
    Sha256 hasher = innerPad;
    hasher.update(salt, saltLength);
    hasher.update(indexBytes, sizeof(indexBytes));
    hasher.finish(u);
    hasher = outerPad;
    hasher.update(u, sizeof(u));
    hasher.finish(u);

    UINT8 block[DIGEST_SIZE];
    memcpy(block, u, sizeof(block));
    for (UINT32 i = 1; i < iterations; i++) {
      // Uj = HMAC(password, Uj-1), reusing the precomputed pad states.
      hasher = innerPad;
      hasher.update(u, sizeof(u));
      hasher.finish(u);
      hasher = outerPad;
      hasher.update(u, sizeof(u));
      hasher.finish(u);
      for (size_t j = 0; j < sizeof(block); j++) {
        block[j] ^= u[j];
      }
    }

    size_t chunk = outputLength < sizeof(block) ? outputLength : sizeof(block);
    memcpy(output, block, chunk);
    output += chunk;
    outputLength -= chunk;

    memset(u, 0, sizeof(u));
    memset(block, 0, sizeof(block));
  }
}
