// Copyright (C) 2026 SecureVNC Project.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//-------------------------------------------------------------------------
//
// Unpredictable names for private pipes and shared memory. The old names came
// from srand(time(0)), so another local program could guess them and create
// the object first (CWE-330/CWE-338).

#ifndef __RANDOMNAME_H__
#define __RANDOMNAME_H__

#include <windows.h>
#include <bcrypt.h>
#include "util/StringStorage.h"
#include "util/Exception.h"

#pragma comment(lib, "bcrypt.lib")

namespace RandomName
{
  // Appends 32 lower-case hex characters (128 random bits) from the system's
  // random number generator.
  inline void append(StringStorage *name)
  {
    unsigned char bytes[16];
    if (BCryptGenRandom(0, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
      throw Exception(_T("Cannot generate a random name"));
    }
    static const TCHAR hex[] = _T("0123456789abcdef");
    for (size_t i = 0; i < sizeof(bytes); i++) {
      name->appendChar(hex[bytes[i] >> 4]);
      name->appendChar(hex[bytes[i] & 0x0f]);
    }
    SecureZeroMemory(bytes, sizeof(bytes));
  }
}

#endif // __RANDOMNAME_H__
