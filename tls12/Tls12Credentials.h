// Copyright (C) 2026 SecureVNC contributors.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef __TLS12CREDENTIALS_H__
#define __TLS12CREDENTIALS_H__

#include <windows.h>
#include <wincrypt.h>
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <security.h>

//
// The only code in SecureVNC that turns TLS 1.2 on. Everything else asks
// SChannel for TLS 1.3 alone.
//
// The SecureVNC server does not contain it: it lives in SecureVNCTls12.dll
// (tls12.vcxproj), which the installer puts on Windows without TLS 1.3 only
// (Windows 10, Windows Server 2019 and older), and which the server loads
// only there (tvnserver-app/Tls12Library). The viewer compiles this file in,
// so that it can still reach servers on older Windows.
//
// Acquires an SChannel credentials handle for direction (SECPKG_CRED_INBOUND
// or SECPKG_CRED_OUTBOUND) with cert (may be NULL) and the SCH_* flags
// given. tls13Windows tells whether this Windows has TLS 1.3: if so, the
// handle allows TLS 1.3 and TLS 1.2, otherwise TLS 1.2 only.
//
SECURITY_STATUS WINAPI acquireTls12Credentials(unsigned long direction, PCCERT_CONTEXT cert,
                                               DWORD flags, BOOL tls13Windows,
                                               PCredHandle cred, PTimeStamp expiry);

#endif // __TLS12CREDENTIALS_H__
