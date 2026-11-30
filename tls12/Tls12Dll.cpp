// Copyright (C) 2026 SecureVNC contributors.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

//
// SecureVNCTls12.dll: TLS 1.2 for the SecureVNC server on Windows without
// TLS 1.3. The exports are listed in tls12.def.
//

#include "Tls12Credentials.h"

// The version of this interface; the server refuses a DLL with another one.
#define SECUREVNC_TLS12_INTERFACE_VERSION 1

extern "C" DWORD WINAPI SecureVncTls12InterfaceVersion()
{
  return SECUREVNC_TLS12_INTERFACE_VERSION;
}

extern "C" SECURITY_STATUS WINAPI SecureVncAcquireTls12Credentials(
  unsigned long direction, PCCERT_CONTEXT cert, DWORD flags, BOOL tls13Windows,
  PCredHandle cred, PTimeStamp expiry)
{
  return acquireTls12Credentials(direction, cert, flags, tls13Windows, cred, expiry);
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID)
{
  if (reason == DLL_PROCESS_ATTACH) {
    DisableThreadLibraryCalls(instance);
  }
  return TRUE;
}
