// Copyright (C) 2026 SecureVNC contributors.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef __TLS12LIBRARY_H__
#define __TLS12LIBRARY_H__

#include "log-writer/LogWriter.h"

//
// Loads SecureVNCTls12.dll, the server's only TLS 1.2 code, and hands it to
// TlsChannel. Only on Windows without TLS 1.3 (Windows 10, Windows Server
// 2019 and older), and only from the folder SecureVNC.exe is in: on Windows
// with TLS 1.3 the DLL is never loaded, even if it is there, so the server
// uses TLS 1.3 alone.
//
class Tls12Library
{
public:
  // Once per process, before any TLS connection. Logs what it did.
  static void load(LogWriter *log);

  // True when the DLL was loaded: TLS 1.2 is available to this process.
  static bool isLoaded();

  // The DLL's file name.
  static const TCHAR FILE_NAME[];
};

#endif // __TLS12LIBRARY_H__
