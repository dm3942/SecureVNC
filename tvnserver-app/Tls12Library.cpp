// Copyright (C) 2026 SecureVNC contributors.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "Tls12Library.h"
#include "network/TlsChannel.h"
#include "win-system/Environment.h"
#include "util/winhdr.h"

const TCHAR Tls12Library::FILE_NAME[] = _T("SecureVNCTls12.dll");

// The interface version the DLL must report (tls12/Tls12Dll.cpp).
static const DWORD INTERFACE_VERSION = 1;

static bool s_loaded = false;

typedef DWORD (WINAPI *InterfaceVersionFn)();

void Tls12Library::load(LogWriter *log)
{
  if (s_loaded) {
    return;
  }
  StringStorage path;
  TCHAR modulePath[MAX_PATH];
  DWORD length = GetModuleFileName(NULL, modulePath, MAX_PATH);
  if (length != 0 && length < MAX_PATH) {
    TCHAR *slash = _tcsrchr(modulePath, _T('\\'));
    if (slash != NULL) {
      *(slash + 1) = _T('\0');
      path.format(_T("%s%s"), modulePath, FILE_NAME);
    }
  }
  bool present = !path.isEmpty() && GetFileAttributes(path.getString()) != INVALID_FILE_ATTRIBUTES;

  if (Environment::isTls13Supported()) {
    // Hardening: no TLS 1.2 code in a server that can use TLS 1.3.
    if (present) {
      log->warning(_T("%s is not loaded: this version of Windows supports TLS 1.3, so the server ")
                   _T("uses TLS 1.3 only. The file is not needed here and can be deleted (%s)"),
                   FILE_NAME, path.getString());
    } else {
      log->info(_T("TLS 1.3 only: this version of Windows supports it, and TLS 1.2 is not available"));
    }
    return;
  }

  if (!present) {
    log->error(_T("This version of Windows (build %u) has no TLS 1.3, and the TLS 1.2 support ")
               _T("(%s) is not installed: viewers, web access and the Share Proxy cannot connect. ")
               _T("Repair or reinstall SecureVNC."),
               (unsigned int)Environment::getWindowsBuild(), FILE_NAME);
    return;
  }
  // The full path, so that no other folder is searched.
  HMODULE module = LoadLibraryEx(path.getString(), NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
  if (module == NULL) {
    log->error(_T("Cannot load %s (error %u): TLS 1.2 is not available, so viewers, web access ")
               _T("and the Share Proxy cannot connect"), path.getString(), (unsigned int)GetLastError());
    return;
  }
  InterfaceVersionFn version = (InterfaceVersionFn)GetProcAddress(module, "SecureVncTls12InterfaceVersion");
  TlsChannel::Tls12Provider provider =
    (TlsChannel::Tls12Provider)GetProcAddress(module, "SecureVncAcquireTls12Credentials");
  if (version == NULL || provider == NULL || version() != INTERFACE_VERSION) {
    log->error(_T("%s is not the one this server needs (another SecureVNC version?): TLS 1.2 ")
               _T("is not available. Repair or reinstall SecureVNC."), path.getString());
    FreeLibrary(module);
    return;
  }
  TlsChannel::setTls12Provider(provider);
  s_loaded = true;
  log->message(_T("TLS 1.2 support loaded from %s: this version of Windows (build %u) has no TLS 1.3"),
               path.getString(), (unsigned int)Environment::getWindowsBuild());
}

bool Tls12Library::isLoaded()
{
  return s_loaded;
}
