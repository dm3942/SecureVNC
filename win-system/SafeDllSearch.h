// Copyright (C) 2026 SecureVNC Project.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//-------------------------------------------------------------------------
//
// Safe loading of Windows' own DLLs (CWE-427).
//
// LoadLibrary("name.dll") searches the program's folder first. A viewer run
// from Downloads could then load a planted DLL of that name. These helpers
// load system DLLs from the system folder only, and limit the search for any
// later LoadLibrary call that names no folder.

#ifndef __SAFEDLLSEARCH_H__
#define __SAFEDLLSEARCH_H__

#include <windows.h>
#include <tchar.h>
#include <string>

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

namespace SafeDllSearch
{
  // Call first thing in WinMain. Removes the current folder from the DLL
  // search, and (Windows 8 and later, or Windows 7 with KB2533623) limits
  // LoadLibrary calls without a folder to the system folder. SecureVNC loads
  // its own DLLs by full path, which this does not affect.
  inline void restrict()
  {
    // Both looked up at run time: the project's headers target older Windows.
    typedef BOOL (WINAPI *SetDllDirectoryWFn)(LPCWSTR);
    typedef BOOL (WINAPI *SetDefaultDllDirectoriesFn)(DWORD);
    HMODULE kernel = GetModuleHandle(_T("kernel32.dll"));
    if (kernel != 0) {
      SetDllDirectoryWFn setDllDirectory = (SetDllDirectoryWFn)
        GetProcAddress(kernel, "SetDllDirectoryW");
      if (setDllDirectory != 0) {
        setDllDirectory(L"");
      }
      SetDefaultDllDirectoriesFn setDefault = (SetDefaultDllDirectoriesFn)
        GetProcAddress(kernel, "SetDefaultDllDirectories");
      if (setDefault != 0) {
        setDefault(LOAD_LIBRARY_SEARCH_SYSTEM32);
      }
    }
  }

  // Loads a DLL by name from the system folder only. A name with a folder in
  // it is loaded from exactly that path.
  inline HMODULE loadSystemLibrary(const TCHAR *name)
  {
    if (_tcschr(name, _T('\\')) != 0 || _tcschr(name, _T('/')) != 0) {
      return LoadLibraryEx(name, 0, LOAD_WITH_ALTERED_SEARCH_PATH);
    }
    TCHAR folder[MAX_PATH];
    UINT length = GetSystemDirectory(folder, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
      return 0;
    }
    std::basic_string<TCHAR> path(folder, length);
    path += _T('\\');
    path += name;
    return LoadLibraryEx(path.c_str(), 0, LOAD_WITH_ALTERED_SEARCH_PATH);
  }
}

#endif // __SAFEDLLSEARCH_H__
