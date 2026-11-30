// Copyright (C) 2010,2011,2012 GlavSoft LLC.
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

#include "DataReset.h"

#include <shlwapi.h>
#include <string>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shlwapi.lib")

struct ResetOption
{
  const TCHAR *name;
  unsigned int what;
};

static const ResetOption OPTIONS[] = {
  { _T("reset-settings"), DataReset::SETTINGS },
  { _T("reset-certificates"), DataReset::CERTIFICATES },
  { _T("reset-knownhosts"), DataReset::KNOWN_HOSTS },
  { _T("reset-known-hosts"), DataReset::KNOWN_HOSTS },
  { _T("reset-logs"), DataReset::LOGS },
  { _T("reset-recordings"), DataReset::RECORDINGS },
  { _T("reset-all"), DataReset::ALL }
};

static void splitCommandLine(const TCHAR *cmdLine, std::vector<StringStorage> *tokens)
{
  StringStorage current;
  bool quoted = false;
  bool hasToken = false;
  for (const TCHAR *p = cmdLine; ; p++) {
    TCHAR c = *p;
    if (c == 0 || (!quoted && (c == _T(' ') || c == _T('\t')))) {
      if (hasToken) {
        tokens->push_back(current);
        current.setString(_T(""));
        hasToken = false;
      }
      if (c == 0) {
        break;
      }
    } else if (c == _T('"')) {
      quoted = !quoted;
      hasToken = true;
    } else {
      current.appendChar(c);
      hasToken = true;
    }
  }
}

bool DataReset::parseCommandLine(const TCHAR *cmdLine, unsigned int allowed,
                                 unsigned int *what, bool *silent, StringStorage *error)
{
  *what = 0;
  *silent = false;
  error->setString(_T(""));
  std::vector<StringStorage> tokens;
  splitCommandLine(cmdLine != 0 ? cmdLine : _T(""), &tokens);

  bool anyReset = false;
  StringStorage unknown;
  for (size_t i = 0; i < tokens.size(); i++) {
    const TCHAR *text = tokens[i].getString();
    // "-name" or "--name".
    const TCHAR *name = text;
    if (*name == _T('-') || *name == _T('/')) {
      name++;
      if (*name == _T('-')) {
        name++;
      }
    } else {
      name = 0;
    }
    bool matched = false;
    for (size_t k = 0; name != 0 && k < sizeof(OPTIONS) / sizeof(OPTIONS[0]); k++) {
      if (_tcsicmp(name, OPTIONS[k].name) == 0) {
        matched = true;
        anyReset = true;
        if (OPTIONS[k].what == ALL) {
          *what |= allowed;
        } else if ((OPTIONS[k].what & allowed) == 0) {
          error->format(_T("%s does not apply to this program."), text);
        } else {
          *what |= OPTIONS[k].what;
        }
      }
    }
    if (!matched && name != 0 && _tcsicmp(name, _T("silent")) == 0) {
      *silent = true;
      matched = true;
    }
    if (!matched && unknown.isEmpty()) {
      unknown = tokens[i];
    }
  }
  if (!anyReset) {
    return false;
  }
  if (error->isEmpty() && !unknown.isEmpty()) {
    error->format(_T("%s cannot be used together with the reset options."),
                  unknown.getString());
  }
  return true;
}

void DataReset::describeOptions(unsigned int allowed, StringStorage *out)
{
  out->setString(_T(""));
  const ResetOption shown[] = {
    { _T("-reset-settings"), SETTINGS },
    { _T("-reset-certificates"), CERTIFICATES },
    { _T("-reset-knownhosts"), KNOWN_HOSTS },
    { _T("-reset-logs"), LOGS },
    { _T("-reset-recordings"), RECORDINGS }
  };
  for (size_t i = 0; i < sizeof(shown) / sizeof(shown[0]); i++) {
    if (shown[i].what & allowed) {
      out->appendString(shown[i].name);
      out->appendString(_T(", "));
    }
  }
  out->appendString(_T("-reset-all (all of them); add -silent for no message"));
}

DataReset::DataReset()
: m_failures(0)
{
}

bool DataReset::isAdministrator()
{
  SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
  PSID administrators = NULL;
  if (!AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &administrators)) {
    return false;
  }
  // A filtered (not elevated) administrator token has the group for deny
  // only, which CheckTokenMembership does not count.
  BOOL member = FALSE;
  if (!CheckTokenMembership(NULL, administrators, &member)) {
    member = FALSE;
  }
  FreeSid(administrators);
  return member != FALSE;
}

static const TCHAR *rootName(HKEY root)
{
  return root == HKEY_LOCAL_MACHINE ? _T("HKLM") : _T("HKCU");
}

static void formatError(DWORD error, StringStorage *out)
{
  TCHAR *text = NULL;
  FormatMessage(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                FORMAT_MESSAGE_IGNORE_INSERTS, NULL, error, 0, (LPTSTR)&text, 0, NULL);
  if (text != NULL) {
    // Without the trailing line break.
    size_t length = _tcslen(text);
    while (length > 0 && (text[length - 1] == _T('\n') || text[length - 1] == _T('\r') ||
                          text[length - 1] == _T('.'))) {
      text[--length] = 0;
    }
    out->format(_T("%s (error %u)"), text, (unsigned int)error);
    LocalFree(text);
  } else {
    out->format(_T("error %u"), (unsigned int)error);
  }
}

void DataReset::deleteRegistryTree(HKEY root, const TCHAR *path, const TCHAR *label)
{
  StringStorage where;
  where.format(_T("%s (%s\\%s)"), label, rootName(root), path);
  // The key with everything in it.
  LONG result = SHDeleteKey(root, path);
  if (result == ERROR_SUCCESS) {
    reportDeleted(where.getString(), -1);
  } else if (result == ERROR_FILE_NOT_FOUND) {
    reportNothing(where.getString());
  } else {
    StringStorage reason;
    formatError(result, &reason);
    reportFailed(where.getString(), reason.getString());
  }
}

void DataReset::clearRegistryKeyExcept(HKEY root, const TCHAR *path, const TCHAR *keep,
                                       const TCHAR *label)
{
  StringStorage where;
  where.format(_T("%s (%s\\%s)"), label, rootName(root), path);
  HKEY key = NULL;
  LONG result = RegOpenKeyEx(root, path, 0, KEY_READ | KEY_WRITE, &key);
  if (result == ERROR_FILE_NOT_FOUND) {
    reportNothing(where.getString());
    return;
  }
  if (result != ERROR_SUCCESS) {
    StringStorage reason;
    formatError(result, &reason);
    reportFailed(where.getString(), reason.getString());
    return;
  }
  std::vector<StringStorage> values;
  std::vector<StringStorage> subkeys;
  TCHAR name[256];
  for (DWORD i = 0; ; i++) {
    DWORD length = sizeof(name) / sizeof(TCHAR);
    if (RegEnumValue(key, i, name, &length, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) {
      break;
    }
    values.push_back(StringStorage(name));
  }
  for (DWORD i = 0; ; i++) {
    DWORD length = sizeof(name) / sizeof(TCHAR);
    if (RegEnumKeyEx(key, i, name, &length, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) {
      break;
    }
    if (_tcsicmp(name, keep) != 0) {
      subkeys.push_back(StringStorage(name));
    }
  }
  LONG failure = ERROR_SUCCESS;
  for (size_t i = 0; i < values.size(); i++) {
    LONG r = RegDeleteValue(key, values[i].getString());
    if (r != ERROR_SUCCESS) {
      failure = r;
    }
  }
  for (size_t i = 0; i < subkeys.size(); i++) {
    LONG r = SHDeleteKey(key, subkeys[i].getString());
    if (r != ERROR_SUCCESS) {
      failure = r;
    }
  }
  RegCloseKey(key);
  if (failure != ERROR_SUCCESS) {
    StringStorage reason;
    formatError(failure, &reason);
    reportFailed(where.getString(), reason.getString());
  } else if (values.empty() && subkeys.empty()) {
    reportNothing(where.getString());
  } else {
    reportDeleted(where.getString(), -1);
  }
}

void DataReset::deleteRegistryKeyIfEmpty(HKEY root, const TCHAR *path)
{
  // RegDeleteKey fails while the key has subkeys; check for values too.
  HKEY key = NULL;
  if (RegOpenKeyEx(root, path, 0, KEY_READ, &key) != ERROR_SUCCESS) {
    return;
  }
  DWORD subkeys = 1;
  DWORD values = 1;
  LONG result = RegQueryInfoKey(key, NULL, NULL, NULL, &subkeys, NULL, NULL, &values,
                                NULL, NULL, NULL, NULL);
  RegCloseKey(key);
  if (result == ERROR_SUCCESS && subkeys == 0 && values == 0) {
    RegDeleteKey(root, path);
  }
}

bool DataReset::migrateLegacyKey(HKEY root, const TCHAR *path, const TCHAR *legacyPath,
                                 SECURITY_ATTRIBUTES *sa)
{
  HKEY key = NULL;
  if (RegOpenKeyEx(root, path, 0, KEY_READ, &key) == ERROR_SUCCESS) {
    RegCloseKey(key);
    return false;
  }
  if (RegOpenKeyEx(root, legacyPath, 0, KEY_READ, &key) != ERROR_SUCCESS) {
    return false;
  }
  RegCloseKey(key);
  if (RegCreateKeyEx(root, path, 0, NULL, 0, KEY_ALL_ACCESS, sa, &key, NULL) != ERROR_SUCCESS) {
    return false;
  }
  LONG result = SHCopyKey(root, legacyPath, key, 0);
  RegCloseKey(key);
  return result == ERROR_SUCCESS;
}

bool DataReset::readRegistryString(HKEY root, const TCHAR *path, const TCHAR *name,
                                   StringStorage *value)
{
  TCHAR buffer[MAX_PATH * 2];
  DWORD size = sizeof(buffer) - sizeof(TCHAR);
  DWORD type = 0;
  HKEY key = NULL;
  if (RegOpenKeyEx(root, path, 0, KEY_READ, &key) != ERROR_SUCCESS) {
    return false;
  }
  LONG result = RegQueryValueEx(key, name, NULL, &type, (LPBYTE)buffer, &size);
  RegCloseKey(key);
  if (result != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
    return false;
  }
  buffer[size / sizeof(TCHAR)] = 0;
  value->setString(buffer);
  return true;
}

void DataReset::deleteFiles(const TCHAR *folder, const TCHAR *pattern, bool removeEmptyFolder,
                            const TCHAR *label)
{
  StringStorage where;
  where.format(_T("%s (%s\\%s)"), label, folder, pattern);
  int deleted = 0;
  DWORD failure = ERROR_SUCCESS;
  StringStorage failedName;
  // Several patterns may be given, separated by ";".
  std::vector<StringStorage> patterns;
  StringStorage current;
  for (const TCHAR *p = pattern; ; p++) {
    if (*p == 0 || *p == _T(';')) {
      if (!current.isEmpty()) {
        patterns.push_back(current);
      }
      current.setString(_T(""));
      if (*p == 0) {
        break;
      }
    } else {
      current.appendChar(*p);
    }
  }
  for (size_t k = 0; k < patterns.size(); k++) {
    StringStorage search;
    search.format(_T("%s\\%s"), folder, patterns[k].getString());
    WIN32_FIND_DATA found;
    HANDLE find = FindFirstFile(search.getString(), &found);
    if (find == INVALID_HANDLE_VALUE) {
      if (GetLastError() == ERROR_ACCESS_DENIED) {
        failure = ERROR_ACCESS_DENIED;
      }
      continue;
    }
    do {
      if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        continue;
      }
      StringStorage path;
      path.format(_T("%s\\%s"), folder, found.cFileName);
      if (DeleteFile(path.getString())) {
        deleted++;
      } else {
        failure = GetLastError();
        failedName.setString(found.cFileName);
      }
    } while (FindNextFile(find, &found));
    FindClose(find);
  }
  if (removeEmptyFolder) {
    RemoveDirectory(folder);
  }
  if (failure != ERROR_SUCCESS) {
    StringStorage reason;
    formatError(failure, &reason);
    if (failure == ERROR_SHARING_VIOLATION) {
      reason.appendString(_T("; stop the SecureVNC program using it and try again"));
    }
    if (!failedName.isEmpty()) {
      StringStorage withName;
      withName.format(_T("%s: %s"), failedName.getString(), reason.getString());
      reason = withName;
    }
    reportFailed(where.getString(), reason.getString());
  } else if (deleted == 0) {
    reportNothing(where.getString());
  } else {
    reportDeleted(where.getString(), deleted);
  }
}

static bool isDayFolderName(const TCHAR *name)
{
  if (_tcslen(name) != 8) {
    return false;
  }
  for (int i = 0; i < 8; i++) {
    if (name[i] < _T('0') || name[i] > _T('9')) {
      return false;
    }
  }
  return true;
}

void DataReset::deleteRecordings(const TCHAR *root, bool removeEmptyRoot, const TCHAR *label)
{
  StringStorage where;
  where.format(_T("%s (%s)"), label, root);
  if (GetFileAttributes(root) == INVALID_FILE_ATTRIBUTES) {
    if (GetLastError() == ERROR_ACCESS_DENIED) {
      reportFailed(where.getString(), _T("access denied"));
    } else {
      reportNothing(where.getString());
    }
    return;
  }
  StringStorage search;
  search.format(_T("%s\\*"), root);
  WIN32_FIND_DATA day;
  HANDLE dayFind = FindFirstFile(search.getString(), &day);
  if (dayFind == INVALID_HANDLE_VALUE) {
    DWORD error = GetLastError();
    if (error == ERROR_ACCESS_DENIED) {
      StringStorage reason;
      formatError(error, &reason);
      reportFailed(where.getString(), reason.getString());
    } else {
      reportNothing(where.getString());
    }
    return;
  }
  int deleted = 0;
  DWORD failure = ERROR_SUCCESS;
  do {
    if (!(day.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !isDayFolderName(day.cFileName)) {
      continue;
    }
    StringStorage dayPath;
    dayPath.format(_T("%s\\%s"), root, day.cFileName);
    const TCHAR *patterns[] = { _T("_*.png"), _T("_*.txt") };
    for (size_t k = 0; k < 2; k++) {
      StringStorage fileSearch;
      fileSearch.format(_T("%s\\%s%s"), dayPath.getString(), day.cFileName, patterns[k]);
      WIN32_FIND_DATA file;
      HANDLE fileFind = FindFirstFile(fileSearch.getString(), &file);
      if (fileFind == INVALID_HANDLE_VALUE) {
        continue;
      }
      do {
        if (file.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
          continue;
        }
        StringStorage filePath;
        filePath.format(_T("%s\\%s"), dayPath.getString(), file.cFileName);
        if (DeleteFile(filePath.getString())) {
          deleted++;
        } else {
          failure = GetLastError();
        }
      } while (FindNextFile(fileFind, &file));
      FindClose(fileFind);
    }
    // Fails, and keeps the folder, if anything else is in it.
    RemoveDirectory(dayPath.getString());
  } while (FindNextFile(dayFind, &day));
  FindClose(dayFind);
  if (removeEmptyRoot) {
    RemoveDirectory(root);
  }
  if (failure != ERROR_SUCCESS) {
    StringStorage reason;
    formatError(failure, &reason);
    reportFailed(where.getString(), reason.getString());
  } else if (deleted == 0) {
    reportNothing(where.getString());
  } else {
    reportDeleted(where.getString(), deleted);
  }
}

void DataReset::addLine(const TCHAR *line)
{
  m_report.appendString(line);
  m_report.appendString(_T("\r\n"));
}

void DataReset::reportDeleted(const TCHAR *label, int count)
{
  StringStorage line;
  if (count < 0) {
    line.format(_T("Deleted: %s"), label);
  } else {
    line.format(_T("Deleted: %s, %d file%s"), label, count, count == 1 ? _T("") : _T("s"));
  }
  addLine(line.getString());
}

void DataReset::reportNothing(const TCHAR *label)
{
  StringStorage line;
  line.format(_T("Nothing to delete: %s"), label);
  addLine(line.getString());
}

void DataReset::reportFailed(const TCHAR *label, const TCHAR *reason)
{
  StringStorage line;
  line.format(_T("FAILED: %s: %s"), label, reason);
  addLine(line.getString());
  m_failures++;
}

void DataReset::reportSkipped(const TCHAR *label, const TCHAR *reason)
{
  StringStorage line;
  line.format(_T("Skipped: %s: %s"), label, reason);
  addLine(line.getString());
}

void DataReset::reportNote(const TCHAR *text)
{
  addLine(text);
}

int DataReset::finish(const TCHAR *caption, bool silent)
{
  if (!silent) {
    MessageBox(NULL, m_report.getString(), caption,
               MB_OK | MB_SETFOREGROUND | (hasFailures() ? MB_ICONWARNING : MB_ICONINFORMATION));
  }
  return hasFailures() ? EXIT_FAILED : EXIT_OK;
}
