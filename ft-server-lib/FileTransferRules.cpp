// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "FileTransferRules.h"
#include "ft-common/FileTransferException.h"
#include "server-config-lib/Configurator.h"
#include "win-system/Environment.h"
#include "util/PasswordRecord.h"
#include "util/MiniJson.h"
#include "thread/AutoLock.h"
#include "thread/LocalMutex.h"
#include <wincrypt.h>
#ifndef CALG_SHA_256
#define CALG_SHA_256 (ALG_CLASS_HASH | ALG_TYPE_ANY | 12)
#endif
#ifndef PROV_RSA_AES
#define PROV_RSA_AES 24
#endif
#include <sddl.h>
#include <shlobj.h>
#include <algorithm>
#include <string>
#include <vector>
#include <map>

namespace {

const TCHAR *const ALWAYS_BLOCKED[] = {
  _T(".exe"), _T(".dll"), _T(".msi"), _T(".msp"), _T(".bat"), _T(".cmd"), _T(".com"), _T(".ps1"),
  _T(".psm1"), _T(".vbs"), _T(".vbe"), _T(".js"), _T(".jse"), _T(".wsf"), _T(".wsh"), _T(".hta"),
  _T(".scr"), _T(".lnk"), _T(".reg"), _T(".cpl"), _T(".pif"), _T(".jar"), _T(".sys"), _T(".drv"), _T(".ocx"),
};

const TCHAR *const RESERVED[] = {
  _T("CON"), _T("PRN"), _T("AUX"), _T("NUL"), _T("COM1"), _T("COM2"), _T("COM3"), _T("COM4"), _T("COM5"),
  _T("COM6"), _T("COM7"), _T("COM8"), _T("COM9"), _T("LPT1"), _T("LPT2"), _T("LPT3"), _T("LPT4"),
  _T("LPT5"), _T("LPT6"), _T("LPT7"), _T("LPT8"), _T("LPT9"),
};

std::wstring lower(const std::wstring &s)
{
  std::wstring out(s);
  for (size_t i = 0; i < out.size(); i++) out[i] = (wchar_t)towlower(out[i]);
  return out;
}

std::string toUtf8(const std::wstring &text)
{
  if (text.empty()) return std::string();
  int size = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), 0, 0, 0, 0);
  std::string out(size, '\0');
  WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), &out[0], size, 0, 0);
  return out;
}

std::wstring fromUtf8(const std::string &text)
{
  if (text.empty()) return std::wstring();
  int size = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), (int)text.size(), 0, 0);
  std::wstring out(size, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, text.c_str(), (int)text.size(), &out[0], size);
  return out;
}

std::vector<std::wstring> allowedExtensions()
{
  ServerConfig::ShareProxySettings sp;
  Configurator::getInstance()->getServerConfig()->getShareProxySettings(&sp);
  std::vector<std::wstring> out;
  std::wstring all = lower(sp.allowedExtensions.getString());
  std::wstring cur;
  for (size_t i = 0; i <= all.size(); i++) {
    wchar_t c = i < all.size() ? all[i] : L' ';
    if (c == L' ' || c == L',' || c == L';' || c == L'\t') {
      if (!cur.empty()) {
        out.push_back(cur[0] == L'.' ? cur : L"." + cur);
        cur.clear();
      }
    } else {
      cur += c;
    }
  }
  return out;
}

// Signatures from filesignatures.json: extension -> list of (offset, pattern; -1 = any byte).
struct Signature { long offset; std::vector<int> pattern; };
struct SignatureSet {
  bool loaded;
  std::map<std::wstring, std::vector<Signature> > byExtension;
  std::vector<std::wstring> textTypes;
  StringStorage source;
  SignatureSet() : loaded(false) {}
};
LocalMutex g_signatureMutex;
SignatureSet g_signatures;

bool loadSignatureFile(const TCHAR *path, SignatureSet *set)
{
  HANDLE h = CreateFile(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
  if (h == INVALID_HANDLE_VALUE) return false;
  LARGE_INTEGER size;
  std::string text;
  if (GetFileSizeEx(h, &size) && size.QuadPart > 0 && size.QuadPart < 16 * 1024 * 1024) {
    text.resize((size_t)size.QuadPart);
    DWORD read = 0;
    if (!ReadFile(h, &text[0], (DWORD)text.size(), &read, 0) || read != text.size()) text.clear();
  }
  CloseHandle(h);
  if (text.size() >= 3 && (unsigned char)text[0] == 0xEF) text.erase(0, 3);
  try {
    JsonValue root = JsonValue::parse(text);
    if (root["schemaVersion"].number() != 1) return false;
    SignatureSet loaded;
    const std::vector<JsonValue> &sigs = root["signatures"].items();
    for (size_t i = 0; i < sigs.size(); i++) {
      Signature s;
      s.offset = (long)sigs[i]["offset"].number();
      std::string hex = sigs[i]["hex"].str();
      for (size_t p = 0; p + 1 < hex.size() + 1; ) {
        while (p < hex.size() && hex[p] == ' ') p++;
        if (p >= hex.size()) break;
        std::string token = hex.substr(p, 2);
        s.pattern.push_back(token == "??" ? -1 : (int)strtol(token.c_str(), 0, 16));
        p += 2;
      }
      if (s.pattern.empty() || s.offset < 0) continue;
      const std::vector<JsonValue> &exts = sigs[i]["extensions"].items();
      for (size_t e = 0; e < exts.size(); e++) {
        loaded.byExtension[lower(fromUtf8(exts[e].str()))].push_back(s);
      }
    }
    const std::vector<JsonValue> &texts = root["textTypes"].items();
    for (size_t t = 0; t < texts.size(); t++) loaded.textTypes.push_back(lower(fromUtf8(texts[t].str())));
    if (loaded.byExtension.empty()) return false;
    loaded.loaded = true;
    loaded.source.setString(path);
    *set = loaded;
    return true;
  } catch (std::exception &) {
    return false;
  }
}

// filesignatures.json is a static resource: only the copy installed beside the exe is
// used (it changes with a new release); a copy anywhere else is ignored.
void ensureSignatures()
{
  AutoLock l(&g_signatureMutex);
  if (g_signatures.loaded) return;
  StringStorage folder;
  if (Environment::getCurrentModuleFolderPath(&folder)) {
    StringStorage path;
    path.format(_T("%s\\filesignatures.json"), folder.getString());
    loadSignatureFile(path.getString(), &g_signatures);
  }
}

bool sha256File(const TCHAR *file, StringStorage *hex)
{
  HCRYPTPROV prov = 0;
  HCRYPTHASH hash = 0;
  bool ok = false;
  HANDLE h = CreateFile(file, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, 0);
  if (h == INVALID_HANDLE_VALUE) return false;
  if (CryptAcquireContext(&prov, 0, 0, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
      CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) {
    std::vector<BYTE> buffer(64 * 1024);
    DWORD read = 0;
    ok = true;
    while (ReadFile(h, &buffer[0], (DWORD)buffer.size(), &read, 0) && read > 0) {
      if (!CryptHashData(hash, &buffer[0], read, 0)) { ok = false; break; }
    }
    BYTE digest[32];
    DWORD len = sizeof(digest);
    if (ok && CryptGetHashParam(hash, HP_HASHVAL, digest, &len, 0)) {
      StringStorage result;
      for (DWORD i = 0; i < len; i++) {
        StringStorage part;
        part.format(_T("%02x"), digest[i]);
        result.appendString(part.getString());
      }
      *hex = result;
    } else {
      ok = false;
    }
  }
  if (hash) CryptDestroyHash(hash);
  if (prov) CryptReleaseContext(prov, 0);
  CloseHandle(h);
  return ok;
}

void createSecureFolder(const StringStorage *path, bool service)
{
  if (CreateDirectory(path->getString(), 0) || GetLastError() == ERROR_ALREADY_EXISTS) {
    if (service) {
      // SYSTEM and Administrators only, not inherited from the parent.
      PSECURITY_DESCRIPTOR sd = 0;
      if (ConvertStringSecurityDescriptorToSecurityDescriptor(
            _T("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"), SDDL_REVISION_1, &sd, 0)) {
        SetFileSecurity(path->getString(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
        LocalFree(sd);
      }
    }
  }
}

std::string jsonEscape(const std::wstring &s) { return JsonValue::quote(toUtf8(s)); }

} // namespace

// ---------------------------------------------------------------------------

bool FileTransferRules::checkName(const TCHAR *path, StringStorage *reason, StringStorage *extension)
{
  std::wstring full(path);
  for (size_t i = 0; i < full.size(); i++) if (full[i] == L'\\') full[i] = L'/';
  std::wstring name = full.substr(full.rfind(L'/') == std::wstring::npos ? 0 : full.rfind(L'/') + 1);
  extension->setString(_T(""));
  if (name.empty()) { reason->setString(_T("No file name.")); return false; }
  wchar_t last = name[name.size() - 1];
  if (last == L'.' || last == L' ') {
    reason->setString(_T("File names may not end with a dot or a space."));
    return false;
  }
  if (name.find(L':') != std::wstring::npos) {
    reason->setString(_T("File names may not contain ':' (alternate data streams)."));
    return false;
  }
  std::wstring stem = name.substr(0, name.find(L'.'));
  for (size_t i = 0; i < stem.size(); i++) stem[i] = (wchar_t)towupper(stem[i]);
  for (size_t i = 0; i < sizeof(RESERVED) / sizeof(RESERVED[0]); i++) {
    if (stem == RESERVED[i]) { reason->setString(_T("Reserved device names can't be transferred.")); return false; }
  }
  size_t dot = name.rfind(L'.');
  if (dot == std::wstring::npos || dot == 0) {
    reason->setString(_T("Files without an extension can't be transferred."));
    return false;
  }
  std::wstring ext = lower(name.substr(dot));
  extension->setString(ext.c_str());
  for (size_t i = 0; i < sizeof(ALWAYS_BLOCKED) / sizeof(ALWAYS_BLOCKED[0]); i++) {
    if (ext == ALWAYS_BLOCKED[i]) {
      reason->format(_T("%s files are always blocked."), ext.c_str());
      return false;
    }
  }
  std::vector<std::wstring> allowed = allowedExtensions();
  if (std::find(allowed.begin(), allowed.end(), ext) == allowed.end()) {
    reason->format(_T("%s files are not on this server's allowed list."), ext.c_str());
    return false;
  }
  return true;
}

void FileTransferRules::folder(const TCHAR *name, StringStorage *path)
{
  bool service = Configurator::getInstance()->getServiceFlag();
  WCHAR base[MAX_PATH];
  if (FAILED(SHGetFolderPathW(0, service ? CSIDL_COMMON_APPDATA : CSIDL_LOCAL_APPDATA, 0, 0, base))) {
    throw FileTransferException(_T("Cannot find the data folder"));
  }
  StringStorage root;
  root.format(_T("%s\\SecureVNC"), base);
  CreateDirectory(root.getString(), 0);
  path->format(_T("%s\\%s"), root.getString(), name);
  createSecureFolder(path, service);
}

void FileTransferRules::stagingFolder(StringStorage *path)
{
  // The service stages in its own folder (SYSTEM and Administrators only).
  // Application mode stages under the user's temp folder: Defender's command-
  // line scanner, run without elevation, cannot scan files under AppData\Local.
  if (Configurator::getInstance()->getServiceFlag()) {
    folder(_T("Staging"), path);
    return;
  }
  TCHAR temp[MAX_PATH + 1];
  DWORD len = GetTempPath(MAX_PATH, temp);
  if (len == 0 || len > MAX_PATH) {
    folder(_T("Staging"), path);
    return;
  }
  StringStorage root;
  root.format(_T("%sSecureVNC"), temp);
  CreateDirectory(root.getString(), 0);
  path->format(_T("%s\\Staging"), root.getString());
  CreateDirectory(path->getString(), 0);
}

void FileTransferRules::newStagingFile(StringStorage *path)
{
  StringStorage staging;
  stagingFolder(&staging);
  UINT8 random[16];
  PasswordRecord::generateRandom(random, sizeof(random));
  StringStorage name;
  for (size_t i = 0; i < sizeof(random); i++) {
    StringStorage part;
    part.format(_T("%02x"), random[i]);
    name.appendString(part.getString());
  }
  path->format(_T("%s\\%s.part"), staging.getString(), name.getString());
}

bool FileTransferRules::contentMatches(const TCHAR *file, const TCHAR *extension, StringStorage *detail)
{
  ensureSignatures();
  AutoLock l(&g_signatureMutex);
  if (!g_signatures.loaded) {
    detail->setString(_T("no filesignatures.json; accepted on extension"));
    return true;
  }
  std::wstring ext(extension);
  HANDLE h = CreateFile(file, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
  if (h == INVALID_HANDLE_VALUE) {
    detail->setString(_T("cannot read the file"));
    return false;
  }
  bool result = false;
  if (std::find(g_signatures.textTypes.begin(), g_signatures.textTypes.end(), ext) != g_signatures.textTypes.end()) {
    std::vector<BYTE> head(8192);
    DWORD read = 0;
    ReadFile(h, &head[0], (DWORD)head.size(), &read, 0);
    head.resize(read);
    bool utf16 = read >= 2 && ((head[0] == 0xFF && head[1] == 0xFE) || (head[0] == 0xFE && head[1] == 0xFF));
    result = true;
    if (!utf16) {
      for (size_t i = 0; i < head.size(); i++) {
        BYTE c = head[i];
        if (c == 0 || (c < 0x20 && c != 9 && c != 10 && c != 12 && c != 13)) { result = false; break; }
      }
    }
    detail->setString(result ? _T("text") : _T("not readable text"));
  } else {
    std::map<std::wstring, std::vector<Signature> >::const_iterator it = g_signatures.byExtension.find(ext);
    if (it == g_signatures.byExtension.end()) {
      detail->setString(_T("no signature known; accepted on extension"));
      result = true;
    } else {
      for (size_t i = 0; i < it->second.size() && !result; i++) {
        const Signature &s = it->second[i];
        LARGE_INTEGER pos;
        pos.QuadPart = s.offset;
        std::vector<BYTE> bytes(s.pattern.size());
        DWORD read = 0;
        if (!SetFilePointerEx(h, pos, 0, FILE_BEGIN) ||
            !ReadFile(h, &bytes[0], (DWORD)bytes.size(), &read, 0) || read != bytes.size()) {
          continue;
        }
        bool match = true;
        for (size_t b = 0; b < bytes.size() && match; b++) {
          if (s.pattern[b] >= 0 && bytes[b] != s.pattern[b]) match = false;
        }
        result = match;
      }
      detail->setString(result ? _T("signature matches") : _T("the contents do not match the extension"));
    }
  }
  CloseHandle(h);
  return result;
}

int FileTransferRules::defenderScan(const TCHAR *file, StringStorage *detail)
{
  // The newest Defender platform folder, else the classic location.
  StringStorage exe;
  WCHAR programData[MAX_PATH];
  if (SUCCEEDED(SHGetFolderPathW(0, CSIDL_COMMON_APPDATA, 0, 0, programData))) {
    StringStorage pattern;
    pattern.format(_T("%s\\Microsoft\\Windows Defender\\Platform\\*"), programData);
    WIN32_FIND_DATA fd;
    HANDLE find = FindFirstFile(pattern.getString(), &fd);
    std::wstring newest;
    if (find != INVALID_HANDLE_VALUE) {
      do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && fd.cFileName[0] != L'.' &&
            std::wstring(fd.cFileName) > newest) {
          newest = fd.cFileName;
        }
      } while (FindNextFile(find, &fd));
      FindClose(find);
    }
    if (!newest.empty()) {
      exe.format(_T("%s\\Microsoft\\Windows Defender\\Platform\\%s\\MpCmdRun.exe"), programData, newest.c_str());
      if (GetFileAttributes(exe.getString()) == INVALID_FILE_ATTRIBUTES) exe.setString(_T(""));
    }
  }
  if (exe.isEmpty()) {
    WCHAR programFiles[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(0, CSIDL_PROGRAM_FILES, 0, 0, programFiles))) {
      exe.format(_T("%s\\Windows Defender\\MpCmdRun.exe"), programFiles);
    }
  }
  if (exe.isEmpty() || GetFileAttributes(exe.getString()) == INVALID_FILE_ATTRIBUTES) {
    detail->setString(_T("Defender command-line scanner not found"));
    return -1;
  }
  StringStorage command;
  command.format(_T("\"%s\" -Scan -ScanType 3 -File \"%s\""), exe.getString(), file);
  std::vector<TCHAR> mutableCommand(command.getString(), command.getString() + command.getLength() + 1);
  // MpCmdRun exits with 2 both for "threats found" and for a failed scan
  // ("CmdTool: Failed with hr = ..."), so its output decides.
  SECURITY_ATTRIBUTES sa;
  sa.nLength = sizeof(sa);
  sa.lpSecurityDescriptor = 0;
  sa.bInheritHandle = TRUE;
  HANDLE readPipe = 0, writePipe = 0;
  if (!CreatePipe(&readPipe, &writePipe, &sa, 0)) {
    detail->setString(_T("cannot start the Defender scan"));
    return -1;
  }
  SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);
  STARTUPINFO si;
  ZeroMemory(&si, sizeof(si));
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdOutput = writePipe;
  si.hStdError = writePipe;
  si.hStdInput = 0;
  PROCESS_INFORMATION pi;
  if (!CreateProcess(0, &mutableCommand[0], 0, 0, TRUE, CREATE_NO_WINDOW, 0, 0, &si, &pi)) {
    detail->format(_T("cannot start the Defender scan (error %u)"), (unsigned)GetLastError());
    CloseHandle(readPipe);
    CloseHandle(writePipe);
    return -1;
  }
  CloseHandle(writePipe);
  std::string output;
  char chunk[4096];
  DWORD got = 0;
  while (output.size() < 256 * 1024 && ReadFile(readPipe, chunk, sizeof(chunk), &got, 0) && got > 0) {
    output.append(chunk, got);
  }
  CloseHandle(readPipe);
  DWORD wait = WaitForSingleObject(pi.hProcess, 120000);
  DWORD code = 1;
  if (wait == WAIT_OBJECT_0) {
    GetExitCodeProcess(pi.hProcess, &code);
  } else {
    TerminateProcess(pi.hProcess, 1);
  }
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  bool gone = GetFileAttributes(file) == INVALID_FILE_ATTRIBUTES;
  bool failed = output.find("Failed with hr") != std::string::npos;
  if (wait != WAIT_OBJECT_0) { detail->setString(_T("timeout")); return -1; }
  if (gone || (code == 2 && !failed)) {
    detail->setString(gone ? _T("threat found; quarantined by Defender") : _T("threat found"));
    return 1;
  }
  if (code == 0) { detail->setString(_T("clean")); return 0; }
  size_t hr = output.find("hr = ");
  std::wstring why = hr == std::string::npos ? L"" : fromUtf8(output.substr(hr + 5, 10));
  detail->format(_T("scan error (exit %u%s%s)"), (unsigned)code, why.empty() ? _T("") : _T(", hr "), why.c_str());
  return -1;
}

void FileTransferRules::retain(const TCHAR *scanned, const TCHAR *sha, const TCHAR *extension,
                               const char *metadataJson)
{
  StringStorage keep;
  folder(_T("FileTransfers"), &keep);
  if (scanned != 0 && GetFileAttributes(scanned) != INVALID_FILE_ATTRIBUTES) {
    StringStorage target;
    target.format(_T("%s\\%s%s.tmp"), keep.getString(), sha, extension);
    if (GetFileAttributes(target.getString()) != INVALID_FILE_ATTRIBUTES) {
      DeleteFile(scanned);
    } else if (MoveFileEx(scanned, target.getString(), MOVEFILE_COPY_ALLOWED)) {
      SetFileAttributes(target.getString(), FILE_ATTRIBUTE_READONLY);
    }
  }
  StringStorage logFile;
  logFile.format(_T("%s\\%s.log"), keep.getString(), sha);
  SetFileAttributes(logFile.getString(), FILE_ATTRIBUTE_NORMAL);
  HANDLE h = CreateFile(logFile.getString(), FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, 0, 0);
  if (h != INVALID_HANDLE_VALUE) {
    std::string line = std::string(metadataJson) + "\r\n";
    DWORD written = 0;
    WriteFile(h, line.data(), (DWORD)line.size(), &written, 0);
    CloseHandle(h);
  }
  SetFileAttributes(logFile.getString(), FILE_ATTRIBUTE_READONLY);

  // Two limits, like session recordings: the newest pairs within the size
  // limit, and none older than the age limit (0 = size only). A pair's age
  // counts from its last transfer; the file and its .log go together.
  ServerConfig::ShareProxySettings sp;
  Configurator::getInstance()->getServerConfig()->getShareProxySettings(&sp);
  ULONGLONG limit = (ULONGLONG)sp.maxSizeGB * 1024 * 1024 * 1024;
  ULONGLONG oldest = 0;
  if (sp.retentionDays > 0) {
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    ULONGLONG ticks = ((ULONGLONG)now.dwHighDateTime << 32) | now.dwLowDateTime;
    ULONGLONG age = (ULONGLONG)sp.retentionDays * 24 * 3600 * 10000000ULL;
    oldest = ticks > age ? ticks - age : 0;
  }
  struct Entry { ULONGLONG size; FILETIME newest; std::vector<std::wstring> files; };
  std::map<std::wstring, Entry> groups;
  StringStorage pattern;
  pattern.format(_T("%s\\*"), keep.getString());
  WIN32_FIND_DATA fd;
  HANDLE find = FindFirstFile(pattern.getString(), &fd);
  if (find == INVALID_HANDLE_VALUE) return;
  do {
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
    std::wstring fileName(fd.cFileName);
    std::wstring key = fileName.substr(0, fileName.find(L'.'));
    Entry &e = groups[key];
    e.size += ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
    if (e.files.empty() || CompareFileTime(&fd.ftLastWriteTime, &e.newest) > 0) e.newest = fd.ftLastWriteTime;
    e.files.push_back(fileName);
  } while (FindNextFile(find, &fd));
  FindClose(find);
  std::vector<std::pair<ULONGLONG, std::wstring> > order;
  for (std::map<std::wstring, Entry>::iterator it = groups.begin(); it != groups.end(); it++) {
    order.push_back(std::make_pair(((ULONGLONG)it->second.newest.dwHighDateTime << 32) | it->second.newest.dwLowDateTime, it->first));
  }
  std::sort(order.rbegin(), order.rend());
  ULONGLONG total = 0;
  for (size_t i = 0; i < order.size(); i++) {
    Entry &e = groups[order[i].second];
    total += e.size;
    if (total <= limit && order[i].first >= oldest) continue;
    for (size_t f = 0; f < e.files.size(); f++) {
      StringStorage path;
      path.format(_T("%s\\%s"), keep.getString(), e.files[f].c_str());
      SetFileAttributes(path.getString(), FILE_ATTRIBUTE_NORMAL);
      DeleteFile(path.getString());
    }
  }
}

void FileTransferRules::scanAndDeliver(const TCHAR *staged, const TCHAR *destination, bool overwrite,
                                       const TCHAR *extension, const Origin *origin, LogWriter *log,
                                       Deliverer *deliverer)
{
  StringStorage sha;
  if (!sha256File(staged, &sha)) {
    DeleteFile(staged);
    throw FileTransferException(_T("File blocked by the server: it could not be read for scanning."));
  }
  WIN32_FILE_ATTRIBUTE_DATA info;
  ULONGLONG size = 0;
  if (GetFileAttributesEx(staged, GetFileExInfoStandard, &info)) {
    size = ((ULONGLONG)info.nFileSizeHigh << 32) | info.nFileSizeLow;
  }
  StringStorage stagingDir;
  stagingFolder(&stagingDir);
  StringStorage named;
  named.format(_T("%s\\%s%s.tmp"), stagingDir.getString(), sha.getString(), extension);
  if (!MoveFileEx(staged, named.getString(), MOVEFILE_REPLACE_EXISTING)) {
    named.setString(staged);
  }

  StringStorage content, defender(_T("not run")), blockedBecause;
  if (!contentMatches(named.getString(), extension, &content)) {
    blockedBecause.format(_T("File blocked by the server: %s."), content.getString());
  } else {
    int scan = defenderScan(named.getString(), &defender);
    if (scan == 1) blockedBecause.setString(_T("File blocked by the server: malware detected"));
    else if (scan < 0) blockedBecause.format(_T("File blocked by the server: the virus scan failed (%s)"), defender.getString());
  }

  std::wstring dest(destination);
  std::wstring fileName = dest.substr(dest.find_last_of(L"\\/") == std::wstring::npos ? 0 : dest.find_last_of(L"\\/") + 1);
  bool delivered = false;
  if (blockedBecause.isEmpty()) {
    StringStorage error;
    delivered = deliverer->deliver(named.getString(), destination, overwrite, &error);
    if (!delivered) {
      blockedBecause = error;
    }
  }

  SYSTEMTIME now;
  GetSystemTime(&now);
  char time[40];
  sprintf_s(time, sizeof(time), "%04d-%02d-%02dT%02d:%02d:%02dZ", now.wYear, now.wMonth, now.wDay,
            now.wHour, now.wMinute, now.wSecond);
  char sizeText[32];
  sprintf_s(sizeText, sizeof(sizeText), "%llu", size);
  std::string meta = std::string("{\"timeUtc\":\"") + time + "\",\"direction\":\"upload\"" +
    ",\"fileName\":" + jsonEscape(fileName) +
    ",\"serverPath\":" + jsonEscape(destination) +
    ",\"size\":" + sizeText +
    ",\"sha256\":" + jsonEscape(sha.getString()) +
    ",\"user\":" + jsonEscape(origin != 0 ? origin->user.getString() : L"") +
    ",\"peer\":" + jsonEscape(origin != 0 ? origin->peer.getString() : L"") +
    ",\"proxySessionId\":" + jsonEscape(origin != 0 ? origin->proxySessionId.getString() : L"") +
    ",\"contentCheck\":" + jsonEscape(content.getString()) +
    ",\"defender\":" + jsonEscape(defender.getString()) +
    ",\"result\":" + jsonEscape(delivered ? L"delivered" : blockedBecause.getString()) + "}";
  retain(named.getString(), sha.getString(), extension, meta.c_str());

  if (!delivered) {
    log->message(_T("Upload of %s blocked: %s"), destination, blockedBecause.getString());
    throw FileTransferException(blockedBecause.getString());
  }
  log->message(_T("Upload of %s scanned (%s) and delivered"), destination, defender.getString());
}
