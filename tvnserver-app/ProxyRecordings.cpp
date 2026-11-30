// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "ProxyRecordings.h"
#include "rfb-sconn/SessionRecorder.h"
#include "thread/AutoLock.h"
#include "util/MiniJson.h"
#include "io-lib/IOException.h"
#include <algorithm>
#include <sstream>

namespace {

const unsigned char REC_LIST = 1;
const unsigned char REC_LIST_REPLY = 2;
const unsigned char REC_OPEN = 3;
const unsigned char REC_OPEN_REPLY = 4;
const unsigned char REC_IMAGE = 5;
const unsigned char REC_IMAGE_REPLY = 6;
const unsigned char REC_ERROR = 7;

const size_t MAX_REQUEST = 64 * 1024;
const DWORD MAX_IMAGE = 32 * 1024 * 1024;
const size_t MAX_SESSIONS = 5000;

std::string utf8(const std::wstring &text)
{
  if (text.empty()) return std::string();
  int size = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), 0, 0, 0, 0);
  std::string out(size, '\0');
  WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), &out[0], size, 0, 0);
  return out;
}

std::wstring wide(const std::string &text)
{
  if (text.empty()) return std::wstring();
  int size = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), (int)text.size(), 0, 0);
  std::wstring out(size, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, text.c_str(), (int)text.size(), &out[0], size);
  return out;
}

std::wstring trim(const std::wstring &s)
{
  size_t begin = s.find_first_not_of(L" \t\r\n");
  if (begin == std::wstring::npos) return std::wstring();
  size_t end = s.find_last_not_of(L" \t\r\n");
  return s.substr(begin, end - begin + 1);
}

bool readFile(const std::wstring &path, DWORD limit, std::string *data)
{
  HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
  if (file == INVALID_HANDLE_VALUE) return false;
  LARGE_INTEGER size;
  bool ok = GetFileSizeEx(file, &size) != FALSE && size.QuadPart <= (LONGLONG)limit;
  if (ok) {
    data->resize((size_t)size.QuadPart);
    DWORD read = 0;
    ok = size.QuadPart == 0 ||
         (ReadFile(file, &(*data)[0], (DWORD)size.QuadPart, &read, NULL) != FALSE && read == (DWORD)size.QuadPart);
  }
  CloseHandle(file);
  return ok;
}

bool isDay(const std::string &s)
{
  if (s.size() != 8) return false;
  for (size_t i = 0; i < 8; i++) if (s[i] < '0' || s[i] > '9') return false;
  return true;
}

// "YYYYMMDD/<file>.txt": a day folder and an index file name, nothing else.
bool splitKey(const std::string &key, std::string *day, std::wstring *name)
{
  size_t slash = key.find('/');
  if (slash != 8 || !isDay(key.substr(0, 8))) return false;
  std::string file = key.substr(9);
  if (file.empty() || file.size() > 200 || file.find("..") != std::string::npos ||
      file.find_first_of("/\\:*?\"<>|") != std::string::npos ||
      file.size() < 5 || file.substr(file.size() - 4) != ".txt") {
    return false;
  }
  *day = key.substr(0, 8);
  *name = wide(file);
  return true;
}

// A screenshot file name as the recorder writes it: "<YYYYMMDD>_...png".
bool isShotName(const std::wstring &name)
{
  if (name.size() < 13 || name.size() > 200) return false;
  if (name.find_first_of(L"/\\:*?\"<>|") != std::wstring::npos || name.find(L"..") != std::wstring::npos) return false;
  for (size_t i = 0; i < 8; i++) if (name[i] < L'0' || name[i] > L'9') return false;
  return name.substr(name.size() - 4) == L".png";
}

} // namespace

ProxyRecordingsSession::ProxyRecordingsSession(SocketIPv4 *socket, Channel *stream, const TCHAR *who, LogWriter *log)
: m_socket(socket), m_stream(stream), m_who(who), m_log(log), m_imagesSent(0)
{
  StringStorage root;
  SessionRecorder::getRecordingFolder(&root);
  m_root = root.getString();
  resume();
}

ProxyRecordingsSession::~ProxyRecordingsSession()
{
  terminate();
  wait();
  delete m_stream;
  delete m_socket;
}

void ProxyRecordingsSession::onTerminate()
{
  AutoLock l(&m_closeMutex);
  try { m_socket->shutdown(SD_BOTH); } catch (...) {}
  try { m_socket->close(); } catch (...) {}
}

void ProxyRecordingsSession::execute()
{
  m_log->message(_T("Share Proxy Recordings Viewer opened by %s"), m_who.getString());
  try {
    while (!isTerminating()) {
      unsigned char header[5];
      size_t got = 0;
      while (got < sizeof(header)) {
        size_t n = m_stream->read(header + got, sizeof(header) - got);
        if (n == 0) throw IOException(_T("closed"));
        got += n;
      }
      size_t length = ((size_t)header[1] << 24) | ((size_t)header[2] << 16) | ((size_t)header[3] << 8) | header[4];
      if (length > MAX_REQUEST) throw IOException(_T("request too large"));
      std::string text(length, '\0');
      got = 0;
      while (got < length) {
        size_t n = m_stream->read(&text[got], length - got);
        if (n == 0) throw IOException(_T("closed"));
        got += n;
      }
      JsonValue request;
      try {
        request = JsonValue::parse(text);
      } catch (std::exception &) {
        throw IOException(_T("invalid request"));
      }
      switch (header[0]) {
      case REC_LIST:
        handleList(request["from"].str(), request["to"].str());
        break;
      case REC_OPEN:
        handleOpen(request["key"].str());
        break;
      case REC_IMAGE:
        handleImage(request["key"].str(), (int)request["index"].number(-1));
        break;
      default:
        throw IOException(_T("unknown request"));
      }
    }
  } catch (Exception &) {
    // The viewer closed, or the proxy sent something unexpected.
  }
  m_log->message(_T("Share Proxy Recordings Viewer closed (%s, %u screenshots shown)"), m_who.getString(), m_imagesSent);
}

void ProxyRecordingsSession::sendFrame(unsigned char type, const std::string &payload)
{
  unsigned char header[5] = { type, (unsigned char)(payload.size() >> 24), (unsigned char)(payload.size() >> 16),
                              (unsigned char)(payload.size() >> 8), (unsigned char)payload.size() };
  const unsigned char *parts[2] = { header, (const unsigned char *)payload.data() };
  size_t sizes[2] = { sizeof(header), payload.size() };
  for (int i = 0; i < 2; i++) {
    const unsigned char *p = parts[i];
    size_t left = sizes[i];
    while (left > 0) {
      size_t n = m_stream->write(p, left);
      if (n == 0) throw IOException(_T("closed"));
      p += n;
      left -= n;
    }
  }
  m_stream->flush();
}

void ProxyRecordingsSession::sendError(const std::string &message)
{
  sendFrame(REC_ERROR, std::string("{\"message\":") + JsonValue::quote(message) + "}");
}

bool ProxyRecordingsSession::readIndex(const std::wstring &dayFolder, const std::wstring &file, std::string *json,
                                       std::vector<Shot> *shots)
{
  std::string raw;
  if (!readFile(dayFolder + L"\\" + file, 4 * 1024 * 1024, &raw)) return false;
  std::wstring text = wide(raw);
  // Recordings made before the rename to SecureVNC start "TightVNC ...".
  if (text.find(L"SecureVNC session recording") != 0 && text.find(L"TightVNC session recording") != 0) return false;
  std::wstring root = dayFolder.substr(0, dayFolder.find_last_of(L'\\'));
  std::wstring id, user, remoteUser, computer, ip, certificate, connection, started, ended;
  bool inShots = false;
  unsigned int count = 0;
  size_t pos = 0;
  while (pos < text.size()) {
    size_t end = text.find(L'\n', pos);
    if (end == std::wstring::npos) end = text.size();
    std::wstring line = trim(text.substr(pos, end - pos));
    pos = end + 1;
    if (line.empty()) continue;
    if (inShots && line.compare(0, 6, L"Ended:") != 0) {
      // "2026-10-30 10:15:00.123  <file>.png  <reason>"
      size_t first = line.find(L"  ");
      if (first == std::wstring::npos) continue;
      std::wstring rest = trim(line.substr(first));
      size_t second = rest.find(L"  ");
      std::wstring name = second == std::wstring::npos ? rest : rest.substr(0, second);
      if (!isShotName(name)) continue;
      // A session can run past midnight: a screenshot is in the folder of its own day.
      std::wstring path = root + L"\\" + name.substr(0, 8) + L"\\" + name;
      if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
      count++;
      if (shots != 0) {
        Shot shot;
        shot.path = path;
        shot.time = utf8(line.substr(0, first));
        shot.reason = second == std::wstring::npos ? std::string() : utf8(trim(rest.substr(second)));
        shots->push_back(shot);
      }
      continue;
    }
    size_t colon = line.find(L": ");
    std::wstring key = colon == std::wstring::npos ? line : line.substr(0, colon);
    std::wstring value = colon == std::wstring::npos ? L"" : line.substr(colon + 2);
    if (key == L"Session ID") id = value;
    else if (key == L"User") user = value;
    else if (key == L"Remote user") remoteUser = value;
    else if (key == L"Computer") computer = value;
    else if (key == L"IP address") ip = value;
    else if (key == L"Client certificate") certificate = value;
    else if (key == L"Connection") connection = value;
    else if (key == L"Started") started = value;
    else if (key == L"Ended") ended = value;
    else if (line == L"Screenshots:") inShots = true;
  }
  if (id.empty()) return false;
  if (json != 0) {
    std::wstring day = dayFolder.substr(dayFolder.find_last_of(L'\\') + 1);
    std::ostringstream o;
    o << "{\"key\":" << JsonValue::quote(utf8(day + L"/" + file))
      << ",\"id\":" << JsonValue::quote(utf8(id))
      << ",\"started\":" << JsonValue::quote(utf8(started))
      << ",\"ended\":" << JsonValue::quote(utf8(ended))
      << ",\"user\":" << JsonValue::quote(utf8(user))
      << ",\"remoteUser\":" << JsonValue::quote(utf8(remoteUser))
      << ",\"computer\":" << JsonValue::quote(utf8(computer))
      << ",\"ipAddress\":" << JsonValue::quote(utf8(ip))
      << ",\"certificate\":" << JsonValue::quote(utf8(certificate))
      << ",\"connection\":" << JsonValue::quote(utf8(connection))
      << ",\"screenshots\":" << count << "}";
    *json = o.str();
  }
  return true;
}

void ProxyRecordingsSession::handleList(const std::string &from, const std::string &to)
{
  if (!isDay(from) || !isDay(to) || from > to) {
    sendError("Choose a valid date range.");
    return;
  }
  std::vector<std::wstring> days;
  WIN32_FIND_DATAW day;
  HANDLE dayFind = FindFirstFileW((m_root + L"\\*").c_str(), &day);
  if (dayFind != INVALID_HANDLE_VALUE) {
    do {
      std::string name = utf8(day.cFileName);
      if ((day.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && isDay(name) && name >= from && name <= to) {
        days.push_back(day.cFileName);
      }
    } while (FindNextFileW(dayFind, &day));
    FindClose(dayFind);
  }
  std::sort(days.begin(), days.end());
  std::string list;
  size_t sessions = 0;
  for (size_t i = days.size(); i-- > 0 && sessions < MAX_SESSIONS;) {
    std::wstring folder = m_root + L"\\" + days[i];
    WIN32_FIND_DATAW file;
    HANDLE fileFind = FindFirstFileW((folder + L"\\*.txt").c_str(), &file);
    if (fileFind == INVALID_HANDLE_VALUE) continue;
    do {
      std::string json;
      if (!(file.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && readIndex(folder, file.cFileName, &json, 0)) {
        if (!list.empty()) list += ",";
        list += json;
        sessions++;
      }
    } while (sessions < MAX_SESSIONS && FindNextFileW(fileFind, &file));
    FindClose(fileFind);
  }
  sendFrame(REC_LIST_REPLY, "{\"sessions\":[" + list + "]}");
}

void ProxyRecordingsSession::handleOpen(const std::string &key)
{
  std::string day;
  std::wstring name;
  std::vector<Shot> shots;
  if (!splitKey(key, &day, &name) || !readIndex(m_root + L"\\" + wide(day), name, 0, &shots)) {
    m_openKey.clear();
    m_openShots.clear();
    sendError("This recording no longer exists.");
    return;
  }
  m_openKey = key;
  m_openShots.swap(shots);
  std::string list;
  for (size_t i = 0; i < m_openShots.size(); i++) {
    if (i > 0) list += ",";
    list += "{\"time\":" + JsonValue::quote(m_openShots[i].time) + ",\"reason\":" + JsonValue::quote(m_openShots[i].reason) + "}";
  }
  m_log->message(_T("Share Proxy Recordings Viewer: %s opened recording %S"), m_who.getString(), key.c_str());
  sendFrame(REC_OPEN_REPLY, "{\"key\":" + JsonValue::quote(key) + ",\"screenshots\":[" + list + "]}");
}

void ProxyRecordingsSession::handleImage(const std::string &key, int index)
{
  if (key.empty() || key != m_openKey || index < 0 || (size_t)index >= m_openShots.size()) {
    sendError("Open the session first.");
    return;
  }
  std::string data;
  if (!readFile(m_openShots[index].path, MAX_IMAGE, &data) || data.size() < 8 ||
      (unsigned char)data[0] != 0x89 || data[1] != 'P' || data[2] != 'N' || data[3] != 'G') {
    sendError("Cannot open this screenshot.");
    return;
  }
  m_imagesSent++;
  sendFrame(REC_IMAGE_REPLY, data);
}
