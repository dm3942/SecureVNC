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

#include "SessionRecorder.h"
#include "server-config-lib/Configurator.h"
#include "thread/AutoLock.h"
#include "util/AnsiStringStorage.h"

#define XK_MISCELLANY
#define XK_LATIN1
#include "rfb/keysymdef.h"

#include <shlobj.h>
#include <sddl.h>
#include <algorithm>
#include <string>
#include <vector>

namespace Gdiplus {
  using std::min;
  using std::max;
}
#include <gdiplus.h>

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

// A screenshot follows its trigger after this delay, so that it shows the
// result (the menu that opened, the window that came to the front).
static const DWORD CAPTURE_DELAY_MS = 300;
// Triggers closer together than this share one screenshot.
static const DWORD MIN_CAPTURE_INTERVAL_MS = 300;
// How often the foreground window is checked.
static const DWORD FOREGROUND_POLL_MS = 1000;
// Retention is checked again after this many screenshots of a session.
static const int RETENTION_EVERY_CAPTURES = 200;

static LocalMutex s_gdiplusMutex;
static ULONG_PTR s_gdiplusToken = 0;
static LocalMutex s_retentionMutex;

static void ensureGdiplus()
{
  AutoLock al(&s_gdiplusMutex);
  if (s_gdiplusToken == 0) {
    Gdiplus::GdiplusStartupInput input;
    Gdiplus::GdiplusStartup(&s_gdiplusToken, &input, NULL);
  }
}

void SessionRecorder::getRecordingFolder(StringStorage *folder)
{
  Configurator::getInstance()->getServerConfig()->getRecordingPath(folder);
  if (!folder->isEmpty()) {
    return;
  }
  TCHAR programData[MAX_PATH];
  if (SHGetFolderPath(NULL, CSIDL_COMMON_APPDATA, NULL, SHGFP_TYPE_CURRENT, programData) != S_OK) {
    lstrcpy(programData, _T("C:\\ProgramData"));
  }
  folder->format(_T("%s\\vncrecordings"), programData);
}

// Creates the recording folder readable and writable only by SYSTEM and
// Administrators (and the server's own account in application mode).
static bool createRootFolder(const TCHAR *path)
{
  if (GetFileAttributes(path) != INVALID_FILE_ATTRIBUTES) {
    return true;
  }
  StringStorage sddl(_T("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
  if (!Configurator::getInstance()->getServiceFlag()) {
    HANDLE token = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
      UINT8 buffer[256];
      DWORD size = 0;
      LPTSTR sidText = NULL;
      if (GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &size) &&
          ConvertSidToStringSid(((TOKEN_USER *)buffer)->User.Sid, &sidText)) {
        StringStorage ace;
        ace.format(_T("(A;OICI;FA;;;%s)"), sidText);
        sddl.appendString(ace.getString());
        LocalFree(sidText);
      }
      CloseHandle(token);
    }
  }
  SECURITY_ATTRIBUTES sa;
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = FALSE;
  sa.lpSecurityDescriptor = NULL;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl.getString(), SDDL_REVISION_1,
                                                           &sa.lpSecurityDescriptor, NULL)) {
    return false;
  }
  // Create missing parent folders the ordinary way, the last one locked down.
  StringStorage parent(path);
  size_t slash = parent.findLast(_T('\\'));
  if (slash != (size_t)-1 && slash > 2) {
    StringStorage parentPath;
    parent.getSubstring(&parentPath, 0, slash - 1);
    SHCreateDirectoryEx(NULL, parentPath.getString(), NULL);
  }
  BOOL created = CreateDirectory(path, &sa);
  LocalFree(sa.lpSecurityDescriptor);
  return created != FALSE || GetLastError() == ERROR_ALREADY_EXISTS;
}

SessionRecorder::SessionRecorder(Desktop *desktop, const Details *details, LogWriter *log)
: m_desktop(desktop),
  m_details(*details),
  m_log(log),
  m_ready(false),
  m_captureCount(0),
  m_pending(false),
  m_pendingAt(0),
  m_buttons(0),
  m_altDown(false),
  m_foreground(0),
  m_lastCapture(0)
{
  SYSTEMTIME now;
  GetLocalTime(&now);
  StringStorage dayFolder;
  if (prepareFolder(&now, &dayFolder)) {
    m_indexFile.format(_T("%s\\%04u%02u%02u_%02u%02u%02u_%s.txt"), dayFolder.getString(),
                       now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond,
                       m_details.sessionId.getString());
    StringStorage header;
    header.format(_T("SecureVNC session recording\r\n")
                  _T("Session ID: %s\r\n")
                  _T("User: %s\r\n")
                  _T("Remote user: %s\r\n")
                  _T("Computer: %s\r\n")
                  _T("IP address: %s\r\n")
                  _T("Client certificate: %s\r\n")
                  _T("Connection: %s\r\n")
                  _T("Started: %04u-%02u-%02u %02u:%02u:%02u\r\n")
                  _T("Screenshots:"),
                  m_details.sessionId.getString(), m_details.userName.getString(),
                  m_details.remoteUser.getString(), m_details.computerName.getString(), m_details.ipAddress.getString(),
                  m_details.clientCertificate.getString(), m_details.connection.getString(),
                  now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    appendLine(header.getString());
    m_ready = true;
    m_log->message(_T("Session recording of session %s started: %s"),
                   m_details.sessionId.getString(), m_indexFile.getString());
  } else {
    m_log->error(_T("Session recording is not possible: cannot create the recording folder"));
  }
  applyRetention(m_log);
  trigger(_T("session start"));
  resume();
}

SessionRecorder::~SessionRecorder()
{
  terminate();
  wait();
  if (m_ready) {
    SYSTEMTIME now;
    GetLocalTime(&now);
    StringStorage line;
    line.format(_T("Ended: %04u-%02u-%02u %02u:%02u:%02u (%d %s)"),
                now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond,
                m_captureCount, m_captureCount == 1 ? _T("screenshot") : _T("screenshots"));
    appendLine(line.getString());
  }
}

void SessionRecorder::onTerminate()
{
  m_wakeUp.notify();
}

bool SessionRecorder::prepareFolder(const SYSTEMTIME *time, StringStorage *dayFolder)
{
  StringStorage root;
  getRecordingFolder(&root);
  if (!createRootFolder(root.getString())) {
    return false;
  }
  dayFolder->format(_T("%s\\%04u%02u%02u"), root.getString(), time->wYear, time->wMonth, time->wDay);
  return CreateDirectory(dayFolder->getString(), NULL) != FALSE ||
         GetLastError() == ERROR_ALREADY_EXISTS;
}

void SessionRecorder::appendLine(const TCHAR *line)
{
  HANDLE file = CreateFile(m_indexFile.getString(), FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (file == INVALID_HANDLE_VALUE) {
    return;
  }
  // UTF-8, so the browser can read names in any language.
  std::wstring wide;
#ifdef UNICODE
  wide = line;
#else
  AnsiStringStorage ansi(line);
  int n = MultiByteToWideChar(CP_ACP, 0, ansi.getString(), -1, NULL, 0);
  wide.resize(n);
  MultiByteToWideChar(CP_ACP, 0, ansi.getString(), -1, &wide[0], n);
  wide.resize(n - 1);
#endif
  wide += L"\r\n";
  int size = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), (int)wide.size(), NULL, 0, NULL, NULL);
  std::string utf8(size, 0);
  WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), (int)wide.size(), &utf8[0], size, NULL, NULL);
  DWORD written = 0;
  WriteFile(file, utf8.c_str(), (DWORD)utf8.size(), &written, NULL);
  CloseHandle(file);
}

void SessionRecorder::onKeyboardEvent(UINT32 keySym, bool down)
{
  if (keySym == XK_Alt_L || keySym == XK_Alt_R) {
    m_altDown = down;
    return;
  }
  if (!down) {
    return;
  }
  switch (keySym) {
  case XK_space:        trigger(_T("Space")); break;
  case XK_Tab:          trigger(m_altDown ? _T("Alt+Tab") : _T("Tab")); break;
  case XK_Return:
  case XK_KP_Enter:     trigger(_T("Enter")); break;
  case XK_Escape:       trigger(_T("Esc")); break;
  case XK_Left:
  case XK_KP_Left:      trigger(_T("Left arrow")); break;
  case XK_Right:
  case XK_KP_Right:     trigger(_T("Right arrow")); break;
  case XK_Up:
  case XK_KP_Up:        trigger(_T("Up arrow")); break;
  case XK_Down:
  case XK_KP_Down:      trigger(_T("Down arrow")); break;
  }
}

void SessionRecorder::onMouseEvent(UINT8 buttonMask)
{
  // A click is a button going down; the wheel (buttons 4 and 5) is not.
  UINT8 pressed = (UINT8)(buttonMask & ~m_buttons & 0x07);
  m_buttons = buttonMask;
  if (pressed & 1) {
    trigger(_T("left click"));
  } else if (pressed & 4) {
    trigger(_T("right click"));
  } else if (pressed & 2) {
    trigger(_T("middle click"));
  }
}

void SessionRecorder::trigger(const TCHAR *reason)
{
  {
    AutoLock al(&m_mutex);
    if (m_pending) {
      if (m_pendingReason.getLength() < 200) {
        m_pendingReason.appendString(_T(", "));
        m_pendingReason.appendString(reason);
      }
      return;
    }
    m_pending = true;
    m_pendingAt = GetTickCount() + CAPTURE_DELAY_MS;
    m_pendingReason.setString(reason);
  }
  m_wakeUp.notify();
}

void SessionRecorder::execute()
{
  DWORD lastPoll = GetTickCount();
  while (!isTerminating()) {
    DWORD wait = FOREGROUND_POLL_MS;
    StringStorage reason;
    bool due = false;
    {
      AutoLock al(&m_mutex);
      if (m_pending) {
        DWORD now = GetTickCount();
        DWORD at = m_pendingAt;
        if (now - m_lastCapture < MIN_CAPTURE_INTERVAL_MS) {
          DWORD earliest = m_lastCapture + MIN_CAPTURE_INTERVAL_MS;
          if ((int)(earliest - at) > 0) {
            at = earliest;
          }
        }
        if ((int)(now - at) >= 0) {
          due = true;
          reason = m_pendingReason;
          m_pending = false;
        } else {
          wait = at - now;
        }
      }
    }
    if (due) {
      capture(reason.getString());
      continue;
    }
    if (GetTickCount() - lastPoll >= FOREGROUND_POLL_MS) {
      lastPoll = GetTickCount();
      StringStorage title;
      UINT64 window = m_desktop->getForegroundWindow(&title);
      if (window != 0 && window != m_foreground) {
        bool first = m_foreground == 0;
        m_foreground = window;
        if (!first) {
          StringStorage what;
          what.format(_T("foreground: %s"), title.isEmpty() ? _T("(untitled window)")
                                                            : title.getString());
          trigger(what.getString());
          continue;
        }
      }
    }
    if (wait > FOREGROUND_POLL_MS) {
      wait = FOREGROUND_POLL_MS;
    }
    m_wakeUp.waitForEvent(wait);
  }
}

void SessionRecorder::capture(const TCHAR *reason)
{
  m_lastCapture = GetTickCount();
  if (!m_ready) {
    return;
  }
  Dimension dim;
  PixelFormat pf;
  m_desktop->getFrameBufferProperties(&dim, &pf);
  if (dim.width <= 0 || dim.height <= 0) {
    return;
  }
  FrameBuffer fb;
  fb.setProperties(&dim, &pf);
  Rect screen = dim.getRect();
  Region region(screen);
  if (!m_desktop->updateExternalFrameBuffer(&fb, &region, &screen) &&
      !m_desktop->updateExternalFrameBuffer(&fb, &region, &screen)) {
    return;
  }

  SYSTEMTIME now;
  GetLocalTime(&now);
  StringStorage dayFolder;
  if (!prepareFolder(&now, &dayFolder)) {
    return;
  }
  StringStorage fileName;
  fileName.format(_T("%04u%02u%02u_%02u%02u%02u%03u_%s.png"), now.wYear, now.wMonth, now.wDay,
                  now.wHour, now.wMinute, now.wSecond, now.wMilliseconds,
                  m_details.sessionId.getString());
  StringStorage path;
  path.format(_T("%s\\%s"), dayFolder.getString(), fileName.getString());
  if (!writePng(path.getString(), &fb)) {
    m_log->error(_T("Session recording: cannot write %s"), path.getString());
    return;
  }
  m_captureCount++;
  StringStorage line;
  line.format(_T("%04u-%02u-%02u %02u:%02u:%02u.%03u  %s  %s"), now.wYear, now.wMonth, now.wDay,
              now.wHour, now.wMinute, now.wSecond, now.wMilliseconds,
              fileName.getString(), reason);
  appendLine(line.getString());
  if (m_captureCount % RETENTION_EVERY_CAPTURES == 0) {
    applyRetention(m_log);
  }
}

bool SessionRecorder::writePng(const TCHAR *path, const FrameBuffer *fb)
{
  ensureGdiplus();
  Dimension dim = fb->getDimension();
  PixelFormat pf = fb->getPixelFormat();
  int bytesPerPixel = pf.bitsPerPixel / 8;
  if (bytesPerPixel < 1 || bytesPerPixel > 4 || pf.redMax == 0 || pf.greenMax == 0 ||
      pf.blueMax == 0) {
    return false;
  }
  // Convert whatever the desktop uses to 32-bit BGRX.
  std::vector<UINT8> pixels((size_t)dim.width * dim.height * 4);
  const UINT8 *src = (const UINT8 *)fb->getBuffer();
  size_t srcRow = (size_t)fb->getBytesPerRow();
  for (int y = 0; y < dim.height; y++) {
    const UINT8 *s = src + srcRow * y;
    UINT8 *d = &pixels[(size_t)y * dim.width * 4];
    for (int x = 0; x < dim.width; x++, s += bytesPerPixel, d += 4) {
      UINT32 value = 0;
      for (int b = 0; b < bytesPerPixel; b++) {
        value |= pf.bigEndian ? ((UINT32)s[b] << (8 * (bytesPerPixel - 1 - b)))
                              : ((UINT32)s[b] << (8 * b));
      }
      d[0] = (UINT8)(((value >> pf.blueShift) & pf.blueMax) * 255 / pf.blueMax);
      d[1] = (UINT8)(((value >> pf.greenShift) & pf.greenMax) * 255 / pf.greenMax);
      d[2] = (UINT8)(((value >> pf.redShift) & pf.redMax) * 255 / pf.redMax);
      d[3] = 255;
    }
  }
  Gdiplus::Bitmap bitmap(dim.width, dim.height, dim.width * 4, PixelFormat32bppRGB, &pixels.front());
  // The PNG encoder of GDI+.
  static const CLSID PNG_ENCODER =
    { 0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
#ifdef UNICODE
  const WCHAR *widePath = path;
#else
  WCHAR widePath[MAX_PATH * 2];
  MultiByteToWideChar(CP_ACP, 0, path, -1, widePath, MAX_PATH * 2);
#endif
  return bitmap.Save(widePath, &PNG_ENCODER, NULL) == Gdiplus::Ok;
}

struct RecordingFile {
  std::wstring path;
  ULONGLONG size;
  FILETIME written;
};

static void listRecordingFiles(const std::wstring &root, std::vector<std::wstring> *days,
                               std::vector<RecordingFile> *files)
{
  WIN32_FIND_DATAW day;
  HANDLE dayFind = FindFirstFileW((root + L"\\*").c_str(), &day);
  if (dayFind == INVALID_HANDLE_VALUE) {
    return;
  }
  do {
    if (!(day.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || wcslen(day.cFileName) != 8) {
      continue;
    }
    std::wstring dayPath = root + L"\\" + day.cFileName;
    days->push_back(dayPath);
    WIN32_FIND_DATAW file;
    HANDLE fileFind = FindFirstFileW((dayPath + L"\\*").c_str(), &file);
    if (fileFind == INVALID_HANDLE_VALUE) {
      continue;
    }
    do {
      if (file.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        continue;
      }
      RecordingFile entry;
      entry.path = dayPath + L"\\" + file.cFileName;
      entry.size = ((ULONGLONG)file.nFileSizeHigh << 32) | file.nFileSizeLow;
      entry.written = file.ftLastWriteTime;
      files->push_back(entry);
    } while (FindNextFileW(fileFind, &file));
    FindClose(fileFind);
  } while (FindNextFileW(dayFind, &day));
  FindClose(dayFind);
}

static bool olderFirst(const RecordingFile &a, const RecordingFile &b)
{
  return CompareFileTime(&a.written, &b.written) < 0;
}

void SessionRecorder::applyRetention(LogWriter *log)
{
  AutoLock al(&s_retentionMutex);
  ServerConfig *config = Configurator::getInstance()->getServerConfig();
  UINT32 maxDays = config->getRecordingRetentionDays();
  UINT32 maxGB = config->getRecordingMaxSizeGB();
  StringStorage folder;
  getRecordingFolder(&folder);
#ifdef UNICODE
  std::wstring root(folder.getString());
#else
  AnsiStringStorage ansiFolder(&folder);
  std::string narrow(ansiFolder.getString());
  std::wstring root(narrow.begin(), narrow.end());
#endif

  std::vector<std::wstring> days;
  std::vector<RecordingFile> files;
  listRecordingFiles(root, &days, &files);
  std::sort(files.begin(), files.end(), olderFirst);

  FILETIME nowFt;
  GetSystemTimeAsFileTime(&nowFt);
  ULONGLONG now = ((ULONGLONG)nowFt.dwHighDateTime << 32) | nowFt.dwLowDateTime;
  ULONGLONG maxAge = (ULONGLONG)maxDays * 24 * 3600 * 10000000ULL;
  ULONGLONG total = 0;
  for (size_t i = 0; i < files.size(); i++) {
    total += files[i].size;
  }
  ULONGLONG maxBytes = (ULONGLONG)maxGB * 1024 * 1024 * 1024;
  int deleted = 0;
  for (size_t i = 0; i < files.size(); i++) {
    ULONGLONG written = ((ULONGLONG)files[i].written.dwHighDateTime << 32) |
                        files[i].written.dwLowDateTime;
    bool tooOld = maxDays != 0 && now > written && now - written > maxAge;
    bool overSize = maxGB != 0 && total > maxBytes;
    if (!tooOld && !overSize) {
      break;
    }
    if (DeleteFileW(files[i].path.c_str())) {
      total -= files[i].size;
      deleted++;
    }
  }
  // Day folders left empty go too (RemoveDirectory fails on others).
  for (size_t i = 0; i < days.size(); i++) {
    RemoveDirectoryW(days[i].c_str());
  }
  if (deleted > 0) {
    log->message(_T("Session recording retention: deleted %d old files"), deleted);
  }
}
