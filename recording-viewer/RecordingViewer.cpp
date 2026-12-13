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

//
// SecureVNC Recordings Viewer: lists the sessions recorded by SecureVNC Server
// (session recording) and replays their screenshots as a slideshow.
//
// The recordings folder is %ProgramData%\vncrecordings unless the server
// settings name another one (HKLM\SOFTWARE\SecureVNC\Server, RecordingPath);
// a folder given on the command line takes precedence.
//

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <gdiplus.h>

#include "../win-system/SafeDllSearch.h"

#include <algorithm>
#include <string>
#include <vector>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

static const wchar_t APP_TITLE[] = L"SecureVNC Recordings Viewer";
static const UINT PLAY_INTERVAL_MS = 700;

enum {
  ID_LIST = 100,
  ID_REFRESH,
  ID_CHANGE_FOLDER,
  ID_FOLDER_LABEL,
  ID_PREVIOUS = 200,
  ID_PLAY,
  ID_NEXT,
  ID_SLIDER,
  ID_CAPTION,
  ID_PLAY_TIMER = 300
};

struct Screenshot {
  std::wstring path;
  std::wstring time;
  std::wstring reason;
};

struct Session {
  std::wstring id;
  std::wstring started;
  std::wstring ended;
  std::wstring user;
  std::wstring remoteUser;
  std::wstring computer;
  std::wstring ipAddress;
  std::wstring certificate;
  std::wstring connection;
  std::vector<Screenshot> screenshots;
};

static HINSTANCE g_instance;
static HWND g_main;
static HWND g_list;
static HWND g_folderLabel;
static HWND g_refreshButton;
static HWND g_folderButton;
static std::wstring g_folder;
static std::vector<Session> g_sessions;

// The slideshow window and its state.
static HWND g_show;
static HWND g_previousButton;
static HWND g_playButton;
static HWND g_nextButton;
static HWND g_slider;
static HWND g_caption;
static const Session *g_showSession;
static size_t g_showIndex;
static bool g_playing;
static Gdiplus::Image *g_image;

//
// Loading recordings.
//

static std::wstring trim(const std::wstring &s)
{
  size_t begin = s.find_first_not_of(L" \t\r\n");
  if (begin == std::wstring::npos) {
    return std::wstring();
  }
  size_t end = s.find_last_not_of(L" \t\r\n");
  return s.substr(begin, end - begin + 1);
}

static std::wstring readUtf8File(const std::wstring &path)
{
  HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, 0, NULL);
  if (file == INVALID_HANDLE_VALUE) {
    return std::wstring();
  }
  DWORD size = GetFileSize(file, NULL);
  std::string data(size, 0);
  DWORD read = 0;
  if (size > 0) {
    ReadFile(file, &data[0], size, &read, NULL);
  }
  CloseHandle(file);
  data.resize(read);
  int n = MultiByteToWideChar(CP_UTF8, 0, data.c_str(), (int)data.size(), NULL, 0);
  std::wstring text(n, 0);
  if (n > 0) {
    MultiByteToWideChar(CP_UTF8, 0, data.c_str(), (int)data.size(), &text[0], n);
  }
  return text;
}

static bool fileExists(const std::wstring &path)
{
  return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// Reads one session description written by the server (see SessionRecorder).
static bool readSession(const std::wstring &dayFolder, const std::wstring &textFile,
                        Session *session)
{
  std::wstring text = readUtf8File(textFile);
  // Recordings made before the rename to SecureVNC start "TightVNC ...".
  if (text.find(L"SecureVNC session recording") != 0 &&
      text.find(L"TightVNC session recording") != 0) {
    return false;
  }
  bool inScreenshots = false;
  size_t pos = 0;
  while (pos < text.size()) {
    size_t end = text.find(L'\n', pos);
    if (end == std::wstring::npos) {
      end = text.size();
    }
    std::wstring line = trim(text.substr(pos, end - pos));
    pos = end + 1;
    if (line.empty()) {
      continue;
    }
    if (inScreenshots && line.compare(0, 6, L"Ended:") != 0) {
      // "2026-10-30 10:15:00.123  <file>.png  <reason>"
      size_t first = line.find(L"  ");
      if (first == std::wstring::npos) {
        continue;
      }
      std::wstring rest = trim(line.substr(first));
      size_t second = rest.find(L"  ");
      Screenshot shot;
      shot.time = line.substr(0, first);
      std::wstring name = second == std::wstring::npos ? rest : rest.substr(0, second);
      shot.reason = second == std::wstring::npos ? L"" : trim(rest.substr(second));
      // A session can run past midnight: its screenshots then go to the
      // folder of their own day.
      std::wstring day = name.substr(0, 8);
      std::wstring root = dayFolder.substr(0, dayFolder.find_last_of(L'\\'));
      shot.path = root + L"\\" + day + L"\\" + name;
      if (fileExists(shot.path)) {
        session->screenshots.push_back(shot);
      }
      continue;
    }
    size_t colon = line.find(L": ");
    std::wstring key = colon == std::wstring::npos ? line : line.substr(0, colon);
    std::wstring value = colon == std::wstring::npos ? L"" : line.substr(colon + 2);
    if (key == L"Session ID") session->id = value;
    else if (key == L"User") session->user = value;
    else if (key == L"Remote user") session->remoteUser = value;
    else if (key == L"Computer") session->computer = value;
    else if (key == L"IP address") session->ipAddress = value;
    else if (key == L"Client certificate") session->certificate = value;
    else if (key == L"Connection") session->connection = value;
    else if (key == L"Started") session->started = value;
    else if (key == L"Ended") session->ended = value;
    else if (line == L"Screenshots:") inScreenshots = true;
  }
  return !session->id.empty();
}

static bool newerFirst(const Session &a, const Session &b)
{
  return a.started > b.started;
}

static void loadSessions()
{
  g_sessions.clear();
  WIN32_FIND_DATAW day;
  HANDLE dayFind = FindFirstFileW((g_folder + L"\\*").c_str(), &day);
  if (dayFind != INVALID_HANDLE_VALUE) {
    do {
      if (!(day.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || wcslen(day.cFileName) != 8) {
        continue;
      }
      std::wstring dayFolder = g_folder + L"\\" + day.cFileName;
      WIN32_FIND_DATAW file;
      HANDLE fileFind = FindFirstFileW((dayFolder + L"\\*.txt").c_str(), &file);
      if (fileFind == INVALID_HANDLE_VALUE) {
        continue;
      }
      do {
        Session session;
        if (readSession(dayFolder, dayFolder + L"\\" + file.cFileName, &session)) {
          g_sessions.push_back(session);
        }
      } while (FindNextFileW(fileFind, &file));
      FindClose(fileFind);
    } while (FindNextFileW(dayFind, &day));
    FindClose(dayFind);
  }
  std::sort(g_sessions.begin(), g_sessions.end(), newerFirst);
}

static void defaultFolder(std::wstring *folder)
{
  // The TightVNC key holds the setting until the service first starts after
  // the rename to SecureVNC.
  const wchar_t *keys[] = { L"SOFTWARE\\SecureVNC\\Server", L"SOFTWARE\\TightVNC\\Server" };
  for (int i = 0; i < 2; i++) {
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keys[i], 0,
                      KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
      continue;
    }
    wchar_t value[MAX_PATH];
    DWORD size = sizeof(value);
    DWORD type = 0;
    if (RegQueryValueExW(key, L"RecordingPath", NULL, &type, (LPBYTE)value, &size) == ERROR_SUCCESS &&
        type == REG_SZ && size > sizeof(wchar_t)) {
      value[MAX_PATH - 1] = 0;
      *folder = value;
      RegCloseKey(key);
      return;
    }
    RegCloseKey(key);
  }
  wchar_t programData[MAX_PATH];
  if (SHGetFolderPathW(NULL, CSIDL_COMMON_APPDATA, NULL, SHGFP_TYPE_CURRENT, programData) != S_OK) {
    wcscpy_s(programData, L"C:\\ProgramData");
  }
  *folder = std::wstring(programData) + L"\\vncrecordings";
}

//
// Session list (main window).
//

static void addColumn(int index, const wchar_t *title, int width)
{
  LVCOLUMNW column;
  memset(&column, 0, sizeof(column));
  column.mask = LVCF_TEXT | LVCF_WIDTH;
  column.pszText = (LPWSTR)title;
  column.cx = width;
  SendMessageW(g_list, LVM_INSERTCOLUMNW, index, (LPARAM)&column);
}

static void setCell(int row, int column, const std::wstring &text)
{
  LVITEMW item;
  memset(&item, 0, sizeof(item));
  item.mask = LVIF_TEXT;
  item.iItem = row;
  item.iSubItem = column;
  item.pszText = (LPWSTR)text.c_str();
  if (column == 0) {
    SendMessageW(g_list, LVM_INSERTITEMW, 0, (LPARAM)&item);
  } else {
    SendMessageW(g_list, LVM_SETITEMW, 0, (LPARAM)&item);
  }
}

static void fillList()
{
  SendMessageW(g_list, LVM_DELETEALLITEMS, 0, 0);
  for (size_t i = 0; i < g_sessions.size(); i++) {
    const Session &s = g_sessions[i];
    int row = (int)i;
    setCell(row, 0, s.started);
    setCell(row, 1, s.ended.empty() ? L"(in progress)" : s.ended.substr(0, 19));
    setCell(row, 2, s.user);
    setCell(row, 3, s.remoteUser);
    setCell(row, 4, s.computer);
    setCell(row, 5, s.ipAddress);
    setCell(row, 6, s.connection);
    setCell(row, 7, std::to_wstring((unsigned long long)s.screenshots.size()));
    setCell(row, 8, s.certificate);
    setCell(row, 9, s.id);
  }
  std::wstring label = L"Recordings in " + g_folder + L": " +
                       std::to_wstring((unsigned long long)g_sessions.size()) + L" sessions. " +
                       L"Double-click a session (or press Enter) to replay it.";
  if (!fileExists(g_folder)) {
    label = L"No recordings: " + g_folder + L" does not exist (is session recording enabled?)";
  }
  SetWindowTextW(g_folderLabel, label.c_str());
}

static void refresh()
{
  HCURSOR old = SetCursor(LoadCursor(NULL, IDC_WAIT));
  loadSessions();
  fillList();
  SetCursor(old);
}

static void openSlideshow(const Session *session);

static void openSelectedSession()
{
  int row = (int)SendMessageW(g_list, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED);
  if (row < 0 || row >= (int)g_sessions.size()) {
    return;
  }
  if (g_sessions[row].screenshots.empty()) {
    MessageBoxW(g_main, L"This session has no screenshots.", APP_TITLE, MB_OK | MB_ICONINFORMATION);
    return;
  }
  openSlideshow(&g_sessions[row]);
}

static void changeFolder()
{
  wchar_t path[MAX_PATH];
  path[0] = 0;
  BROWSEINFOW info;
  memset(&info, 0, sizeof(info));
  info.hwndOwner = g_main;
  info.pszDisplayName = path;
  info.lpszTitle = L"Choose the session recordings folder";
  info.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
  LPITEMIDLIST item = SHBrowseForFolderW(&info);
  if (item == NULL) {
    return;
  }
  if (SHGetPathFromIDListW(item, path)) {
    g_folder = path;
    refresh();
  }
  CoTaskMemFree(item);
}

static void layoutMain()
{
  RECT rc;
  GetClientRect(g_main, &rc);
  int width = rc.right - rc.left;
  int height = rc.bottom - rc.top;
  MoveWindow(g_folderLabel, 10, 12, width - 260, 20, TRUE);
  MoveWindow(g_folderButton, width - 240, 8, 120, 26, TRUE);
  MoveWindow(g_refreshButton, width - 112, 8, 100, 26, TRUE);
  MoveWindow(g_list, 10, 42, width - 20, height - 52, TRUE);
}

static LRESULT CALLBACK mainProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
  switch (msg) {
  case WM_CREATE:
    {
      HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
      g_folderLabel = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_ENDELLIPSIS,
                                    0, 0, 0, 0, hwnd, (HMENU)ID_FOLDER_LABEL, g_instance, NULL);
      g_folderButton = CreateWindowW(L"BUTTON", L"Change folder...", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                     0, 0, 0, 0, hwnd, (HMENU)ID_CHANGE_FOLDER, g_instance, NULL);
      g_refreshButton = CreateWindowW(L"BUTTON", L"Refresh", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                      0, 0, 0, 0, hwnd, (HMENU)ID_REFRESH, g_instance, NULL);
      g_list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                               WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL |
                               LVS_SHOWSELALWAYS,
                               0, 0, 0, 0, hwnd, (HMENU)ID_LIST, g_instance, NULL);
      SendMessageW(g_list, LVM_SETEXTENDEDLISTVIEWSTYLE, 0,
                   LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
      SendMessageW(g_folderLabel, WM_SETFONT, (WPARAM)font, TRUE);
      SendMessageW(g_folderButton, WM_SETFONT, (WPARAM)font, TRUE);
      SendMessageW(g_refreshButton, WM_SETFONT, (WPARAM)font, TRUE);
      addColumn(0, L"Started", 130);
      addColumn(1, L"Ended", 130);
      addColumn(2, L"User", 150);
      addColumn(3, L"Remote user", 150);
      addColumn(4, L"Computer", 170);
      addColumn(5, L"IP address", 110);
      addColumn(6, L"Connection", 150);
      addColumn(7, L"Screenshots", 80);
      addColumn(8, L"Client certificate", 220);
      addColumn(9, L"Session ID", 260);
    }
    return 0;
  case WM_SIZE:
    layoutMain();
    return 0;
  case WM_COMMAND:
    if (LOWORD(wParam) == ID_REFRESH) refresh();
    else if (LOWORD(wParam) == ID_CHANGE_FOLDER) changeFolder();
    return 0;
  case WM_NOTIFY:
    {
      NMHDR *hdr = (NMHDR *)lParam;
      if (hdr->idFrom == ID_LIST && (hdr->code == NM_DBLCLK || hdr->code == NM_RETURN)) {
        openSelectedSession();
      }
    }
    return 0;
  case WM_DESTROY:
    PostQuitMessage(0);
    return 0;
  }
  return DefWindowProcW(hwnd, msg, wParam, lParam);
}

//
// Slideshow.
//

static void setPlaying(bool playing)
{
  g_playing = playing;
  if (playing) {
    SetTimer(g_show, ID_PLAY_TIMER, PLAY_INTERVAL_MS, NULL);
  } else {
    KillTimer(g_show, ID_PLAY_TIMER);
  }
  SetWindowTextW(g_playButton, playing ? L"Pause" : L"Play");
}

static void showImage(size_t index)
{
  if (g_showSession == 0 || g_showSession->screenshots.empty()) {
    return;
  }
  if (index >= g_showSession->screenshots.size()) {
    index = g_showSession->screenshots.size() - 1;
  }
  g_showIndex = index;
  delete g_image;
  const Screenshot &shot = g_showSession->screenshots[index];
  g_image = Gdiplus::Image::FromFile(shot.path.c_str());
  SendMessageW(g_slider, TBM_SETPOS, TRUE, (LPARAM)index);
  std::wstring caption = std::to_wstring((unsigned long long)index + 1) + L" / " +
                         std::to_wstring((unsigned long long)g_showSession->screenshots.size()) +
                         L"     " + shot.time + L"     " + shot.reason;
  SetWindowTextW(g_caption, caption.c_str());
  std::wstring who = g_showSession->user;
  if (!g_showSession->remoteUser.empty() && g_showSession->remoteUser[0] != L'(') {
    who += L" (remote user " + g_showSession->remoteUser + L")";
  }
  std::wstring title = std::wstring(APP_TITLE) + L" - " + who + L" from " +
                       g_showSession->computer + L" (" + g_showSession->ipAddress + L"), " +
                       g_showSession->started;
  SetWindowTextW(g_show, title.c_str());
  InvalidateRect(g_show, NULL, FALSE);
}

static void step(int delta)
{
  if (g_showSession == 0) {
    return;
  }
  long long next = (long long)g_showIndex + delta;
  long long last = (long long)g_showSession->screenshots.size() - 1;
  if (next < 0) next = 0;
  if (next > last) next = last;
  showImage((size_t)next);
}

// Keys work wherever the focus is in the slideshow window.
static bool handleSlideshowKey(UINT key)
{
  switch (key) {
  case VK_RIGHT: case VK_DOWN: case VK_SPACE: case VK_NEXT:
    setPlaying(false); step(1); return true;
  case VK_LEFT: case VK_UP: case VK_BACK: case VK_PRIOR:
    setPlaying(false); step(-1); return true;
  case VK_HOME:
    setPlaying(false); showImage(0); return true;
  case VK_END:
    setPlaying(false); showImage(g_showSession->screenshots.size() - 1); return true;
  case VK_RETURN:
    setPlaying(!g_playing); return true;
  case VK_ESCAPE:
    DestroyWindow(g_show); return true;
  }
  return false;
}

static const int CONTROLS_HEIGHT = 44;

static void layoutSlideshow()
{
  RECT rc;
  GetClientRect(g_show, &rc);
  int width = rc.right;
  int top = rc.bottom - CONTROLS_HEIGHT + 8;
  MoveWindow(g_previousButton, 10, top, 70, 28, TRUE);
  MoveWindow(g_playButton, 86, top, 70, 28, TRUE);
  MoveWindow(g_nextButton, 162, top, 70, 28, TRUE);
  MoveWindow(g_slider, 240, top, width / 2 - 240 > 150 ? width / 2 - 240 : 150, 28, TRUE);
  int captionLeft = width / 2 > 390 ? width / 2 + 6 : 396;
  MoveWindow(g_caption, captionLeft, top + 6, width - captionLeft - 10, 20, TRUE);
  InvalidateRect(g_show, NULL, FALSE);
}

static void paintSlideshow(HDC hdc)
{
  RECT rc;
  GetClientRect(g_show, &rc);
  int width = rc.right;
  int height = rc.bottom - CONTROLS_HEIGHT;
  if (width <= 0 || height <= 0) {
    return;
  }
  // Draw off screen, then copy: no flicker while playing.
  HDC memory = CreateCompatibleDC(hdc);
  HBITMAP bitmap = CreateCompatibleBitmap(hdc, width, height);
  HGDIOBJ old = SelectObject(memory, bitmap);
  {
    Gdiplus::Graphics g(memory);
    g.Clear(Gdiplus::Color(255, 32, 34, 37));
    if (g_image != 0 && g_image->GetLastStatus() == Gdiplus::Ok && g_image->GetWidth() > 0) {
      double scaleX = (double)width / g_image->GetWidth();
      double scaleY = (double)height / g_image->GetHeight();
      double scale = scaleX < scaleY ? scaleX : scaleY;
      int w = (int)(g_image->GetWidth() * scale);
      int h = (int)(g_image->GetHeight() * scale);
      g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
      g.DrawImage(g_image, (width - w) / 2, (height - h) / 2, w, h);
    } else {
      Gdiplus::Font font(L"Segoe UI", 12);
      Gdiplus::SolidBrush brush(Gdiplus::Color(255, 220, 220, 220));
      g.DrawString(L"Cannot open this screenshot.", -1, &font, Gdiplus::PointF(20, 20), &brush);
    }
  }
  BitBlt(hdc, 0, 0, width, height, memory, 0, 0, SRCCOPY);
  SelectObject(memory, old);
  DeleteObject(bitmap);
  DeleteDC(memory);
}

static LRESULT CALLBACK slideshowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
  switch (msg) {
  case WM_CREATE:
    {
      HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
      g_previousButton = CreateWindowW(L"BUTTON", L"< Previous", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                       0, 0, 0, 0, hwnd, (HMENU)ID_PREVIOUS, g_instance, NULL);
      g_playButton = CreateWindowW(L"BUTTON", L"Play", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                   0, 0, 0, 0, hwnd, (HMENU)ID_PLAY, g_instance, NULL);
      g_nextButton = CreateWindowW(L"BUTTON", L"Next >", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                                   0, 0, 0, 0, hwnd, (HMENU)ID_NEXT, g_instance, NULL);
      g_slider = CreateWindowW(TRACKBAR_CLASSW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | TBS_HORZ | TBS_NOTICKS,
                               0, 0, 0, 0, hwnd, (HMENU)ID_SLIDER, g_instance, NULL);
      g_caption = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_ENDELLIPSIS,
                                0, 0, 0, 0, hwnd, (HMENU)ID_CAPTION, g_instance, NULL);
      SendMessageW(g_previousButton, WM_SETFONT, (WPARAM)font, TRUE);
      SendMessageW(g_playButton, WM_SETFONT, (WPARAM)font, TRUE);
      SendMessageW(g_nextButton, WM_SETFONT, (WPARAM)font, TRUE);
      SendMessageW(g_caption, WM_SETFONT, (WPARAM)font, TRUE);
    }
    return 0;
  case WM_SIZE:
    layoutSlideshow();
    return 0;
  case WM_ERASEBKGND:
    return 1;
  case WM_PAINT:
    {
      PAINTSTRUCT ps;
      HDC hdc = BeginPaint(hwnd, &ps);
      paintSlideshow(hdc);
      RECT rc;
      GetClientRect(hwnd, &rc);
      rc.top = rc.bottom - CONTROLS_HEIGHT;
      FillRect(hdc, &rc, GetSysColorBrush(COLOR_BTNFACE));
      EndPaint(hwnd, &ps);
    }
    return 0;
  case WM_CTLCOLORSTATIC:
    SetBkColor((HDC)wParam, GetSysColor(COLOR_BTNFACE));
    return (LRESULT)GetSysColorBrush(COLOR_BTNFACE);
  case WM_COMMAND:
    switch (LOWORD(wParam)) {
    case ID_PREVIOUS: setPlaying(false); step(-1); break;
    case ID_NEXT: setPlaying(false); step(1); break;
    case ID_PLAY:
      if (!g_playing && g_showIndex + 1 >= g_showSession->screenshots.size()) {
        showImage(0);
      }
      setPlaying(!g_playing);
      break;
    }
    SetFocus(hwnd);
    return 0;
  case WM_HSCROLL:
    if ((HWND)lParam == g_slider) {
      size_t pos = (size_t)SendMessageW(g_slider, TBM_GETPOS, 0, 0);
      if (pos != g_showIndex) {
        setPlaying(false);
        showImage(pos);
      }
    }
    return 0;
  case WM_TIMER:
    if (wParam == ID_PLAY_TIMER) {
      if (g_showIndex + 1 >= g_showSession->screenshots.size()) {
        setPlaying(false);
      } else {
        step(1);
      }
    }
    return 0;
  case WM_DESTROY:
    KillTimer(hwnd, ID_PLAY_TIMER);
    g_playing = false;
    delete g_image;
    g_image = 0;
    g_show = 0;
    g_showSession = 0;
    SetFocus(g_list);
    return 0;
  }
  return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static void openSlideshow(const Session *session)
{
  if (g_show != 0) {
    DestroyWindow(g_show);
  }
  g_showSession = session;
  g_showIndex = 0;
  g_playing = false;
  g_show = CreateWindowExW(0, L"SecureVNCRecordingSlideshow", APP_TITLE,
                           WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                           CW_USEDEFAULT, CW_USEDEFAULT, 1280, 800, g_main, NULL, g_instance, NULL);
  SendMessageW(g_slider, TBM_SETRANGEMIN, FALSE, 0);
  SendMessageW(g_slider, TBM_SETRANGEMAX, TRUE, (LPARAM)(session->screenshots.size() - 1));
  ShowWindow(g_show, SW_SHOWMAXIMIZED);
  showImage(0);
  SetFocus(g_show);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, LPWSTR commandLine, int show)
{
  SafeDllSearch::restrict(); // System DLLs from the system folder only.
  g_instance = instance;
  INITCOMMONCONTROLSEX controls = { sizeof(controls), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES };
  InitCommonControlsEx(&controls);
  CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
  Gdiplus::GdiplusStartupInput gdiplusInput;
  ULONG_PTR gdiplusToken;
  Gdiplus::GdiplusStartup(&gdiplusToken, &gdiplusInput, NULL);

  std::wstring argument = trim(commandLine);
  if (argument.size() >= 2 && argument[0] == L'"') {
    argument = argument.substr(1, argument.find(L'"', 1) - 1);
  }
  if (!argument.empty()) {
    g_folder = argument;
  } else {
    defaultFolder(&g_folder);
  }

  WNDCLASSEXW wc;
  memset(&wc, 0, sizeof(wc));
  wc.cbSize = sizeof(wc);
  wc.hInstance = instance;
  wc.hCursor = LoadCursor(NULL, IDC_ARROW);
  wc.hIcon = LoadIcon(instance, MAKEINTRESOURCE(1));  // the SecureVNC shield
  wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
  wc.lpfnWndProc = mainProc;
  wc.lpszClassName = L"SecureVNCRecordingsViewer";
  RegisterClassExW(&wc);
  wc.lpfnWndProc = slideshowProc;
  wc.hbrBackground = NULL;
  wc.lpszClassName = L"SecureVNCRecordingSlideshow";
  RegisterClassExW(&wc);

  g_main = CreateWindowExW(0, L"SecureVNCRecordingsViewer", APP_TITLE, WS_OVERLAPPEDWINDOW,
                           CW_USEDEFAULT, CW_USEDEFAULT, 1200, 640, NULL, NULL, instance, NULL);
  ShowWindow(g_main, show);
  refresh();
  SetFocus(g_list);

  MSG msg;
  while (GetMessageW(&msg, NULL, 0, 0) > 0) {
    // Slideshow keys work whichever of its controls has the focus.
    if (msg.message == WM_KEYDOWN && g_show != 0 &&
        (msg.hwnd == g_show || IsChild(g_show, msg.hwnd)) &&
        handleSlideshowKey((UINT)msg.wParam)) {
      continue;
    }
    // Enter on the list opens the session (dialog navigation would eat it).
    if (msg.message == WM_KEYDOWN && msg.hwnd == g_list && msg.wParam == VK_RETURN) {
      openSelectedSession();
      continue;
    }
    if (GetActiveWindow() == g_main && IsDialogMessageW(g_main, &msg)) {
      continue;
    }
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }
  Gdiplus::GdiplusShutdown(gdiplusToken);
  CoUninitialize();
  return 0;
}
