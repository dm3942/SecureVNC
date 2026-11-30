// Copyright (C) 2011,2012 GlavSoft LLC.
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

#include "ViewerSspiAuthHandler.h"

#include <wincred.h>
#include <dpapi.h>

#include "thread/LocalMutex.h"
#include "thread/AutoLock.h"

#pragma comment(lib, "credui.lib")
#pragma comment(lib, "crypt32.lib")

// A password kept in memory only encrypted for this process
// (CryptProtectMemory needs whole blocks).
void ViewerSspiAuthHandler::protectPassword(const StringStorage *password,
                                            std::vector<BYTE> *out)
{
  size_t bytes = (password->getLength() + 1) * sizeof(TCHAR);
  size_t blocks = (bytes + CRYPTPROTECTMEMORY_BLOCK_SIZE - 1) / CRYPTPROTECTMEMORY_BLOCK_SIZE;
  out->assign(blocks * CRYPTPROTECTMEMORY_BLOCK_SIZE, 0);
  memcpy(&out->front(), password->getString(), bytes);
  if (!CryptProtectMemory(&out->front(), (DWORD)out->size(), CRYPTPROTECTMEMORY_SAME_PROCESS)) {
    SecureZeroMemory(&out->front(), out->size());
    out->clear();
  }
}

bool ViewerSspiAuthHandler::unprotectPassword(const std::vector<BYTE> *in,
                                              StringStorage *password)
{
  if (in->empty()) {
    return false;
  }
  std::vector<BYTE> copy(*in);
  bool ok = CryptUnprotectMemory(&copy.front(), (DWORD)copy.size(),
                                 CRYPTPROTECTMEMORY_SAME_PROCESS) != FALSE;
  if (ok) {
    copy[copy.size() - 1] = 0;
    copy[copy.size() - 2] = 0;
    password->setString((const TCHAR *)&copy.front());
  }
  SecureZeroMemory(&copy.front(), copy.size());
  return ok;
}

static void wipe(std::vector<BYTE> *bytes)
{
  if (!bytes->empty()) {
    SecureZeroMemory(&bytes->front(), bytes->size());
    bytes->clear();
  }
}

static LocalMutex s_presetLock;
static StringStorage s_presetHost;
static StringStorage s_presetUser;
static std::vector<BYTE> s_presetPassword;

void ViewerSspiAuthHandler::presetCredentials(const StringStorage *host,
                                              const StringStorage *userName,
                                              const std::vector<BYTE> *protectedPassword)
{
  AutoLock al(&s_presetLock);
  s_presetHost = *host;
  s_presetUser = *userName;
  wipe(&s_presetPassword);
  s_presetPassword = *protectedPassword;
}

void ViewerSspiAuthHandler::clearPresetCredentials()
{
  AutoLock al(&s_presetLock);
  s_presetHost.setString(_T(""));
  s_presetUser.setString(_T(""));
  wipe(&s_presetPassword);
}

bool ViewerSspiAuthHandler::takePresetCredentials(const StringStorage *host,
                                                  StringStorage *userName,
                                                  std::vector<BYTE> *protectedPassword)
{
  AutoLock al(&s_presetLock);
  if (s_presetUser.isEmpty() || !s_presetHost.isEqualTo(host)) {
    return false;
  }
  *userName = s_presetUser;
  *protectedPassword = s_presetPassword;
  s_presetUser.setString(_T(""));
  s_presetHost.setString(_T(""));
  wipe(&s_presetPassword);
  return true;
}

// The prompt opens from the connection thread or after a window closed, so
// Windows may not let it take the foreground: on activation, bring it to
// the front with the input of the window that has the foreground now.
static HHOOK s_focusHook = 0;
static HWND s_prompt = 0;
static UINT_PTR s_focusTimer = 0;
static int s_focusTries = 0;

// The prompt's fields: the user name is the Edit inside the combo box of
// the credential control, the password the Edit with ES_PASSWORD. (The
// message at the top is a read-only Edit too.)
struct PromptFields
{
  HWND userName;
  HWND password;
};

static BOOL CALLBACK findPromptFields(HWND child, LPARAM param)
{
  PromptFields *fields = (PromptFields *)param;
  TCHAR className[32];
  TCHAR parentClass[32];
  if (GetClassName(child, className, 32) == 0 || _tcsicmp(className, _T("Edit")) != 0 ||
      !IsWindowVisible(child) || !IsWindowEnabled(child)) {
    return TRUE;
  }
  if (GetClassName(GetParent(child), parentClass, 32) == 0) {
    return TRUE;
  }
  LONG style = GetWindowLong(child, GWL_STYLE);
  if (fields->userName == 0 && _tcsicmp(parentClass, _T("ComboBox")) == 0) {
    fields->userName = child;
  } else if (fields->password == 0 && (style & ES_PASSWORD) != 0 && (style & ES_READONLY) == 0) {
    fields->password = child;
  }
  return TRUE;
}

// Brings the prompt to the front, with the input of the window that has the
// foreground now (Windows does not let a background process take it).
static void bringToFront(HWND window)
{
  HWND foreground = GetForegroundWindow();
  if (foreground == window) {
    return;
  }
  DWORD foregroundThread = foreground != 0 ? GetWindowThreadProcessId(foreground, 0) : 0;
  DWORD thisThread = GetCurrentThreadId();
  bool attached = foregroundThread != 0 && foregroundThread != thisThread &&
                  AttachThreadInput(thisThread, foregroundThread, TRUE) != FALSE;
  ShowWindow(window, SW_SHOW);
  BringWindowToTop(window);
  SetForegroundWindow(window);
  if (attached) {
    AttachThreadInput(thisThread, foregroundThread, FALSE);
  }
}

// Runs from the prompt's own message loop once it is shown: front, then the
// cursor in the field to type in. Tries for about two seconds.
static VOID CALLBACK focusPromptLater(HWND, UINT, UINT_PTR, DWORD)
{
  HWND prompt = s_prompt;
  bool done = false;
  if (prompt != 0 && IsWindow(prompt) && IsWindowVisible(prompt)) {
    bringToFront(prompt);
    // The cursor in the user name field, or in the password field when the
    // name is already there.
    PromptFields fields = { 0, 0 };
    EnumChildWindows(prompt, findPromptFields, (LPARAM)&fields);
    HWND edit = fields.userName;
    if (edit != 0 && GetWindowTextLength(edit) > 0 && fields.password != 0) {
      edit = fields.password;
    }
    if (edit != 0) {
      SetFocus(edit);
      // Like a click into it: the caret at the end of any name already there.
      int length = GetWindowTextLength(edit);
      SendMessage(edit, EM_SETSEL, length, length);
    }
    done = GetForegroundWindow() == prompt && (edit == 0 || GetFocus() == edit);
  }
  if (done || ++s_focusTries >= 20) {
    KillTimer(0, s_focusTimer);
    s_focusTimer = 0;
  }
}

static LRESULT CALLBACK focusPrompt(int code, WPARAM wParam, LPARAM lParam)
{
  if (code == HCBT_ACTIVATE && s_prompt == 0) {
    // The prompt's first activation: it is not shown yet, so act a moment
    // later from its message loop.
    s_prompt = (HWND)wParam;
    s_focusTries = 0;
    s_focusTimer = SetTimer(0, 0, 100, focusPromptLater);
  }
  return CallNextHookEx(s_focusHook, code, wParam, lParam);
}

bool ViewerSspiAuthHandler::takeTypedCredentials(StringStorage *userName,
                                                 std::vector<BYTE> *protectedPassword)
{
  if (m_typedUser.isEmpty() || m_typedPassword.empty()) {
    return false;
  }
  *userName = m_typedUser;
  m_typedUser.setString(_T(""));
  *protectedPassword = m_typedPassword;
  wipe(&m_typedPassword);
  return true;
}

ViewerSspiAuthHandler::ViewerSspiAuthHandler(ConnectionData *connectionData,
                                             ConnectionConfig *connectionConfig)
: m_connectionData(connectionData),
  m_connectionConfig(connectionConfig)
{
}

bool ViewerSspiAuthHandler::isPassthroughAllowed()
{
  return m_connectionConfig->isPassthroughLogon();
}

ViewerSspiAuthHandler::~ViewerSspiAuthHandler()
{
  wipe(&m_typedPassword);
}

void ViewerSspiAuthHandler::getServerHost(StringStorage *host)
{
  m_connectionData->getReducedHost(host);
}

bool ViewerSspiAuthHandler::askForCredentials(const StringStorage *reason,
                                              StringStorage *userName,
                                              StringStorage *password)
{
  StringStorage host;
  m_connectionData->getReducedHost(&host);

  StringStorage message;
  message.format(_T("Enter Windows credentials for %s: DOMAIN\\user, ")
                 _T("user@domain, or COMPUTER\\user (or .\\user) for an ")
                 _T("account on that computer."),
                 host.getString());
  if (!reason->isEmpty()) {
    StringStorage withReason;
    withReason.format(_T("%s\n\n%s"), reason->getString(), message.getString());
    message = withReason;
  }

  if (!promptForCredentials(&host, message.getString(), userName, password)) {
    return false;
  }
  m_typedUser = *userName;
  wipe(&m_typedPassword);
  protectPassword(password, &m_typedPassword);
  return true;
}

bool ViewerSspiAuthHandler::promptForCredentials(const StringStorage *host, const TCHAR *message,
                                                 StringStorage *userName,
                                                 StringStorage *password)
{
  // A hidden topmost owner in the middle of the screen keeps the prompt
  // visible and centered; the hook gives it the foreground and focus.
  HWND owner = CreateWindowEx(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, _T("STATIC"), _T(""),
                              WS_POPUP,
                              GetSystemMetrics(SM_CXSCREEN) / 2,
                              GetSystemMetrics(SM_CYSCREEN) / 2,
                              0, 0, NULL, NULL, GetModuleHandle(NULL), NULL);
  if (owner != NULL) {
    SetForegroundWindow(owner);
  }

  CREDUI_INFO info;
  memset(&info, 0, sizeof(info));
  info.cbSize = sizeof(info);
  info.hwndParent = owner;
  info.pszMessageText = message;
  info.pszCaptionText = _T("SecureVNC Viewer: Windows Logon");

  // CredUI allows passwords of up to CREDUI_MAX_PASSWORD_LENGTH (256) characters.
  TCHAR user[CREDUI_MAX_USERNAME_LENGTH + 1];
  TCHAR pass[CREDUI_MAX_PASSWORD_LENGTH + 1];
  memset(user, 0, sizeof(user));
  memset(pass, 0, sizeof(pass));
  _tcsncpy_s(user, CREDUI_MAX_USERNAME_LENGTH + 1, userName->getString(), _TRUNCATE);
  BOOL save = FALSE;

  s_prompt = 0;
  s_focusHook = SetWindowsHookEx(WH_CBT, focusPrompt, NULL, GetCurrentThreadId());
  DWORD result = CredUIPromptForCredentials(&info, host->getString(), NULL, 0,
                                            user, CREDUI_MAX_USERNAME_LENGTH + 1,
                                            pass, CREDUI_MAX_PASSWORD_LENGTH + 1,
                                            &save,
                                            CREDUI_FLAGS_GENERIC_CREDENTIALS |
                                            CREDUI_FLAGS_ALWAYS_SHOW_UI |
                                            CREDUI_FLAGS_DO_NOT_PERSIST);
  if (s_focusHook != 0) {
    UnhookWindowsHookEx(s_focusHook);
    s_focusHook = 0;
  }
  if (s_focusTimer != 0) {
    KillTimer(0, s_focusTimer);
    s_focusTimer = 0;
  }
  s_prompt = 0;
  if (owner != NULL) {
    DestroyWindow(owner);
  }
  if (result != NO_ERROR) {
    SecureZeroMemory(pass, sizeof(pass));
    if (result == ERROR_CANCELLED) {
      return false;
    }
    // Anything else means the prompt could not be shown: say so rather
    // than closing as if the user had canceled.
    StringStorage error;
    error.format(_T("Cannot show the Windows logon prompt (error %u)"),
                 (unsigned int)result);
    throw AuthException(error.getString());
  }
  userName->setString(user);
  password->setString(pass);
  SecureZeroMemory(pass, sizeof(pass));
  return true;
}
