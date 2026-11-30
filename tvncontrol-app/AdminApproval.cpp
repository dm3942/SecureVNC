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

#include "AdminApproval.h"
#include "tvnserver-app/NamingDefs.h"

#include <wincred.h>
#include <vector>

#pragma comment(lib, "credui.lib")
#pragma comment(lib, "advapi32.lib")

bool AdminApproval::askForCredentials(const StringStorage *reason,
                                      StringStorage *userName, StringStorage *password)
{
  StringStorage message(_T("Changing the SecureVNC Server settings needs a member of ")
                        _T("the local group SecureVNC Admins (while it has no members, of ")
                        _T("the local Administrators group). Enter such an account ")
                        _T("(DOMAIN\\user, user@domain or .\\user)."));
  if (!reason->isEmpty()) {
    StringStorage withReason;
    withReason.format(_T("%s\n\n%s"), reason->getString(), message.getString());
    message = withReason;
  }

  // Keep the prompt in front of the settings window and centered.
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
  info.pszMessageText = message.getString();
  info.pszCaptionText = _T("SecureVNC Server: Administrator Approval");

  TCHAR user[CREDUI_MAX_USERNAME_LENGTH + 1];
  TCHAR pass[CREDUI_MAX_PASSWORD_LENGTH + 1];
  memset(user, 0, sizeof(user));
  memset(pass, 0, sizeof(pass));
  BOOL save = FALSE;
  DWORD result = CredUIPromptForCredentials(&info, _T("SecureVNC Server"), NULL, 0,
                                            user, CREDUI_MAX_USERNAME_LENGTH + 1,
                                            pass, CREDUI_MAX_PASSWORD_LENGTH + 1,
                                            &save,
                                            CREDUI_FLAGS_GENERIC_CREDENTIALS |
                                            CREDUI_FLAGS_ALWAYS_SHOW_UI |
                                            CREDUI_FLAGS_DO_NOT_PERSIST);
  if (owner != NULL) {
    DestroyWindow(owner);
  }
  if (result != NO_ERROR) {
    SecureZeroMemory(pass, sizeof(pass));
    return false;
  }
  userName->setString(user);
  password->setString(pass);
  SecureZeroMemory(pass, sizeof(pass));
  return true;
}

typedef BOOL (WINAPI *GetNamedPipeServerProcessIdFn)(HANDLE, PULONG);
typedef BOOL (WINAPI *QueryFullProcessImageNameFn)(HANDLE, DWORD, LPWSTR, PDWORD);

static bool getProcessUser(HANDLE process, std::vector<UINT8> *sid)
{
  HANDLE token = NULL;
  if (!OpenProcessToken(process, TOKEN_QUERY, &token)) {
    return false;
  }
  DWORD size = 0;
  GetTokenInformation(token, TokenUser, NULL, 0, &size);
  std::vector<UINT8> buffer(size > 0 ? size : 1);
  bool ok = size > 0 &&
            GetTokenInformation(token, TokenUser, &buffer.front(), size, &size) != 0;
  CloseHandle(token);
  if (!ok) {
    return false;
  }
  PSID userSid = ((TOKEN_USER *)&buffer.front())->User.Sid;
  sid->assign((UINT8 *)userSid, (UINT8 *)userSid + GetLengthSid(userSid));
  return true;
}

bool AdminApproval::isTrustedServer(HANDLE pipe, bool service, StringStorage *problem)
{
  HMODULE kernel = GetModuleHandle(_T("kernel32.dll"));
  GetNamedPipeServerProcessIdFn getServerPid = (GetNamedPipeServerProcessIdFn)
    GetProcAddress(kernel, "GetNamedPipeServerProcessId");
  QueryFullProcessImageNameFn queryImageName = (QueryFullProcessImageNameFn)
    GetProcAddress(kernel, "QueryFullProcessImageNameW");
  if (getServerPid == 0 || queryImageName == 0) {
    // Windows XP: these checks are not available.
    return true;
  }
  ULONG serverPid = 0;
  if (!getServerPid(pipe, &serverPid)) {
    problem->setString(_T("Cannot identify the program behind the control connection."));
    return false;
  }

  if (service) {
    // Only the service control manager starts the real service.
    SC_HANDLE manager = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE handle = manager != NULL ?
      OpenService(manager, ServiceNames::SERVICE_NAME, SERVICE_QUERY_STATUS) : NULL;
    SERVICE_STATUS_PROCESS status;
    DWORD needed = 0;
    bool ok = handle != NULL &&
              QueryServiceStatusEx(handle, SC_STATUS_PROCESS_INFO, (LPBYTE)&status,
                                   sizeof(status), &needed) &&
              status.dwProcessId == serverPid;
    if (handle != NULL) CloseServiceHandle(handle);
    if (manager != NULL) CloseServiceHandle(manager);
    if (!ok) {
      problem->setString(_T("The control connection does not belong to the SecureVNC service."));
    }
    return ok;
  }

  // Application mode: the same program file, running as the same user.
  // PROCESS_QUERY_LIMITED_INFORMATION also works when the server runs elevated.
  HANDLE process = OpenProcess(0x1000, FALSE, serverPid);
  if (process == NULL) {
    problem->setString(_T("Cannot check the program behind the control connection."));
    return false;
  }
  WCHAR serverPath[MAX_PATH * 2];
  DWORD serverPathSize = sizeof(serverPath) / sizeof(WCHAR);
  WCHAR ownPath[MAX_PATH * 2];
  bool samePath = queryImageName(process, 0, serverPath, &serverPathSize) &&
                  GetModuleFileNameW(NULL, ownPath, sizeof(ownPath) / sizeof(WCHAR)) > 0 &&
                  _wcsicmp(serverPath, ownPath) == 0;
  std::vector<UINT8> serverUser;
  std::vector<UINT8> ownUser;
  bool sameUser = getProcessUser(process, &serverUser) &&
                  getProcessUser(GetCurrentProcess(), &ownUser) &&
                  serverUser == ownUser;
  CloseHandle(process);
  if (!samePath || !sameUser) {
    problem->setString(_T("The control connection does not belong to the SecureVNC Server."));
    return false;
  }
  return true;
}
