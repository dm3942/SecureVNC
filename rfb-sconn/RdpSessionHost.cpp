// Copyright (C) 2026 SecureVNC contributors.
//
//-------------------------------------------------------------------------
// This file is part of SecureVNC, based on TightVNC.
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

#include "RdpSessionHost.h"
#include "thread/AutoLock.h"
#include "thread/LocalMutex.h"
#include "win-system/SessionSelector.h"
#include "win-system/RdpControl.h"
#include "util/Utf8StringStorage.h"

#include <winsock2.h>
#include <list>
#include <memory>
#include <string>
#include <thread>
#include <vector>

const TCHAR RdpSessionHost::HOST_KEY[] = _T("-rdpsessionhost");

// The size of sessions SecureVNC signs in to.
static const long SESSION_WIDTH = 1920;
static const long SESSION_HEIGHT = 1080;
// How long Windows may take to sign someone in, and then to show the session.
static const DWORD SIGN_IN_TIMEOUT_MS = 90 * 1000;
static const DWORD SESSION_TIMEOUT_MS = 20 * 1000;
// A hidden connection nobody views any more is disconnected after this.
static const DWORD UNUSED_TIMEOUT_MS = 2 * 60 * 1000;

// Vista and later; this build's headers target Windows XP.
struct StartupInfoEx
{
  STARTUPINFO StartupInfo;
  void *lpAttributeList;
};
static const DWORD EXTENDED_STARTUPINFO = 0x00080000;
static const DWORD_PTR ATTRIBUTE_HANDLE_LIST = 0x00020002;
typedef BOOL (WINAPI *InitializeAttributeList)(void *, DWORD, DWORD, SIZE_T *);
typedef BOOL (WINAPI *UpdateAttribute)(void *, DWORD, DWORD_PTR, void *, SIZE_T, void *,
                                       SIZE_T *);
typedef void (WINAPI *DeleteAttributeList)(void *);

unsigned short RdpSessionHost::getRdpPort()
{
  HKEY key;
  DWORD port = 3389;
  if (RegOpenKeyEx(HKEY_LOCAL_MACHINE,
                   _T("SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp"),
                   0, KEY_READ, &key) == ERROR_SUCCESS) {
    DWORD value = 0;
    DWORD size = sizeof(value);
    DWORD type = 0;
    if (RegQueryValueEx(key, _T("PortNumber"), 0, &type, (LPBYTE)&value, &size) ==
          ERROR_SUCCESS && type == REG_DWORD && value > 0 && value < 65536) {
      port = value;
    }
    RegCloseKey(key);
  }
  return (unsigned short)port;
}

static bool remoteDesktopAllowed()
{
  HKEY key;
  DWORD deny = 0;
  if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, _T("SYSTEM\\CurrentControlSet\\Control\\Terminal Server"),
                   0, KEY_READ, &key) == ERROR_SUCCESS) {
    DWORD size = sizeof(deny);
    DWORD type = 0;
    if (RegQueryValueEx(key, _T("fDenyTSConnections"), 0, &type, (LPBYTE)&deny, &size) !=
          ERROR_SUCCESS || type != REG_DWORD) {
      deny = 0;
    }
    RegCloseKey(key);
  }
  return deny == 0;
}

static bool remoteDesktopListening(unsigned short port)
{
  SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s == INVALID_SOCKET) {
    return false;
  }
  sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(RdpControl::LOCAL_ADDRESS);
  bool ok = connect(s, (sockaddr *)&addr, sizeof(addr)) == 0;
  closesocket(s);
  return ok;
}

//
// The service's side.
//

namespace {

struct Host
{
  enum State { STARTING, LOGGED_IN, ENDED };

  Host() : process(0), toHost(0), fromHost(0), state(STARTING), changed(0), lastUsed(0),
           stopping(false), log(0) {}

  std::vector<BYTE> sid;
  StringStorage account;
  HANDLE process;
  HANDLE toHost;
  HANDLE fromHost;
  State state;
  StringStorage message;
  HANDLE changed;
  DWORD lastUsed;
  bool stopping;
  LogWriter *log;
};

LocalMutex s_lock;
LocalMutex s_signInLock;
std::list<std::shared_ptr<Host> > s_hosts;
bool s_monitorStarted = false;

// Closing the helper's standard input asks it to disconnect.
void askToStop(Host *host)
{
  host->stopping = true;
  if (host->toHost != 0) {
    CloseHandle(host->toHost);
    host->toHost = 0;
  }
}

void setState(Host *host, Host::State state, const TCHAR *message)
{
  AutoLock al(&s_lock);
  if (host->state == Host::ENDED) {
    return;
  }
  host->state = state;
  if (message != 0) {
    host->message.setString(message);
  }
  if (state == Host::LOGGED_IN) {
    host->lastUsed = GetTickCount();
  }
  SetEvent(host->changed);
}

} // namespace

void RdpSessionHost::parseReport(const std::string &line, std::string *state,
                                 StringStorage *message)
{
  size_t space = line.find(' ');
  *state = line.substr(0, space);
  std::string text = space == std::string::npos ? "" : line.substr(space + 1);
  message->setString(_T(""));
  if (!text.empty()) {
    // Utf8StringStorage throws on an empty buffer: always end with a null.
    std::vector<char> utf8(text.begin(), text.end());
    utf8.push_back(0);
    try {
      Utf8StringStorage(&utf8).toStringStorage(message);
    } catch (...) {
      message->setString(_T("(unreadable report)"));
    }
  }
}

namespace {

void readReports(std::shared_ptr<Host> host)
{
  // An exception here would end the whole service.
  try {
  std::string pending;
  char buffer[1024];
  DWORD got = 0;
  while (ReadFile(host->fromHost, buffer, sizeof(buffer), &got, 0) && got > 0) {
    pending.append(buffer, got);
    size_t end;
    while ((end = pending.find('\n')) != std::string::npos) {
      std::string line = pending.substr(0, end);
      pending.erase(0, end + 1);
      if (!line.empty() && line[line.size() - 1] == '\r') {
        line.erase(line.size() - 1);
      }
      std::string state;
      StringStorage message;
      RdpSessionHost::parseReport(line, &state, &message);
      if (state == "LOGGEDIN") {
        host->log->message(_T("Hidden Remote Desktop connection for %s: signed in"),
                           host->account.getString());
        setState(host.get(), Host::LOGGED_IN, 0);
      } else if (state == "ENDED") {
        setState(host.get(), Host::ENDED, message.getString());
      } else {
        host->log->message(_T("Hidden Remote Desktop connection for %s: %s"),
                           host->account.getString(), message.getString());
      }
    }
  }
  } catch (...) {
    TerminateProcess(host->process, 1);
  }
  setState(host.get(), Host::ENDED, _T("the Remote Desktop helper stopped"));
  WaitForSingleObject(host->process, 10000);
  {
    AutoLock al(&s_lock);
    s_hosts.remove(host);
    if (host->toHost != 0) {
      CloseHandle(host->toHost);
      host->toHost = 0;
    }
  }
  host->log->message(_T("Hidden Remote Desktop connection for %s ended: %s"),
                     host->account.getString(), host->message.getString());
  CloseHandle(host->fromHost);
  CloseHandle(host->process);
  CloseHandle(host->changed);
}

// Disconnects hidden connections that nobody has viewed for a while.
void monitor()
{
  for (;;) {
    Sleep(5000);
    try {
    std::list<std::shared_ptr<Host> > hosts;
    {
      AutoLock al(&s_lock);
      hosts = s_hosts;
    }
    for (std::list<std::shared_ptr<Host> >::iterator i = hosts.begin(); i != hosts.end(); i++) {
      Host *host = i->get();
      if (host->state != Host::LOGGED_IN || host->stopping) {
        continue;
      }
      if (SessionSelector::isClaimedBy((PSID)&host->sid.front())) {
        host->lastUsed = GetTickCount();
      } else if (GetTickCount() - host->lastUsed > UNUSED_TIMEOUT_MS) {
        host->log->message(_T("Hidden Remote Desktop connection for %s: no viewers for two ")
                           _T("minutes, disconnecting (the user stays signed in)"),
                           host->account.getString());
        AutoLock al(&s_lock);
        askToStop(host);
      }
    }
    } catch (...) {
      // Keep watching; the next round tries again.
    }
  }
}

void appendU32(std::vector<BYTE> *out, UINT32 value)
{
  out->insert(out->end(), (BYTE *)&value, (BYTE *)&value + sizeof(value));
}

void appendText(std::vector<BYTE> *out, const TCHAR *text)
{
  std::wstring wide;
#ifdef UNICODE
  wide = text;
#else
  std::string narrow(text);
  wide.assign(narrow.begin(), narrow.end());
#endif
  appendU32(out, (UINT32)wide.size());
  out->insert(out->end(), (BYTE *)wide.c_str(), (BYTE *)(wide.c_str() + wide.size()));
  SecureZeroMemory(&wide[0], wide.size() * sizeof(wchar_t));
}

std::shared_ptr<Host> startHost(PSID sid, const TCHAR *account, const TCHAR *password,
                                StringStorage *reason, LogWriter *log)
{
  HMODULE kernel = GetModuleHandle(_T("kernel32.dll"));
  InitializeAttributeList initialize =
    (InitializeAttributeList)GetProcAddress(kernel, "InitializeProcThreadAttributeList");
  UpdateAttribute update = (UpdateAttribute)GetProcAddress(kernel, "UpdateProcThreadAttribute");
  DeleteAttributeList release =
    (DeleteAttributeList)GetProcAddress(kernel, "DeleteProcThreadAttributeList");
  if (initialize == 0 || update == 0 || release == 0) {
    reason->setString(_T("This version of Windows cannot start sessions for SecureVNC"));
    return std::shared_ptr<Host>();
  }

  SECURITY_ATTRIBUTES inherit = { sizeof(inherit), 0, TRUE };
  HANDLE childIn = 0, toHost = 0, fromHost = 0, childOut = 0;
  if (!CreatePipe(&childIn, &toHost, &inherit, 0)) {
    reason->setString(_T("Cannot start the Remote Desktop helper (pipe)"));
    return std::shared_ptr<Host>();
  }
  if (!CreatePipe(&fromHost, &childOut, &inherit, 0)) {
    CloseHandle(childIn);
    CloseHandle(toHost);
    reason->setString(_T("Cannot start the Remote Desktop helper (pipe)"));
    return std::shared_ptr<Host>();
  }
  SetHandleInformation(toHost, HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(fromHost, HANDLE_FLAG_INHERIT, 0);

  // Only the two pipe ends are inherited: never the viewers' sockets.
  HANDLE inherited[2] = { childIn, childOut };
  SIZE_T listSize = 0;
  initialize(0, 1, 0, &listSize);
  std::vector<BYTE> list(listSize);
  StartupInfoEx si;
  memset(&si, 0, sizeof(si));
  si.StartupInfo.cb = sizeof(si);
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  si.StartupInfo.hStdInput = childIn;
  si.StartupInfo.hStdOutput = childOut;
  si.StartupInfo.hStdError = childOut;
  si.lpAttributeList = &list.front();
  bool listReady = initialize(si.lpAttributeList, 1, 0, &listSize) &&
                   update(si.lpAttributeList, 0, ATTRIBUTE_HANDLE_LIST, inherited,
                          sizeof(inherited), 0, 0);

  TCHAR path[MAX_PATH];
  GetModuleFileName(0, path, MAX_PATH);
  StringStorage commandLine;
  commandLine.format(_T("\"%s\" %s"), path, RdpSessionHost::HOST_KEY);
  std::vector<TCHAR> mutableLine(commandLine.getString(),
                                 commandLine.getString() + commandLine.getLength() + 1);
  PROCESS_INFORMATION pi;
  memset(&pi, 0, sizeof(pi));
  BOOL created = listReady &&
    CreateProcess(path, &mutableLine.front(), 0, 0, TRUE,
                  EXTENDED_STARTUPINFO | CREATE_NO_WINDOW, 0, 0, &si.StartupInfo, &pi);
  DWORD error = GetLastError();
  if (listReady) {
    release(si.lpAttributeList);
  }
  CloseHandle(childIn);
  CloseHandle(childOut);
  if (!created) {
    CloseHandle(toHost);
    CloseHandle(fromHost);
    reason->format(_T("Cannot start the Remote Desktop helper (error %u)"), (unsigned int)error);
    return std::shared_ptr<Host>();
  }
  CloseHandle(pi.hThread);

  // The request: port, size, account and password (UTF-16).
  std::vector<BYTE> request;
  appendU32(&request, RdpSessionHost::getRdpPort());
  appendU32(&request, (UINT32)SESSION_WIDTH);
  appendU32(&request, (UINT32)SESSION_HEIGHT);
  appendText(&request, account);
  appendText(&request, password);
  DWORD written = 0;
  BOOL sent = WriteFile(toHost, &request.front(), (DWORD)request.size(), &written, 0);
  SecureZeroMemory(&request.front(), request.size());
  if (!sent || written != request.size()) {
    TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hProcess);
    CloseHandle(toHost);
    CloseHandle(fromHost);
    reason->setString(_T("Cannot start the Remote Desktop helper (request)"));
    return std::shared_ptr<Host>();
  }

  std::shared_ptr<Host> host(new Host);
  host->sid.assign((BYTE *)sid, (BYTE *)sid + GetLengthSid(sid));
  host->account.setString(account);
  host->process = pi.hProcess;
  host->toHost = toHost;
  host->fromHost = fromHost;
  host->changed = CreateEvent(0, TRUE, FALSE, 0);
  host->log = log;
  {
    AutoLock al(&s_lock);
    s_hosts.push_back(host);
    if (!s_monitorStarted) {
      s_monitorStarted = true;
      std::thread(monitor).detach();
    }
  }
  std::thread(readReports, host).detach();
  log->message(_T("Hidden Remote Desktop connection for %s: helper started (process %u)"),
               account, (unsigned int)pi.dwProcessId);
  return host;
}

} // namespace

bool RdpSessionHost::signIn(PSID sid, const TCHAR *account, const TCHAR *password,
                            StringStorage *reason, LogWriter *log)
{
  // One at a time: Windows signs people in one after the other anyway.
  AutoLock signInLock(&s_signInLock);

  unsigned short port = getRdpPort();
  if (!remoteDesktopAllowed()) {
    reason->setString(_T("Remote Desktop is turned off on this computer, so SecureVNC cannot ")
                      _T("start a Windows session. An administrator can turn on \"Remote ")
                      _T("Desktop\" in Settings (no firewall rule for port 3389 is needed)."));
    return false;
  }
  if (!remoteDesktopListening(port)) {
    reason->format(_T("Remote Desktop Services is not accepting connections on this computer ")
                   _T("(port %u), so SecureVNC cannot start a Windows session."),
                   (unsigned int)port);
    return false;
  }

  std::shared_ptr<Host> host;
  {
    AutoLock al(&s_lock);
    for (std::list<std::shared_ptr<Host> >::iterator i = s_hosts.begin(); i != s_hosts.end();
         i++) {
      Host *h = i->get();
      if (!h->stopping && h->state != Host::ENDED && EqualSid((PSID)&h->sid.front(), sid)) {
        host = *i;
      }
    }
  }
  if (!host) {
    log->message(_T("Starting a Windows session for %s through Remote Desktop on port %u"),
                 account, (unsigned int)port);
    host = startHost(sid, account, password, reason, log);
    if (!host) {
      log->error(_T("Cannot start a Windows session for %s: %s"), account, reason->getString());
      return false;
    }
  }

  if (WaitForSingleObject(host->changed, SIGN_IN_TIMEOUT_MS) == WAIT_TIMEOUT) {
    log->error(_T("Hidden Remote Desktop connection for %s: not signed in after 90 seconds"),
               account);
    TerminateProcess(host->process, 1);
    reason->format(_T("Windows did not sign %s in within 90 seconds."), account);
    return false;
  }
  Host::State state;
  StringStorage message;
  {
    AutoLock al(&s_lock);
    state = host->state;
    message = host->message;
  }
  if (state != Host::LOGGED_IN) {
    log->message(_T("Windows session for %s not started: %s"), account, message.getString());
    reason->format(_T("Windows could not start a session for %s: %s"), account,
                   message.getString());
    return false;
  }

  // Signed in: wait for Windows to report the session.
  DWORD start = GetTickCount();
  while (GetTickCount() - start < SESSION_TIMEOUT_MS) {
    DWORD sessionId = 0;
    StringStorage ignored;
    if (SessionSelector::findUserSession(sid, account, &sessionId, &ignored, log)) {
      log->message(_T("Windows session %u of %s is ready"), (unsigned int)sessionId, account);
      return true;
    }
    Sleep(500);
  }
  reason->format(_T("%s was signed in, but Windows did not report the session in time. ")
                 _T("Connect again."), account);
  return false;
}

void RdpSessionHost::stopAll()
{
  AutoLock al(&s_lock);
  for (std::list<std::shared_ptr<Host> >::iterator i = s_hosts.begin(); i != s_hosts.end(); i++) {
    askToStop(i->get());
  }
}

//
// The helper process.
//

namespace {

HANDLE s_out = 0;
HWND s_window = 0;
const UINT WM_STOP = WM_APP + 1;
const UINT_PTR TIMER_GIVE_UP = 1;

void report(const char *state, const TCHAR *text)
{
  std::string line(state);
  if (text != 0 && text[0] != 0) {
    StringStorage textCopy(text);
    Utf8StringStorage utf8(&textCopy);
    std::string message(utf8.getString(), utf8.getSize());
    while (!message.empty() && message[message.size() - 1] == 0) {
      message.erase(message.size() - 1);
    }
    for (size_t i = 0; i < message.size(); i++) {
      if (message[i] == '\r' || message[i] == '\n') {
        message[i] = ' ';
      }
    }
    line += " " + message;
  }
  line += "\n";
  DWORD written = 0;
  WriteFile(s_out, line.c_str(), (DWORD)line.size(), &written, 0);
}

bool readExactly(HANDLE in, void *buffer, DWORD size)
{
  BYTE *p = (BYTE *)buffer;
  while (size > 0) {
    DWORD got = 0;
    if (!ReadFile(in, p, size, &got, 0) || got == 0) {
      return false;
    }
    p += got;
    size -= got;
  }
  return true;
}

bool readText(HANDLE in, std::vector<WCHAR> *text)
{
  UINT32 length = 0;
  if (!readExactly(in, &length, sizeof(length)) || length > 1024) {
    return false;
  }
  text->assign(length + 1, 0);
  return length == 0 || readExactly(in, &text->front(), length * sizeof(WCHAR));
}

class HostListener : public RdpControlListener
{
public:
  HostListener(RdpControl *control) : m_control(control), m_loggedIn(false) {}

  virtual void onRdpEvent(DISPID id, DISPPARAMS *params)
  {
    switch (id) {
    case RdpControl::EVENT_CONNECTED:
      report("INFO", _T("connected to Remote Desktop, signing in"));
      break;
    case RdpControl::EVENT_LOGIN_COMPLETE:
      if (!m_loggedIn) {
        m_loggedIn = true;
        KillTimer(s_window, TIMER_GIVE_UP);
        report("LOGGEDIN", 0);
      }
      break;
    case RdpControl::EVENT_DISCONNECTED: {
      long reason = params->cArgs > 0 ? params->rgvarg[0].lVal : 0;
      StringStorage description;
      m_control->describeDisconnect(reason, &description);
      StringStorage text;
      if (description.isEmpty()) {
        text.format(_T("Remote Desktop disconnected (reason %ld)"), reason);
      } else {
        text.format(_T("%s (Remote Desktop reason %ld)"), description.getString(), reason);
      }
      report("ENDED", text.getString());
      PostQuitMessage(0);
      break;
    }
    case RdpControl::EVENT_FATAL_ERROR: {
      StringStorage text;
      text.format(_T("the Remote Desktop client failed (error %d)"),
                  params->cArgs > 0 ? (int)params->rgvarg[0].lVal : 0);
      report("ENDED", text.getString());
      PostQuitMessage(1);
      break;
    }
    case RdpControl::EVENT_LOGON_ERROR: {
      StringStorage text;
      text.format(_T("Windows reported logon error %d"),
                  params->cArgs > 0 ? (int)params->rgvarg[0].lVal : 0);
      report("INFO", text.getString());
      break;
    }
    case RdpControl::EVENT_AUTHENTICATION_WARNING:
      // Nobody can answer it here: give up now rather than wait.
      report("ENDED", _T("Remote Desktop showed a security warning that nobody can answer ")
                      _T("in the service (for example, the account or password was not ")
                      _T("accepted)"));
      // The warning's own dialog keeps the control from closing: leave now.
      // The Remote Desktop connection closes with the process.
      ExitProcess(1);
      break;
    case RdpControl::EVENT_CONFIRM_CLOSE:
      RdpControl::allowClose(params);
      break;
    }
  }

private:
  RdpControl *m_control;
  bool m_loggedIn;
};

LRESULT CALLBACK hostWindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
  switch (msg) {
  case WM_STOP:
    report("INFO", _T("disconnecting"));
    PostMessage(hwnd, WM_APP + 2, 0, 0);
    SetTimer(hwnd, TIMER_GIVE_UP, 15000, 0);
    return 0;
  case WM_TIMER:
    if (wParam == TIMER_GIVE_UP) {
      report("ENDED", _T("gave up waiting for Remote Desktop"));
      PostQuitMessage(1);
    }
    return 0;
  case WM_CLOSE:
    return 0;
  }
  return DefWindowProc(hwnd, msg, wParam, lParam);
}

} // namespace

int RdpSessionHost::runHost()
{
  s_out = GetStdHandle(STD_OUTPUT_HANDLE);
  HANDLE in = GetStdHandle(STD_INPUT_HANDLE);

  UINT32 header[3];
  std::vector<WCHAR> account;
  std::vector<WCHAR> password;
  if (!readExactly(in, header, sizeof(header)) || !readText(in, &account) ||
      !readText(in, &password)) {
    report("ENDED", _T("the helper got no request"));
    return 2;
  }
  unsigned short port = (unsigned short)header[0];
  long width = (long)header[1];
  long height = (long)header[2];

  HRESULT hr = OleInitialize(0);
  if (FAILED(hr)) {
    StringStorage text;
    text.format(_T("OLE could not start in the service (0x%08X)"), (unsigned int)hr);
    report("ENDED", text.getString());
    return 2;
  }

  WNDCLASSEX wc;
  memset(&wc, 0, sizeof(wc));
  wc.cbSize = sizeof(wc);
  wc.lpfnWndProc = hostWindowProc;
  wc.hInstance = GetModuleHandle(0);
  wc.lpszClassName = _T("SecureVNC.RdpSessionHost");
  RegisterClassEx(&wc);
  // A real, shown window, on the service's own desktop where nobody sees
  // it: a hidden or minimized client would ask Windows to stop drawing.
  RECT frame = { 0, 0, width, height };
  AdjustWindowRect(&frame, WS_OVERLAPPEDWINDOW, FALSE);
  s_window = CreateWindowEx(0, wc.lpszClassName, _T("SecureVNC Remote Desktop session"),
                            WS_OVERLAPPEDWINDOW, 0, 0, frame.right - frame.left,
                            frame.bottom - frame.top, 0, 0, wc.hInstance, 0);
  if (s_window == 0) {
    StringStorage text;
    text.format(_T("cannot create a window in the service (error %u)"),
                (unsigned int)GetLastError());
    report("ENDED", text.getString());
    return 2;
  }
  ShowWindow(s_window, SW_SHOWNOACTIVATE);

  RdpControl control;
  HostListener listener(&control);
  if (!control.create(s_window, &listener)) {
    SecureZeroMemory(&password.front(), password.size() * sizeof(WCHAR));
    report("ENDED", _T("the Windows Remote Desktop client (mstscax.dll) could not be ")
                    _T("started in the service"));
    return 2;
  }
  report("INFO", _T("Remote Desktop client started, connecting"));
  StringStorage accountText(&account.front());
  hr = control.connect(port, width, height, accountText.getString(), &password.front());
  SecureZeroMemory(&password.front(), password.size() * sizeof(WCHAR));
  if (FAILED(hr)) {
    StringStorage text;
    text.format(_T("the Remote Desktop client could not connect (0x%08X)"), (unsigned int)hr);
    report("ENDED", text.getString());
    control.release();
    return 2;
  }
  // Nobody can answer a prompt here: give up if Windows has not signed the
  // user in by then.
  SetTimer(s_window, TIMER_GIVE_UP, 85000, 0);

  // Standard input closes when the service wants the session disconnected
  // (or has stopped).
  HWND window = s_window;
  std::thread([in, window]() {
    char byte;
    DWORD got = 0;
    while (ReadFile(in, &byte, 1, &got, 0) && got > 0) {
    }
    PostMessage(window, WM_STOP, 0, 0);
  }).detach();

  MSG msg;
  while (GetMessage(&msg, 0, 0, 0) > 0) {
    if (msg.hwnd == s_window && msg.message == WM_APP + 2) {
      control.disconnect();
      continue;
    }
    TranslateMessage(&msg);
    DispatchMessage(&msg);
  }
  // Closing the control can wait on a dialog nobody sees: never for long.
  std::thread([]() {
    Sleep(5000);
    ExitProcess(0);
  }).detach();
  control.release();
  DestroyWindow(s_window);
  OleUninitialize();
  return 0;
}
