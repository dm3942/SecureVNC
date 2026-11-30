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

#include "SessionSelector.h"
#include "thread/AutoLock.h"

#include <wtsapi32.h>
#include <VersionHelpers.h>

#pragma comment(lib, "wtsapi32.lib")

LocalMutex SessionSelector::m_mutex;
DWORD SessionSelector::m_choice = SessionSelector::AUTOMATIC;
int SessionSelector::m_mode = SessionSelector::MODE_ACTIVE;
std::vector<BYTE> SessionSelector::m_claimSid;
StringStorage SessionSelector::m_claimUser;
bool SessionSelector::m_lostNotified = false;
UserSessionListener *SessionSelector::m_listener = 0;

void SessionSelector::setMode(int mode)
{
  if (mode < MODE_ACTIVE || mode > MODE_USER_SESSION) {
    mode = MODE_ACTIVE;
  }
  AutoLock al(&m_mutex);
  if (mode != m_mode) {
    // A viewer's choice made under the old mode no longer applies.
    m_choice = AUTOMATIC;
    m_claimSid.clear();
    m_claimUser.setString(_T(""));
  }
  m_mode = mode;
}

int SessionSelector::getMode()
{
  AutoLock al(&m_mutex);
  return m_mode;
}

void SessionSelector::list(std::vector<Session> *sessions, LogWriter *log)
{
  sessions->clear();
  DWORD consoleId = WTSGetActiveConsoleSessionId();

  PWTS_SESSION_INFO info = 0;
  DWORD count = 0;
  if (!WTSEnumerateSessions(WTS_CURRENT_SERVER_HANDLE, 0, 1, &info, &count)) {
    log->error(_T("Cannot list the Windows sessions (error %u)"), (unsigned int)GetLastError());
    return;
  }
  for (DWORD i = 0; i < count; i++) {
    DWORD id = info[i].SessionId;
    bool console = id == consoleId;
    bool active = info[i].State == WTSActive;
    // Session 0 has no display since Vista; listeners and disconnected
    // sessions have none either.
    if ((!console && !active) || (id == 0 && !console)) {
      continue;
    }
    Session session;
    session.id = id;
    session.name.setString(info[i].pWinStationName);
    session.active = active;
    session.console = console;
    session.connectTime = 0;

    PWTSINFOEX ex = 0;
    DWORD bytes = 0;
    if (WTSQuerySessionInformation(WTS_CURRENT_SERVER_HANDLE, id, WTSSessionInfoEx,
                                   (LPTSTR *)&ex, &bytes)) {
      if (ex->Level == 1) {
        const WTSINFOEX_LEVEL1 *level1 = &ex->Data.WTSInfoExLevel1;
        if (level1->UserName[0] != 0) {
          if (level1->DomainName[0] != 0) {
            session.user.format(_T("%s\\%s"), level1->DomainName, level1->UserName);
          } else {
            session.user.setString(level1->UserName);
          }
        }
        session.connectTime = level1->ConnectTime.QuadPart;
      }
      WTSFreeMemory(ex);
    }
    sessions->push_back(session);
  }
  WTSFreeMemory(info);
}

DWORD SessionSelector::getTargetSession(LogWriter *log)
{
  // The viewers' own session: shown only while it is still theirs.
  bool claimed;
  DWORD claimedSession;
  {
    AutoLock al(&m_mutex);
    claimed = m_mode == MODE_USER_SESSION && !m_claimSid.empty();
    claimedSession = m_choice;
  }
  if (claimed) {
    StringStorage reason;
    if (!claimStillValid(&reason, log)) {
      UserSessionListener *listener = 0;
      {
        AutoLock al(&m_mutex);
        if (!m_lostNotified) {
          m_lostNotified = true;
          listener = m_listener;
        }
      }
      if (listener != 0) {
        log->message(_T("%s"), reason.getString());
        // Outside the lock: the listener disconnects the viewers.
        listener->onUserSessionLost(&reason);
      }
    }
    // Never another session, even while the viewers are leaving.
    return claimedSession;
  }

  std::vector<Session> sessions;
  list(&sessions, log);

  {
    AutoLock al(&m_mutex);
    if (m_choice == CONSOLE || m_mode == MODE_CONSOLE_ONLY) {
      return WTSGetActiveConsoleSessionId();
    }
    if (m_choice != AUTOMATIC) {
      for (size_t i = 0; i < sessions.size(); i++) {
        if (sessions[i].id == m_choice) {
          return m_choice;
        }
      }
      log->message(_T("Session %u, chosen by a viewer, has ended or was disconnected: ")
                   _T("showing the active session again"), (unsigned int)m_choice);
      m_choice = AUTOMATIC;
    }
  }

  return pickActive(&sessions, WTSGetActiveConsoleSessionId());
}

DWORD SessionSelector::pickActive(const std::vector<Session> *sessions, DWORD consoleId)
{
  // Someone at the console wins; otherwise the remote session that was
  // connected last.
  const Session *best = 0;
  for (size_t i = 0; i < sessions->size(); i++) {
    const Session *s = &(*sessions)[i];
    if (!s->active) {
      continue;
    }
    if (s->console) {
      return s->id;
    }
    if (best == 0 || s->connectTime > best->connectTime) {
      best = s;
    }
  }
  return best != 0 ? best->id : consoleId;
}

DWORD SessionSelector::getChoice()
{
  AutoLock al(&m_mutex);
  return m_choice;
}

bool SessionSelector::choose(DWORD sessionId, StringStorage *error, LogWriter *log)
{
  if (getMode() == MODE_CONSOLE_ONLY) {
    if (sessionId != AUTOMATIC && sessionId != CONSOLE) {
      error->setString(_T("This server shows only the console session."));
      return false;
    }
    // Nothing to choose: the console is always shown.
    return true;
  }
  if (sessionId != AUTOMATIC && sessionId != CONSOLE) {
    std::vector<Session> sessions;
    list(&sessions, log);
    bool found = false;
    for (size_t i = 0; i < sessions.size(); i++) {
      found = found || sessions[i].id == sessionId;
    }
    if (!found) {
      error->format(_T("Session %u has no display: it has ended or is disconnected."),
                    (unsigned int)sessionId);
      return false;
    }
  }
  AutoLock al(&m_mutex);
  m_choice = sessionId;
  // A viewer allowed to switch has chosen another session: it is no longer
  // tied to the account that logged on.
  m_claimSid.clear();
  m_claimUser.setString(_T(""));
  m_lostNotified = false;
  return true;
}

DWORD SessionSelector::pinCurrent(LogWriter *log)
{
  DWORD target = getTargetSession(log);
  AutoLock al(&m_mutex);
  if (m_choice == AUTOMATIC && m_mode == MODE_ACTIVE) {
    m_choice = target;
  }
  return target;
}

bool SessionSelector::reset()
{
  AutoLock al(&m_mutex);
  bool chosen = m_choice != AUTOMATIC;
  m_choice = AUTOMATIC;
  m_claimSid.clear();
  m_claimUser.setString(_T(""));
  m_lostNotified = false;
  return chosen;
}

void SessionSelector::setUserSessionListener(UserSessionListener *listener)
{
  AutoLock al(&m_mutex);
  m_listener = listener;
}

bool SessionSelector::getSessionUser(DWORD sessionId, std::vector<BYTE> *sid)
{
  sid->clear();
  HANDLE token = NULL;
  // Fails with ERROR_NO_TOKEN at the logon screen.
  if (!WTSQueryUserToken(sessionId, &token)) {
    if (GetLastError() != ERROR_PRIVILEGE_NOT_HELD) {
      return false;
    }
    // Not the service (tests, the application): the account name instead.
    LPTSTR user = 0;
    LPTSTR domain = 0;
    DWORD bytes = 0;
    bool found = false;
    if (WTSQuerySessionInformation(WTS_CURRENT_SERVER_HANDLE, sessionId, WTSUserName,
                                   &user, &bytes) &&
        WTSQuerySessionInformation(WTS_CURRENT_SERVER_HANDLE, sessionId, WTSDomainName,
                                   &domain, &bytes) && user[0] != 0) {
      StringStorage account;
      account.format(_T("%s\\%s"), domain, user);
      DWORD sidSize = 0;
      DWORD domainSize = 0;
      SID_NAME_USE use;
      LookupAccountName(NULL, account.getString(), NULL, &sidSize, NULL, &domainSize, &use);
      if (sidSize > 0) {
        std::vector<BYTE> buffer(sidSize);
        std::vector<TCHAR> domainBuffer(domainSize + 1);
        if (LookupAccountName(NULL, account.getString(), &buffer.front(), &sidSize,
                              &domainBuffer.front(), &domainSize, &use)) {
          *sid = buffer;
          found = true;
        }
      }
    }
    if (user != 0) {
      WTSFreeMemory(user);
    }
    if (domain != 0) {
      WTSFreeMemory(domain);
    }
    return found;
  }
  DWORD size = 0;
  GetTokenInformation(token, TokenUser, NULL, 0, &size);
  std::vector<BYTE> buffer(size > 0 ? size : 1);
  bool ok = size > 0 &&
            GetTokenInformation(token, TokenUser, &buffer.front(), size, &size) != 0;
  CloseHandle(token);
  if (!ok) {
    return false;
  }
  PSID userSid = ((TOKEN_USER *)&buffer.front())->User.Sid;
  sid->assign((BYTE *)userSid, (BYTE *)userSid + GetLengthSid(userSid));
  return true;
}

void SessionSelector::listAll(std::vector<UserSession> *sessions, LogWriter *log)
{
  sessions->clear();
  DWORD consoleId = WTSGetActiveConsoleSessionId();

  PWTS_SESSION_INFO info = 0;
  DWORD count = 0;
  if (!WTSEnumerateSessions(WTS_CURRENT_SERVER_HANDLE, 0, 1, &info, &count)) {
    log->error(_T("Cannot list the Windows sessions (error %u)"), (unsigned int)GetLastError());
    return;
  }
  for (DWORD i = 0; i < count; i++) {
    DWORD id = info[i].SessionId;
    if (id == 0 || info[i].State == WTSListen || info[i].State == WTSDown ||
        info[i].State == WTSInit) {
      continue;
    }
    UserSession s;
    s.id = id;
    s.console = id == consoleId;
    s.active = info[i].State == WTSActive;
    s.hasUser = getSessionUser(id, &s.sid);
    s.connectTime = 0;
    PWTSINFOEX ex = 0;
    DWORD bytes = 0;
    if (WTSQuerySessionInformation(WTS_CURRENT_SERVER_HANDLE, id, WTSSessionInfoEx,
                                   (LPTSTR *)&ex, &bytes)) {
      if (ex->Level == 1) {
        const WTSINFOEX_LEVEL1 *level1 = &ex->Data.WTSInfoExLevel1;
        if (level1->UserName[0] != 0) {
          if (level1->DomainName[0] != 0) {
            s.user.format(_T("%s\\%s"), level1->DomainName, level1->UserName);
          } else {
            s.user.setString(level1->UserName);
          }
        }
        s.connectTime = level1->ConnectTime.QuadPart;
      }
      WTSFreeMemory(ex);
    }
    if (!s.console && !s.hasUser) {
      continue;
    }
    sessions->push_back(s);
  }
  WTSFreeMemory(info);
}

static bool sameSid(const std::vector<BYTE> &a, PSID b)
{
  return !a.empty() && EqualSid((PSID)&a.front(), b) != FALSE;
}

bool SessionSelector::findUserSession(PSID user, const TCHAR *userName, DWORD *sessionId,
                                      StringStorage *reason, LogWriter *log,
                                      StringStorage *signInPrompt)
{
  if (signInPrompt != 0) {
    signInPrompt->setString(_T(""));
  }
  std::vector<UserSession> sessions;
  listAll(&sessions, log);

  const UserSession *console = 0;
  const UserSession *active = 0;
  const UserSession *disconnected = 0;
  for (size_t i = 0; i < sessions.size(); i++) {
    const UserSession *s = &sessions[i];
    if (s->console) {
      console = s;
    }
    if (!s->hasUser || !sameSid(s->sid, user)) {
      continue;
    }
    if (s->console) {
      // Mary at the console (locked or not): her console session.
      *sessionId = s->id;
      return true;
    }
    if (s->active) {
      if (active == 0 || s->connectTime > active->connectTime) {
        active = s;
      }
    } else if (disconnected == 0 || s->connectTime > disconnected->connectTime) {
      disconnected = s;
    }
  }
  if (active != 0) {
    // Mark's active Remote Desktop session, shown beside his own client.
    *sessionId = active->id;
    return true;
  }

  bool server = IsWindowsServer() != FALSE;
  bool consoleFree = console != 0 && !console->hasUser;
  if (disconnected != 0) {
    // A disconnected session has no display until it is reconnected.
    reason->format(_T("%s has a disconnected Windows session on this computer. ")
                   _T("Reconnect to it with Remote Desktop Connection first, then ")
                   _T("connect with SecureVNC again."), userName);
    // On a workstation, reconnecting would disconnect whoever uses the
    // console; on a server it disturbs nobody.
    if (signInPrompt != 0 && (server || consoleFree)) {
      signInPrompt->format(_T("%s has a disconnected Windows session on this computer. ")
                           _T("SecureVNC needs your password to reconnect it."), userName);
    }
    return false;
  }
  if (consoleFree) {
    // Nobody uses the console: sign in at its logon screen.
    *sessionId = console->id;
    return true;
  }
  StringStorage consoleUser(console != 0 && !console->user.isEmpty() ?
                            console->user.getString() : _T("someone else"));
  if (server) {
    reason->format(_T("%s has no Windows session on this server and %s is using its ")
                   _T("console. Sign in with Remote Desktop Connection first, then ")
                   _T("connect with SecureVNC again."), userName, consoleUser.getString());
    if (signInPrompt != 0) {
      signInPrompt->format(_T("%s has no Windows session on this server (%s is using its ")
                           _T("console). SecureVNC needs your password to start one."),
                           userName, consoleUser.getString());
    }
  } else {
    reason->format(_T("%s is using this computer. SecureVNC does not disconnect or lock ")
                   _T("their session for %s."), consoleUser.getString(), userName);
  }
  return false;
}

bool SessionSelector::mayJoin(const TCHAR *userName, DWORD sessionId, StringStorage *reason)
{
  AutoLock al(&m_mutex);
  if ((m_claimSid.empty() && m_choice == AUTOMATIC) || m_choice == sessionId) {
    return true;
  }
  if (!m_claimSid.empty()) {
    reason->format(_T("SecureVNC is showing the Windows session of %s. Only one ")
                   _T("user's session can be shown at a time."), m_claimUser.getString());
  } else {
    reason->format(_T("SecureVNC is showing Windows session %u, which is not the ")
                   _T("session of %s."), (unsigned int)m_choice, userName);
  }
  return false;
}

bool SessionSelector::isClaimedBy(PSID user)
{
  AutoLock al(&m_mutex);
  return !m_claimSid.empty() && EqualSid((PSID)&m_claimSid.front(), user) != FALSE;
}

bool SessionSelector::claimForUser(PSID user, const TCHAR *userName, bool firstViewer,
                                   StringStorage *reason, LogWriter *log)
{
  DWORD sessionId = 0;
  if (!findUserSession(user, userName, &sessionId, reason, log)) {
    return false;
  }
  AutoLock al(&m_mutex);
  if (firstViewer || (m_claimSid.empty() && m_choice == AUTOMATIC)) {
    m_choice = sessionId;
    m_claimSid.assign((BYTE *)user, (BYTE *)user + GetLengthSid(user));
    m_claimUser.setString(userName);
    m_lostNotified = false;
    log->message(_T("Showing Windows session %u, the session of %s"),
                 (unsigned int)sessionId, userName);
    return true;
  }
  if (m_choice == sessionId) {
    return true;
  }
  return mayJoin(userName, sessionId, reason);
}

bool SessionSelector::claimStillValid(StringStorage *reason, LogWriter *log)
{
  DWORD sessionId;
  std::vector<BYTE> claimSid;
  StringStorage claimUser;
  {
    AutoLock al(&m_mutex);
    sessionId = m_choice;
    claimSid = m_claimSid;
    claimUser = m_claimUser;
  }
  std::vector<UserSession> sessions;
  listAll(&sessions, log);
  for (size_t i = 0; i < sessions.size(); i++) {
    const UserSession *s = &sessions[i];
    if (s->id != sessionId) {
      continue;
    }
    if (s->hasUser) {
      if (s->sid == claimSid) {
        if (s->active || s->console) {
          return true;
        }
        reason->format(_T("The Windows session of %s was disconnected: ")
                       _T("disconnecting its viewers"), claimUser.getString());
        return false;
      }
      reason->format(_T("Windows session %u now belongs to %s, not %s: ")
                     _T("disconnecting its viewers"), (unsigned int)sessionId,
                     s->user.getString(), claimUser.getString());
      return false;
    }
    // The logon screen of the console, where the user is about to sign in.
    if (s->console) {
      return true;
    }
  }
  reason->format(_T("The Windows session of %s has ended: disconnecting its viewers"),
                 claimUser.getString());
  return false;
}
