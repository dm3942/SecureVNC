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

#ifndef _SESSION_SELECTOR_H_
#define _SESSION_SELECTOR_H_

#include "util/CommonHeader.h"
#include "log-writer/LogWriter.h"
#include "thread/LocalMutex.h"

#include <vector>

// Told when the viewers' own Windows session (MODE_USER_SESSION) has ended,
// was disconnected or now belongs to someone else: the viewers must go, so
// that they never see another user's session.
class UserSessionListener
{
public:
  virtual ~UserSessionListener() {}
  virtual void onUserSessionLost(const StringStorage *reason) = 0;
};

//
// Decides which Windows session the service shows: the one a viewer chose,
// else the active session (the console when someone uses it, otherwise the
// most recently connected remote session), else the console. While viewers
// are connected the server stays on one session (pinCurrent()) unless one of
// them asks to follow the active session (choose(AUTOMATIC)).
//
// In MODE_USER_SESSION each viewer is shown the session of the Windows
// account it logged on with (claimForUser()), like Remote Desktop
// Connection. One session is shown at a time, so viewers of other accounts
// are refused while it is.
//
class SessionSelector
{
public:
  // No viewer choice: follow the active session.
  static const DWORD AUTOMATIC = 0xFFFFFFFF;
  // Always the console session, whoever uses it.
  static const DWORD CONSOLE = 0xFFFFFFFE;

  struct Session {
    DWORD id;
    StringStorage name;   // as qwinsta shows it: console, rdp-tcp#3, ...
    StringStorage user;   // DOMAIN\user, empty if nobody has logged on
    bool active;
    bool console;
    LONGLONG connectTime;
  };

  // Sessions that have a display: the console and every active session.
  static void list(std::vector<Session> *sessions, LogWriter *log);

  // Which session the service shows (the server setting "SessionMode").
  enum Mode {
    // The active session when the first viewer connects, kept while viewers
    // are connected (the default).
    MODE_ACTIVE = 0,
    // Always the active session, switching when another one becomes active.
    MODE_FOLLOW_ACTIVE = 1,
    // Only the console session: viewers cannot switch to Remote Desktop
    // sessions.
    MODE_CONSOLE_ONLY = 2,
    // The session of the user who logs on, like Remote Desktop Connection:
    // their console or Remote Desktop session, or the logon screen of an
    // unused console. Never another user's session.
    MODE_USER_SESSION = 3
  };
  static void setMode(int mode);
  static int getMode();

  // The session to show now.
  static DWORD getTargetSession(LogWriter *log);

  // The automatic choice among list() results: an active console, else the
  // most recently connected active session, else consoleId.
  static DWORD pickActive(const std::vector<Session> *sessions, DWORD consoleId);

  // AUTOMATIC, CONSOLE or the session shown now.
  static DWORD getChoice();
  // Chooses a session from list(), CONSOLE or AUTOMATIC (follow the active
  // session). False with a reason if the session cannot be shown.
  static bool choose(DWORD sessionId, StringStorage *error, LogWriter *log);
  // The first viewer has connected: stay on the session shown now, unless
  // a choice is already in force. Returns the session.
  static DWORD pinCurrent(LogWriter *log);
  // The last viewer has gone: follow the active session again. Returns true
  // if a choice was in force.
  static bool reset();

  // MODE_USER_SESSION: the session to show to the account with this SID
  // ("userName" for messages). False, with the reason for the viewer, when
  // there is none that can be shown without disturbing someone else. Then,
  // with signInPrompt, the text for a viewer that can sign in with Remote
  // Desktop instead (left empty when signing in would disturb someone).
  static bool findUserSession(PSID user, const TCHAR *userName, DWORD *sessionId,
                              StringStorage *reason, LogWriter *log,
                              StringStorage *signInPrompt = 0);
  // MODE_USER_SESSION: a viewer of this account has logged on. The first
  // viewer ties the server to the account's session; later viewers must be
  // of an account whose session is shown. False with the reason.
  static bool claimForUser(PSID user, const TCHAR *userName, bool firstViewer,
                           StringStorage *reason, LogWriter *log);
  // MODE_USER_SESSION: whether a viewer of this account, whose session is
  // sessionId, could join the viewers connected now. False with the reason.
  static bool mayJoin(const TCHAR *userName, DWORD sessionId, StringStorage *reason);
  // MODE_USER_SESSION: true while viewers of this account are shown its
  // session.
  static bool isClaimedBy(PSID user);
  // Who to tell when the claimed session is lost (null for nobody).
  static void setUserSessionListener(UserSessionListener *listener);

  // The SID of the user logged on to a session; false if nobody is (the
  // logon screen) or the session has gone. Needs the service's rights.
  static bool getSessionUser(DWORD sessionId, std::vector<BYTE> *sid);

private:
  SessionSelector();

  // Every session with a user or a display, disconnected ones included.
  struct UserSession {
    DWORD id;
    bool console;
    bool active;
    bool hasUser;
    std::vector<BYTE> sid;
    StringStorage user;
    LONGLONG connectTime;
  };
  static void listAll(std::vector<UserSession> *sessions, LogWriter *log);
  // True while the claimed session may still be shown to the claimed user.
  static bool claimStillValid(StringStorage *reason, LogWriter *log);

  static LocalMutex m_mutex;
  static DWORD m_choice;
  static int m_mode;
  // MODE_USER_SESSION: the account whose session is shown (empty: none).
  static std::vector<BYTE> m_claimSid;
  static StringStorage m_claimUser;
  static bool m_lostNotified;
  static UserSessionListener *m_listener;
};

#endif
