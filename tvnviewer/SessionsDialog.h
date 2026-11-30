// Copyright (C) 2012 GlavSoft LLC.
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


#ifndef _SESSIONS_DIALOG_H_
#define _SESSIONS_DIALOG_H_

#include "gui/BaseDialog.h"
#include "viewer-core/CoreEventsAdapter.h"
#include "resource.h"

#include <vector>

//
// Lists the server's Windows sessions and lets the user pick the one to see.
// showModal() returns IDC_SESSION_SWITCH (see getSelectedSession()),
// IDC_SESSION_AUTO (follow the active session) or IDCANCEL.
//
class SessionsDialog : public BaseDialog
{
public:
  SessionsDialog(UINT8 flags, UINT32 shownSession,
                 const std::vector<RemoteSession> *sessions, const StringStorage *note);

  UINT32 getSelectedSession() const { return m_selected; }

protected:
  BOOL onInitDialog();
  BOOL onCommand(UINT controlID, UINT notificationID);
  BOOL onNotify(UINT controlID, LPARAM data);

private:
  void fillList();
  int getSelectedIndex();
  void updateButtons();

  UINT8 m_flags;
  UINT32 m_shownSession;
  std::vector<RemoteSession> m_sessions;
  StringStorage m_note;
  UINT32 m_selected;
  HWND m_list;
};

#endif
