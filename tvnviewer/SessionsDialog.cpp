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


#include "SessionsDialog.h"
#include "rfb/MsgDefs.h"

#include <commctrl.h>

SessionsDialog::SessionsDialog(UINT8 flags, UINT32 shownSession,
                               const std::vector<RemoteSession> *sessions,
                               const StringStorage *note)
: BaseDialog(IDD_SESSIONS),
  m_flags(flags),
  m_shownSession(shownSession),
  m_sessions(*sessions),
  m_note(*note),
  m_selected(SessionSwitchDefs::AUTOMATIC),
  m_list(0)
{
}

BOOL SessionsDialog::onInitDialog()
{
  HWND dialog = m_ctrlThis.getWindow();
  m_list = GetDlgItem(dialog, IDC_SESSION_LIST);
  ListView_SetExtendedListViewStyle(m_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

  // Column widths as parts of the list's width (in hundredths).
  const TCHAR *titles[] = { _T("ID"), _T("Session"), _T("User"), _T("State") };
  const int parts[] = { 9, 27, 34, 30 };
  RECT client;
  GetClientRect(m_list, &client);
  int width = client.right - client.left - GetSystemMetrics(SM_CXVSCROLL);
  for (int i = 0; i < 4; i++) {
    LVCOLUMN column;
    ZeroMemory(&column, sizeof(column));
    column.mask = LVCF_TEXT | LVCF_WIDTH;
    column.pszText = const_cast<TCHAR *>(titles[i]);
    column.cx = width * parts[i] / 100;
    ListView_InsertColumn(m_list, i, &column);
  }
  fillList();

  StringStorage note(m_note);
  if (note.isEmpty()) {
    if (m_flags & SessionSwitchDefs::LIST_CONSOLE_CHOSEN) {
      note.setString(_T("The server shows the console session until every viewer has ")
                     _T("disconnected."));
    } else if (!(m_flags & SessionSwitchDefs::LIST_AUTOMATIC)) {
      note.setString(_T("The server stays on the shown session until every viewer has ")
                     _T("disconnected or the session ends."));
    } else {
      note.setString(_T("The server follows the active session: the console when someone ")
                     _T("uses it, otherwise the most recently connected remote session."));
    }
  }
  SetDlgItemText(dialog, IDC_SESSION_NOTE, note.getString());
  updateButtons();
  SetFocus(m_list);
  return FALSE;
}

void SessionsDialog::fillList()
{
  int selectRow = -1;
  for (size_t i = 0; i < m_sessions.size(); i++) {
    const RemoteSession *session = &m_sessions[i];
    StringStorage id;
    id.format(_T("%u"), (unsigned int)session->id);
    LVITEM item;
    ZeroMemory(&item, sizeof(item));
    item.mask = LVIF_TEXT | LVIF_PARAM;
    item.iItem = (int)i;
    item.pszText = const_cast<TCHAR *>(id.getString());
    item.lParam = (LPARAM)i;
    int row = ListView_InsertItem(m_list, &item);

    StringStorage name(session->name);
    if ((session->flags & SessionSwitchDefs::SESSION_CONSOLE) && !name.isEqualTo(_T("Console"))) {
      name.appendString(_T(" (console)"));
    }
    StringStorage user(session->user.isEmpty() ? _T("(nobody logged on)") : session->user.getString());
    StringStorage state((session->flags & SessionSwitchDefs::SESSION_ACTIVE) ? _T("Active") : _T("Connected"));
    if (session->id == m_shownSession) {
      state.appendString(_T(", shown now"));
      selectRow = row;
    }
    ListView_SetItemText(m_list, row, 1, const_cast<TCHAR *>(name.getString()));
    ListView_SetItemText(m_list, row, 2, const_cast<TCHAR *>(user.getString()));
    ListView_SetItemText(m_list, row, 3, const_cast<TCHAR *>(state.getString()));
  }
  if (selectRow >= 0) {
    ListView_SetItemState(m_list, selectRow, LVIS_SELECTED | LVIS_FOCUSED,
                          LVIS_SELECTED | LVIS_FOCUSED);
  }
}

int SessionsDialog::getSelectedIndex()
{
  int row = ListView_GetNextItem(m_list, -1, LVNI_SELECTED);
  if (row < 0) {
    return -1;
  }
  LVITEM item;
  ZeroMemory(&item, sizeof(item));
  item.mask = LVIF_PARAM;
  item.iItem = row;
  ListView_GetItem(m_list, &item);
  return (int)item.lParam;
}

void SessionsDialog::updateButtons()
{
  HWND dialog = m_ctrlThis.getWindow();
  bool canSwitch = (m_flags & SessionSwitchDefs::LIST_CAN_SWITCH) != 0;
  int index = getSelectedIndex();
  bool other = index >= 0 && m_sessions[index].id != m_shownSession;
  EnableWindow(GetDlgItem(dialog, IDC_SESSION_SWITCH), canSwitch && other);
  EnableWindow(GetDlgItem(dialog, IDC_SESSION_AUTO),
               canSwitch && !(m_flags & SessionSwitchDefs::LIST_AUTOMATIC));
}

BOOL SessionsDialog::onNotify(UINT controlID, LPARAM data)
{
  const NMHDR *header = reinterpret_cast<const NMHDR *>(data);
  if (controlID == IDC_SESSION_LIST) {
    if (header->code == LVN_ITEMCHANGED) {
      updateButtons();
    } else if (header->code == NM_DBLCLK &&
               IsWindowEnabled(GetDlgItem(m_ctrlThis.getWindow(), IDC_SESSION_SWITCH))) {
      onCommand(IDC_SESSION_SWITCH, BN_CLICKED);
    }
  }
  return TRUE;
}

BOOL SessionsDialog::onCommand(UINT controlID, UINT notificationID)
{
  switch (controlID) {
  case IDC_SESSION_SWITCH: {
    int index = getSelectedIndex();
    if (index >= 0) {
      m_selected = m_sessions[index].id;
      kill(IDC_SESSION_SWITCH);
    }
    return TRUE;
  }
  case IDC_SESSION_AUTO:
    kill(IDC_SESSION_AUTO);
    return TRUE;
  case IDOK:
  case IDCANCEL:
    kill(IDCANCEL);
    return TRUE;
  }
  return FALSE;
}
