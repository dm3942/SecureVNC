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


#include "SaveCredentialsDialog.h"

#define SECURITY_WIN32
#include <security.h>

#pragma comment(lib, "secur32.lib")

SaveCredentialsDialog::SaveCredentialsDialog(const TCHAR *serverName)
: BaseDialog(IDD_SAVE_CREDENTIALS),
  m_serverName(serverName)
{
}

SaveCredentialsDialog::~SaveCredentialsDialog()
{
  wipePassword();
}

void SaveCredentialsDialog::wipePassword()
{
  if (!m_password.isEmpty()) {
    std::vector<TCHAR> blanks(m_password.getLength() + 1, _T(' '));
    blanks.back() = 0;
    m_password.setString(&blanks.front());
    m_password.setString(_T(""));
  }
}

BOOL SaveCredentialsDialog::onInitDialog()
{
  setControlById(m_userBox, IDC_SAVECRED_USER);
  setControlById(m_passwordBox, IDC_SAVECRED_PASSWORD);

  StringStorage text;
  text.format(_T("%s checks the logon and encrypts it so that only it can read it, and ")
              _T("accepts it only from this computer at its current IP address."),
              m_serverName.getString());
  SetDlgItemText(m_ctrlThis.getWindow(), IDC_SAVECRED_TEXT, text.getString());

  // The current Windows account is the usual choice.
  TCHAR name[512];
  ULONG size = sizeof(name) / sizeof(TCHAR);
  if (GetUserNameEx(NameSamCompatible, name, &size)) {
    m_userBox.setText(name);
  }
  m_passwordBox.setFocus();
  return FALSE;
}

BOOL SaveCredentialsDialog::onCommand(UINT controlID, UINT notificationID)
{
  if (controlID == IDOK) {
    m_userBox.getText(&m_user);
    m_passwordBox.getText(&m_password);
    m_passwordBox.setText(_T(""));
    if (m_password.isEmpty()) {
      MessageBox(m_ctrlThis.getWindow(), _T("Enter the password."),
                 _T("Save Credentials"), MB_OK | MB_ICONWARNING);
      m_passwordBox.setFocus();
      return TRUE;
    }
    kill(IDOK);
    return TRUE;
  }
  if (controlID == IDCANCEL) {
    kill(IDCANCEL);
    return TRUE;
  }
  return FALSE;
}
