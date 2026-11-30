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


#ifndef _SAVE_CREDENTIALS_DIALOG_H_
#define _SAVE_CREDENTIALS_DIALOG_H_

#include "gui/BaseDialog.h"
#include "gui/TextBox.h"
#include "resource.h"

//
// Asks for the logon to save in a .vnc file: a Windows account, or an empty
// user name and the server's VNC password. showModal() returns IDOK or
// IDCANCEL.
//
class SaveCredentialsDialog : public BaseDialog
{
public:
  SaveCredentialsDialog(const TCHAR *serverName);
  virtual ~SaveCredentialsDialog();

  void getUserName(StringStorage *user) const { *user = m_user; }
  void getPassword(StringStorage *password) const { *password = m_password; }
  // Overwrites the password kept by the dialog.
  void wipePassword();

protected:
  BOOL onInitDialog();
  BOOL onCommand(UINT controlID, UINT notificationID);

private:
  StringStorage m_serverName;
  StringStorage m_user;
  StringStorage m_password;
  TextBox m_userBox;
  TextBox m_passwordBox;
};

#endif
