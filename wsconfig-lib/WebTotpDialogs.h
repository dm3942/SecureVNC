// Copyright (C) 2026 SecureVNC project contributors (github.com/dm3942/SecureVNC).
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
//

#ifndef __WEBTOTPDIALOGS_H__
#define __WEBTOTPDIALOGS_H__

#include "gui/BaseDialog.h"
#include "gui/TextBox.h"
#include "gui/ListBox.h"
#include "server-config-lib/WebTotp.h"

#include <vector>

//
// Shows a new secret as a QR code and saves it once the user typed a code
// from the app (so the app, and its clock, are known to work).
//
class WebTotpEnrolDialog : public BaseDialog
{
public:
  WebTotpEnrolDialog();
  virtual ~WebTotpEnrolDialog();

  void setAccount(const TCHAR *sid, const TCHAR *userName);

protected:
  virtual BOOL onInitDialog();
  virtual BOOL onNotify(UINT controlID, LPARAM data) { return TRUE; }
  virtual BOOL onCommand(UINT controlID, UINT notificationID);
  virtual BOOL onDestroy();

private:
  void onSave();
  void forgetSecret();

  StringStorage m_sid;
  StringStorage m_userName;
  std::vector<BYTE> m_secret;
  HBITMAP m_qrBitmap;
  TextBox m_code;
};

//
// "Authenticators" of the Web Access tab: the accounts that have an
// authenticator app. Changes are saved at once (not with Apply).
//
class WebTotpUsersDialog : public BaseDialog
{
public:
  WebTotpUsersDialog();
  virtual ~WebTotpUsersDialog();

  // How many accounts have an authenticator.
  static size_t countAccounts();

protected:
  virtual BOOL onInitDialog();
  virtual BOOL onNotify(UINT controlID, LPARAM data) { return TRUE; }
  virtual BOOL onCommand(UINT controlID, UINT notificationID);
  virtual BOOL onDestroy() { return TRUE; }

private:
  void refreshList(const TCHAR *selectSid = 0);
  void onAdd();
  void onRemove();
  void updateButtons();

  ListBox m_list;
  TextBox m_userName;
  Control m_removeButton;
  std::vector<WebTotp::Account> m_accounts;
  WebTotpEnrolDialog m_enrolDialog;
};

#endif // __WEBTOTPDIALOGS_H__
