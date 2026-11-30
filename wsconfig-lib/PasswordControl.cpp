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

#include "PasswordControl.h"

#include "util/VncPassCrypt.h"
#include "util/StringTable.h"
#include "util/AnsiStringStorage.h"

#include "ChangePasswordDialog.h"

#include "tvnserver/resource.h"

PasswordControl::PasswordControl(Control *changeButton, Control *unsetButton)
: m_enabled(true), m_changeButton(changeButton), m_unsetButton(unsetButton)
{
  updateControlsState();
}

PasswordControl::~PasswordControl()
{
  releaseCryptedPassword();
}

bool PasswordControl::hasPassword() const
{
  return m_cryptedPassword.size() != 0;
}

void PasswordControl::setEnabled(bool enabled)
{
  m_enabled = enabled;

  updateControlsState();
}

void PasswordControl::unsetPassword(bool promtUser, HWND parentWindow)
{
  if (promtUser) {
    if (MessageBox(parentWindow,
      StringTable::getString(IDS_UNSET_PASSWORD_PROMT),
      StringTable::getString(IDS_MBC_TVNCONTROL), MB_YESNO | MB_ICONQUESTION) == IDNO) {
      return;
    }
  }

  releaseCryptedPassword();

  updateControlsState();
}

void PasswordControl::setPassword(const TCHAR *plainText)
{
  // The change password dialog limits the length, so this only fails for
  // an empty password, which leaves the previous one in place.
  UINT8 passwordRecord[PasswordRecord::SIZE];
  if (PasswordRecord::create(plainText, passwordRecord)) {
    setPasswordRecord(passwordRecord);
    SecureZeroMemory(passwordRecord, sizeof(passwordRecord));
  }

  updateControlsState();
}

void PasswordControl::setPasswordRecord(const UINT8 (&passwordRecord)[PasswordRecord::SIZE])
{
  releaseCryptedPassword();

  m_cryptedPassword.assign(passwordRecord, passwordRecord + PasswordRecord::SIZE);

  updateControlsState();
}

bool PasswordControl::getPasswordRecord(UINT8 (&passwordRecord)[PasswordRecord::SIZE]) const
{
  if (m_cryptedPassword.size() != PasswordRecord::SIZE) {
    return false;
  }

  memcpy(passwordRecord, &m_cryptedPassword.front(), PasswordRecord::SIZE);
  return true;
}

bool PasswordControl::showChangePasswordModalDialog(Control *parent)
{
  ChangePasswordDialog changePasswordDialog(parent, !hasPassword());

  if (changePasswordDialog.showModal() != IDOK) {
    return false;
  }

  setPassword(changePasswordDialog.getPasswordInPlainText());

  return true;
}

void PasswordControl::updateControlsState()
{
  if (m_changeButton != 0) {
    if (hasPassword()) {
      m_changeButton->setText(StringTable::getString(IDS_CHANGE_PASSWORD_CAPTION));
    } else {
      m_changeButton->setText(StringTable::getString(IDS_SET_PASSWORD_CAPTION));
    }
    m_changeButton->setEnabled(m_enabled);
  }
  if (m_unsetButton != 0) {
    m_unsetButton->setEnabled(m_enabled && hasPassword());
  }
}

void PasswordControl::releaseCryptedPassword()
{
  if (!m_cryptedPassword.empty()) {
    SecureZeroMemory(&m_cryptedPassword.front(), m_cryptedPassword.size());
  }
  m_cryptedPassword.resize(0);
}
