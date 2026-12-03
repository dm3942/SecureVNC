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

#include "tvnserver/resource.h"
#include "WebTotpDialogs.h"
#include "QrCode.h"
#include "server-config-lib/Configurator.h"

static const TCHAR CAPTION[] = _T("SecureVNC Web Access");

static bool isService()
{
  return Configurator::getInstance()->getServiceFlag();
}

//
// WebTotpEnrolDialog.
//

WebTotpEnrolDialog::WebTotpEnrolDialog()
: BaseDialog(IDD_WEB_TOTP_ENROL), m_qrBitmap(NULL)
{
}

WebTotpEnrolDialog::~WebTotpEnrolDialog()
{
  forgetSecret();
}

void WebTotpEnrolDialog::setAccount(const TCHAR *sid, const TCHAR *userName)
{
  m_sid.setString(sid);
  m_userName.setString(userName);
}

void WebTotpEnrolDialog::forgetSecret()
{
  if (!m_secret.empty()) {
    SecureZeroMemory(&m_secret.front(), m_secret.size());
  }
  m_secret.clear();
  if (m_qrBitmap != NULL) {
    DeleteObject(m_qrBitmap);
    m_qrBitmap = NULL;
  }
}

BOOL WebTotpEnrolDialog::onInitDialog()
{
  HWND hwnd = m_ctrlThis.getWindow();
  m_code.setWindow(GetDlgItem(hwnd, IDC_TOTP_CODE));
  m_code.setTextLengthLimit(7);

  StringStorage title;
  title.format(_T("Set up an authenticator app for %s"), m_userName.getString());
  SetDlgItemText(hwnd, IDC_TOTP_ENROL_TITLE, title.getString());

  forgetSecret();
  WebTotp::generateSecret(&m_secret);

  // The key, in groups of four for typing.
  StringStorage key;
  WebTotp::toBase32(m_secret, &key);
  std::basic_string<TCHAR> grouped;
  for (size_t i = 0; i < key.getLength(); i++) {
    if (i > 0 && i % 4 == 0) {
      grouped += _T(' ');
    }
    grouped += key.getString()[i];
  }
  SetDlgItemText(hwnd, IDC_TOTP_KEY, grouped.c_str());
  key.setString(_T(""));

  StringStorage uri;
  WebTotp::makeUri(m_secret, m_userName.getString(), &uri);
  // The address is plain ASCII (everything else is percent-encoded).
  std::string ascii;
  for (size_t i = 0; i < uri.getLength(); i++) {
    ascii += (char)uri.getString()[i];
  }
  uri.setString(_T(""));
  try {
    QrCode qr(ascii);
    HWND picture = GetDlgItem(hwnd, IDC_TOTP_QR);
    RECT rect;
    GetClientRect(picture, &rect);
    m_qrBitmap = qr.createBitmap(min(rect.right - rect.left, rect.bottom - rect.top));
    if (m_qrBitmap != NULL) {
      SendMessage(picture, STM_SETIMAGE, IMAGE_BITMAP, (LPARAM)m_qrBitmap);
    }
  } catch (Exception &) {
    // The key can still be typed in.
  }
  SecureZeroMemory(&ascii[0], ascii.size());

  m_code.setFocus();
  return FALSE;
}

BOOL WebTotpEnrolDialog::onDestroy()
{
  forgetSecret();
  return TRUE;
}

BOOL WebTotpEnrolDialog::onCommand(UINT controlID, UINT notificationID)
{
  if (controlID == IDOK) {
    onSave();
  } else if (controlID == IDCANCEL) {
    forgetSecret();
    kill(IDCANCEL);
  }
  return TRUE;
}

void WebTotpEnrolDialog::onSave()
{
  StringStorage typed;
  m_code.getText(&typed);
  std::string code;
  for (size_t i = 0; i < typed.getLength(); i++) {
    code += (char)typed.getString()[i];
  }
  if (!WebTotp::isCurrentCode(m_secret, code)) {
    MessageBox(m_ctrlThis.getWindow(),
               _T("That is not the code the app shows now.\n\n")
               _T("Enter the 6-digit code shown for this account. If it still does not ")
               _T("match, check that the date and time on the phone and on this computer ")
               _T("are set automatically."),
               CAPTION, MB_OK | MB_ICONWARNING);
    m_code.setFocus();
    return;
  }
  StringStorage problem;
  if (!WebTotp::save(isService(), m_sid.getString(), m_userName.getString(), m_secret,
                     &problem)) {
    MessageBox(m_ctrlThis.getWindow(), problem.getString(), CAPTION, MB_OK | MB_ICONERROR);
    return;
  }
  forgetSecret();
  kill(IDOK);
}

//
// WebTotpUsersDialog.
//

WebTotpUsersDialog::WebTotpUsersDialog()
: BaseDialog(IDD_WEB_TOTP_USERS)
{
}

WebTotpUsersDialog::~WebTotpUsersDialog()
{
}

size_t WebTotpUsersDialog::countAccounts()
{
  std::vector<WebTotp::Account> accounts;
  WebTotp::list(isService(), &accounts);
  return accounts.size();
}

BOOL WebTotpUsersDialog::onInitDialog()
{
  HWND hwnd = m_ctrlThis.getWindow();
  m_list.setWindow(GetDlgItem(hwnd, IDC_TOTP_USER_LIST));
  m_userName.setWindow(GetDlgItem(hwnd, IDC_TOTP_USER_NAME));
  m_removeButton.setWindow(GetDlgItem(hwnd, IDC_TOTP_REMOVE));
  m_enrolDialog.setParent(&m_ctrlThis);
  refreshList();
  m_userName.setFocus();
  return FALSE;
}

void WebTotpUsersDialog::refreshList(const TCHAR *selectSid)
{
  WebTotp::list(isService(), &m_accounts);
  m_list.clear();
  for (size_t i = 0; i < m_accounts.size(); i++) {
    SYSTEMTIME utc, local;
    FileTimeToSystemTime(&m_accounts[i].created, &utc);
    SystemTimeToTzSpecificLocalTime(NULL, &utc, &local);
    TCHAR date[64];
    date[0] = 0;
    GetDateFormat(LOCALE_USER_DEFAULT, DATE_SHORTDATE, &local, NULL, date,
                  sizeof(date) / sizeof(TCHAR));
    StringStorage text;
    text.format(_T("%s  (set up %s)"), m_accounts[i].userName.getString(), date);
    m_list.addString(text.getString(), (void *)i);
  }
  for (size_t i = 0; selectSid != 0 && i < m_accounts.size(); i++) {
    if (m_accounts[i].sid.isEqualTo(selectSid)) {
      m_list.setSelectedIndex((int)i);
    }
  }
  updateButtons();
}

void WebTotpUsersDialog::updateButtons()
{
  m_removeButton.setEnabled(m_list.getSelectedIndex() >= 0);
}

BOOL WebTotpUsersDialog::onCommand(UINT controlID, UINT notificationID)
{
  switch (controlID) {
  case IDC_TOTP_ADD:
    if (notificationID == BN_CLICKED) {
      onAdd();
    }
    break;
  case IDC_TOTP_REMOVE:
    if (notificationID == BN_CLICKED) {
      onRemove();
    }
    break;
  case IDC_TOTP_USER_LIST:
    if (notificationID == LBN_SELCHANGE) {
      updateButtons();
    }
    break;
  case IDOK:
  case IDCANCEL:
    kill(IDOK);
    break;
  }
  return TRUE;
}

void WebTotpUsersDialog::onAdd()
{
  StringStorage typed;
  m_userName.getText(&typed);
  StringStorage sid, userName, problem;
  if (!WebTotp::resolveAccount(typed.getString(), &sid, &userName, &problem)) {
    MessageBox(m_ctrlThis.getWindow(), problem.getString(), CAPTION, MB_OK | MB_ICONWARNING);
    m_userName.setFocus();
    return;
  }
  if (WebTotp::isSetUp(isService(), sid.getString())) {
    StringStorage question;
    question.format(_T("%s already has an authenticator app.\n\n")
                    _T("Set up a new one? The old one stops working once the new one is saved."),
                    userName.getString());
    if (MessageBox(m_ctrlThis.getWindow(), question.getString(), CAPTION,
                   MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) {
      return;
    }
  }
  m_enrolDialog.setAccount(sid.getString(), userName.getString());
  if (m_enrolDialog.showModal() == IDOK) {
    m_userName.setText(_T(""));
    refreshList(sid.getString());
  }
}

void WebTotpUsersDialog::onRemove()
{
  int index = m_list.getSelectedIndex();
  if (index < 0 || (size_t)index >= m_accounts.size()) {
    return;
  }
  const WebTotp::Account &account = m_accounts[index];
  StringStorage question;
  question.format(_T("Remove the authenticator app of %s?\n\n")
                  _T("While authenticator codes are required, %s cannot log on to Web ")
                  _T("Access until a new one is set up."),
                  account.userName.getString(), account.userName.getString());
  if (MessageBox(m_ctrlThis.getWindow(), question.getString(), CAPTION,
                 MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) {
    return;
  }
  if (!WebTotp::remove(isService(), account.sid.getString())) {
    MessageBox(m_ctrlThis.getWindow(), _T("Cannot remove the authenticator from the registry."),
               CAPTION, MB_OK | MB_ICONERROR);
  }
  refreshList();
}
