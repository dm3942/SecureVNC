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

#include "tvnserver/resource.h"
#include "WebAccessConfigDialog.h"
#include "ConfigDialog.h"
#include "CommonInputValidation.h"
#include "UIDataAccess.h"
#include "network/TlsCertificate.h"
#include "win-system/Environment.h"

#include <wincrypt.h>
#include <cryptuiapi.h>

#pragma comment(lib, "cryptui.lib")
#pragma comment(lib, "crypt32.lib")

WebAccessConfigDialog::WebAccessConfigDialog()
: BaseDialog(IDD_CONFIG_WEB_PAGE), m_parentDialog(NULL)
{
}

WebAccessConfigDialog::~WebAccessConfigDialog()
{
}

void WebAccessConfigDialog::setParentDialog(BaseDialog *dialog)
{
  m_parentDialog = dialog;
}

BOOL WebAccessConfigDialog::onInitDialog()
{
  m_config = Configurator::getInstance()->getServerConfig();
  initControls();
  updateUI();
  return TRUE;
}

void WebAccessConfigDialog::onChange()
{
  ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
}

BOOL WebAccessConfigDialog::onCommand(UINT controlID, UINT notificationID)
{
  if (notificationID == BN_CLICKED) {
    switch (controlID) {
    case IDC_ALLOW_SESSION_SHARING:
      updateControlDependencies();
      onChange();
      break;
    case IDC_WEB_ALLOW_TLS12:
    case IDC_SHARE_ENDS_WITH_SESSION:
      onChange();
      break;
    case IDC_WEB_REQUIRE_TOTP:
      if (m_requireTotp.isChecked() && WebTotpUsersDialog::countAccounts() == 0) {
        MessageBox(m_ctrlThis.getWindow(),
                   _T("Nobody has an authenticator app yet, so nobody could log on to Web ")
                   _T("Access.\n\nClick Authenticators... to set one up for each person ")
                   _T("who uses Web Access."),
                   _T("SecureVNC Web Access"), MB_OK | MB_ICONINFORMATION);
      }
      onChange();
      break;
    case IDC_WEB_TOTP_USERS:
      m_totpUsersDialog.showModal();
      break;
    case IDC_ACCEPT_HTTP_CONNECTIONS:
    case IDC_WEB_CERT_SELF_SIGNED:
    case IDC_WEB_CERT_STORE:
      updateControlDependencies();
      updateCertificateInfo();
      onChange();
      break;
    case IDC_WEB_CERT_SELECT:
      selectCertificate();
      break;
    case IDC_WEB_URL_COPY:
      copyUrl();
      break;
    }
  } else if (notificationID == EN_UPDATE) {
    if (controlID == IDC_WEB_CERT_THUMBPRINT) {
      updateCertificateInfo();
      onChange();
    } else if (controlID == IDC_HTTP_PORT) {
      updateUrl();
      onChange();
    } else if (controlID == IDC_SHARE_EXPIRY_MINUTES || controlID == IDC_SHARE_MAX_VIEWERS) {
      onChange();
    }
  }
  return TRUE;
}

bool WebAccessConfigDialog::isWebAccessEnabled()
{
  return m_acceptHttpConnections.isChecked();
}

bool WebAccessConfigDialog::getEnteredPort(int *port)
{
  return UIDataAccess::queryValueAsInt(&m_httpPort, port);
}

void WebAccessConfigDialog::showPortConflict()
{
  CommonInputValidation::notifyValidationError(
    &m_httpPort, StringTable::getString(IDS_HTTP_RFB_PORTS_ARE_EQUAL));
}

bool WebAccessConfigDialog::validateInput()
{
  if (!m_acceptHttpConnections.isChecked()) {
    return true;
  }
  if (m_requireTotp.isChecked() && WebTotpUsersDialog::countAccounts() == 0) {
    MessageBox(m_ctrlThis.getWindow(),
               _T("Authenticator codes are required, but nobody has an authenticator app, ")
               _T("so nobody could log on to Web Access.\n\nClick Authenticators... to set ")
               _T("one up, or clear \"Also require a code from an authenticator app\"."),
               _T("SecureVNC Web Access"), MB_OK | MB_ICONWARNING);
    return false;
  }
  if (!CommonInputValidation::validatePort(&m_httpPort)) {
    return false;
  }
  if (m_allowSessionSharing.isChecked()) {
    int value = 0;
    if (!UIDataAccess::queryValueAsInt(&m_shareExpiryMinutes, &value) || value < 0 ||
        value > 7 * 24 * 60) {
      CommonInputValidation::notifyValidationError(&m_shareExpiryMinutes,
        _T("Enter the minutes after which an unused share link expires: 0 (no time limit) to 10080 (a week)."));
      return false;
    }
    if (!UIDataAccess::queryValueAsInt(&m_shareMaxViewers, &value) || value < 1 ||
        value > (int)ServerConfig::MAX_SHARE_VIEWERS) {
      StringStorage message;
      message.format(_T("Enter how many browsers may watch one shared session at a time: 1 to %u."),
                     (unsigned int)ServerConfig::MAX_SHARE_VIEWERS);
      CommonInputValidation::notifyValidationError(&m_shareMaxViewers, message.getString());
      return false;
    }
  }
  if (!m_storeCertificate.isChecked()) {
    return true;
  }
  StringStorage thumbprint;
  m_thumbprint.getText(&thumbprint);
  if (thumbprint.isEmpty()) {
    CommonInputValidation::notifyValidationError(&m_thumbprint,
                                                 StringTable::getString(IDS_WEB_CERT_NEEDED));
    return false;
  }
  // A certificate the server could not use would keep web access off.
  StringStorage problem;
  PCCERT_CONTEXT cert = TlsCertificate::findByThumbprint(thumbprint.getString(),
    Configurator::getInstance()->getServiceFlag(), &problem);
  if (cert == NULL) {
    CommonInputValidation::notifyValidationError(&m_thumbprint, problem.getString());
    return false;
  }
  CertFreeCertificateContext(cert);
  return true;
}

void WebAccessConfigDialog::updateUI()
{
  m_acceptHttpConnections.check(m_config->isAcceptingHttpConnections());
  m_httpPort.setSignedInt(m_config->getHttpPort());
  m_allowSessionSharing.check(m_config->isSessionSharingAllowed());
  m_allowTls12.check(m_config->isWebTls12Allowed());
  m_requireTotp.check(m_config->isWebTotpRequired());
  m_shareEndsWithSession.check(m_config->isShareLinkEndingWithSession());
  m_shareExpiryMinutes.setUnsignedInt(m_config->getShareLinkExpiryMinutes());
  m_shareMaxViewers.setUnsignedInt(m_config->getShareMaxViewers());
  StringStorage thumbprint;
  m_config->getWebCertificateThumbprint(&thumbprint);
  m_selfSigned.check(thumbprint.isEmpty());
  m_storeCertificate.check(!thumbprint.isEmpty());
  m_thumbprint.setText(thumbprint.getString());
  updateControlDependencies();
  updateCertificateInfo();
  updateUrl();
}

void WebAccessConfigDialog::updateUrl()
{
  // Browsers on other computers reach this one by its full DNS name
  // (only by "localhost" when the server accepts loopback connections only).
  StringStorage host(_T("localhost"));
  if (!m_config->isOnlyLoopbackConnectionsAllowed()) {
    TCHAR name[256];
    DWORD size = sizeof(name) / sizeof(TCHAR);
    if (GetComputerNameEx(ComputerNameDnsFullyQualified, name, &size) && size > 0) {
      host.setString(name);
    } else {
      size = sizeof(name) / sizeof(TCHAR);
      if (GetComputerName(name, &size)) {
        host.setString(name);
      }
    }
  }
  int port = 0;
  StringStorage url;
  if (UIDataAccess::queryValueAsInt(&m_httpPort, &port) && port > 0 && port <= 65535) {
    if (port == 443) {
      url.format(_T("https://%s/"), host.getString());
    } else {
      url.format(_T("https://%s:%d/"), host.getString(), port);
    }
  }
  m_url.setText(url.getString());
}

void WebAccessConfigDialog::copyUrl()
{
  StringStorage url;
  m_url.getText(&url);
  if (url.isEmpty() || !OpenClipboard(m_ctrlThis.getWindow())) {
    return;
  }
  EmptyClipboard();
  size_t bytes = (url.getLength() + 1) * sizeof(TCHAR);
  HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
  if (memory != NULL) {
    memcpy(GlobalLock(memory), url.getString(), bytes);
    GlobalUnlock(memory);
#ifdef UNICODE
    UINT format = CF_UNICODETEXT;
#else
    UINT format = CF_TEXT;
#endif
    if (SetClipboardData(format, memory) == NULL) {
      GlobalFree(memory);
    }
  }
  CloseClipboard();
  m_url.setFocus();
  SendMessage(m_url.getWindow(), EM_SETSEL, 0, -1);
}

void WebAccessConfigDialog::apply()
{
  m_config->acceptHttpConnections(m_acceptHttpConnections.isChecked());
  int port;
  if (UIDataAccess::queryValueAsInt(&m_httpPort, &port)) {
    m_config->setHttpPort(port);
  }
  m_config->allowSessionSharing(m_allowSessionSharing.isChecked());
  m_config->allowWebTls12(m_allowTls12.isChecked());
  m_config->requireWebTotp(m_requireTotp.isChecked());
  // VNC passwords are no longer supported.
  m_config->setWebWindowsAccountsOnly(true);
  m_config->setShareLinkEndsWithSession(m_shareEndsWithSession.isChecked());
  int value;
  if (UIDataAccess::queryValueAsInt(&m_shareExpiryMinutes, &value) && value >= 0) {
    m_config->setShareLinkExpiryMinutes((UINT32)value);
  }
  if (UIDataAccess::queryValueAsInt(&m_shareMaxViewers, &value) && value >= 1) {
    m_config->setShareMaxViewers((UINT32)value);
  }
  StringStorage thumbprint;
  if (m_storeCertificate.isChecked()) {
    m_thumbprint.getText(&thumbprint);
  }
  m_config->setWebCertificateThumbprint(thumbprint.getString());
}

void WebAccessConfigDialog::initControls()
{
  HWND hwnd = m_ctrlThis.getWindow();
  m_acceptHttpConnections.setWindow(GetDlgItem(hwnd, IDC_ACCEPT_HTTP_CONNECTIONS));
  m_httpPort.setWindow(GetDlgItem(hwnd, IDC_HTTP_PORT));
  m_httpPortSpin.setWindow(GetDlgItem(hwnd, IDC_HTTP_PORT_SPIN));
  m_selfSigned.setWindow(GetDlgItem(hwnd, IDC_WEB_CERT_SELF_SIGNED));
  m_storeCertificate.setWindow(GetDlgItem(hwnd, IDC_WEB_CERT_STORE));
  m_thumbprint.setWindow(GetDlgItem(hwnd, IDC_WEB_CERT_THUMBPRINT));
  m_selectButton.setWindow(GetDlgItem(hwnd, IDC_WEB_CERT_SELECT));
  m_certificateInfo.setWindow(GetDlgItem(hwnd, IDC_WEB_CERT_INFO));
  m_url.setWindow(GetDlgItem(hwnd, IDC_WEB_URL));
  m_copyUrlButton.setWindow(GetDlgItem(hwnd, IDC_WEB_URL_COPY));
  m_allowSessionSharing.setWindow(GetDlgItem(hwnd, IDC_ALLOW_SESSION_SHARING));
  m_allowTls12.setWindow(GetDlgItem(hwnd, IDC_WEB_ALLOW_TLS12));
  m_requireTotp.setWindow(GetDlgItem(hwnd, IDC_WEB_REQUIRE_TOTP));
  m_totpUsersButton.setWindow(GetDlgItem(hwnd, IDC_WEB_TOTP_USERS));
  m_totpUsersDialog.setParent(&m_ctrlThis);
  m_shareEndsWithSession.setWindow(GetDlgItem(hwnd, IDC_SHARE_ENDS_WITH_SESSION));
  m_shareExpiryMinutes.setWindow(GetDlgItem(hwnd, IDC_SHARE_EXPIRY_MINUTES));
  m_shareMaxViewers.setWindow(GetDlgItem(hwnd, IDC_SHARE_MAX_VIEWERS));
  if (Environment::isTls13Supported()) {
    // The server has no TLS 1.2 code here (SecureVNCTls12.dll is installed
    // and loaded only on Windows without TLS 1.3).
    m_allowTls12.setText(_T("TLS 1.2 is not available: this Windows supports TLS 1.3."));
  }

  m_httpPortSpin.setBuddy(&m_httpPort);
  m_httpPortSpin.setAccel(0, 1);
  m_httpPortSpin.setRange32(1, 65535);
}

void WebAccessConfigDialog::updateControlDependencies()
{
  bool enabled = m_acceptHttpConnections.isChecked();
  bool fromStore = m_storeCertificate.isChecked();
  m_httpPort.setEnabled(enabled);
  m_url.setEnabled(enabled);
  m_copyUrlButton.setEnabled(enabled);
  m_allowSessionSharing.setEnabled(enabled);
  bool sharing = enabled && m_allowSessionSharing.isChecked();
  m_shareEndsWithSession.setEnabled(sharing);
  m_shareExpiryMinutes.setEnabled(sharing);
  m_shareMaxViewers.setEnabled(sharing);
  m_allowTls12.setEnabled(enabled && !Environment::isTls13Supported());
  m_requireTotp.setEnabled(enabled);
  m_totpUsersButton.setEnabled(enabled);
  m_httpPortSpin.setEnabled(enabled);
  m_selfSigned.setEnabled(enabled);
  m_storeCertificate.setEnabled(enabled);
  m_thumbprint.setEnabled(enabled && fromStore);
  m_selectButton.setEnabled(enabled && fromStore);
  m_httpPortSpin.invalidate();
}

static void formatCertificateName(PCCERT_CONTEXT cert, DWORD flags, StringStorage *name)
{
  TCHAR buffer[256];
  buffer[0] = 0;
  CertGetNameString(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags, NULL,
                    buffer, sizeof(buffer) / sizeof(TCHAR));
  name->setString(buffer);
}

void WebAccessConfigDialog::updateCertificateInfo()
{
  PCCERT_CONTEXT cert = NULL;
  if (!m_storeCertificate.isChecked()) {
    // Automatic: show the CA-issued certificate the server would pick.
    cert = TlsCertificate::findCaIssuedComputerCertificate(
      Configurator::getInstance()->getServiceFlag());
    if (cert == NULL) {
      m_certificateInfo.setText(StringTable::getString(IDS_WEB_CERT_SELF_SIGNED_INFO));
      return;
    }
  } else {
    StringStorage thumbprint;
    m_thumbprint.getText(&thumbprint);
    if (thumbprint.isEmpty()) {
      m_certificateInfo.setText(StringTable::getString(IDS_WEB_CERT_NEEDED));
      return;
    }
    StringStorage problem;
    cert = TlsCertificate::findByThumbprint(thumbprint.getString(),
      Configurator::getInstance()->getServiceFlag(), &problem);
    if (cert == NULL) {
      m_certificateInfo.setText(problem.getString());
      return;
    }
  }
  StringStorage subject;
  StringStorage issuer;
  formatCertificateName(cert, 0, &subject);
  formatCertificateName(cert, CERT_NAME_ISSUER_FLAG, &issuer);
  SYSTEMTIME expiry;
  FILETIME localTime;
  FileTimeToLocalFileTime(&cert->pCertInfo->NotAfter, &localTime);
  FileTimeToSystemTime(&localTime, &expiry);
  TCHAR date[64];
  GetDateFormat(LOCALE_USER_DEFAULT, DATE_SHORTDATE, &expiry, NULL, date,
                sizeof(date) / sizeof(TCHAR));
  CertFreeCertificateContext(cert);

  StringStorage info;
  info.format(StringTable::getString(IDS_WEB_CERT_INFO_FORMAT),
              subject.getString(), issuer.getString(), date);
  m_certificateInfo.setText(info.getString());
}

void WebAccessConfigDialog::selectCertificate()
{
  // The service reads the computer's Personal store, the application the
  // user's one.
  DWORD location = Configurator::getInstance()->getServiceFlag() ?
                   CERT_SYSTEM_STORE_LOCAL_MACHINE : CERT_SYSTEM_STORE_CURRENT_USER;
  HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, NULL,
                                   location | CERT_STORE_READONLY_FLAG, L"MY");
  if (store == NULL) {
    return;
  }
  PCCERT_CONTEXT cert = CryptUIDlgSelectCertificateFromStore(
    store, m_ctrlThis.getWindow(),
    StringTable::getString(IDS_WEB_CERT_SELECT_TITLE),
    StringTable::getString(IDS_WEB_CERT_SELECT_TEXT),
    0, 0, NULL);
  if (cert != NULL) {
    StringStorage thumbprint;
    TlsCertificate::getThumbprint(cert, &thumbprint);
    CertFreeCertificateContext(cert);
    m_thumbprint.setText(thumbprint.getString());
    updateCertificateInfo();
    onChange();
  }
  CertCloseStore(store, 0);
}
