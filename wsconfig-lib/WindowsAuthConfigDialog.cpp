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
#include "WindowsAuthConfigDialog.h"
#include "ConfigDialog.h"
#include "network/TlsCertificate.h"
#include "util/StringParser.h"

#include <vector>

WindowsAuthConfigDialog::WindowsAuthConfigDialog()
: BaseDialog(IDD_CONFIG_WINDOWS_AUTH_PAGE), m_parentDialog(NULL)
{
}

WindowsAuthConfigDialog::~WindowsAuthConfigDialog()
{
}

void WindowsAuthConfigDialog::setParentDialog(BaseDialog *dialog)
{
  m_parentDialog = dialog;
}

BOOL WindowsAuthConfigDialog::onInitDialog()
{
  m_config = Configurator::getInstance()->getServerConfig();
  initControls();
  updateUI();
  return TRUE;
}

BOOL WindowsAuthConfigDialog::onCommand(UINT controlID, UINT notificationID)
{
  if (notificationID == BN_CLICKED && controlID == IDC_USE_WINDOWS_AUTH) {
    updateControlDependencies();
    ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
  } else if (notificationID == EN_UPDATE &&
             (controlID == IDC_WINAUTH_FULL_GROUP ||
              controlID == IDC_WINAUTH_VIEWONLY_GROUP ||
              controlID == IDC_GROUP_CHECK_HOURS)) {
    ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
  }
  return TRUE;
}

bool WindowsAuthConfigDialog::validateInput()
{
  StringStorage hoursText;
  m_groupCheckHours.getText(&hoursText);
  int hours = -1;
  if (!StringParser::parseInt(hoursText.getString(), &hours) || hours < 0 || hours > 720) {
    MessageBox(m_ctrlThis.getWindow(),
               _T("Enter how often, in hours, connected accounts are checked against the groups: ")
               _T("0 (only at logon) to 720."),
               StringTable::getString(IDS_CAPTION_BAD_INPUT), MB_ICONSTOP | MB_OK);
    m_groupCheckHours.setFocus();
    return false;
  }
  if (!isServiceMode() && !m_useWindowsAuth.isChecked()) {
    return true;
  }
  return validateAccountName(&m_fullAccessGroup) &&
         validateAccountName(&m_viewOnlyGroup);
}

bool WindowsAuthConfigDialog::isServiceMode()
{
  return Configurator::getInstance()->getServiceFlag();
}

bool WindowsAuthConfigDialog::validateAccountName(TextBox *textBox)
{
  StringStorage name;
  textBox->getText(&name);
  if (name.isEmpty()) {
    return true;
  }

  DWORD sidSize = 0;
  DWORD domainSize = 0;
  SID_NAME_USE use;
  LookupAccountName(NULL, name.getString(), NULL, &sidSize, NULL, &domainSize, &use);
  if (sidSize != 0) {
    std::vector<UINT8> sid(sidSize);
    std::vector<TCHAR> domain(domainSize + 1);
    if (LookupAccountName(NULL, name.getString(), &sid.front(), &sidSize,
                          &domain.front(), &domainSize, &use)) {
      return true;
    }
  }

  StringStorage message;
  message.format(StringTable::getString(IDS_WINAUTH_UNKNOWN_ACCOUNT), name.getString());
  MessageBox(m_ctrlThis.getWindow(),
             message.getString(),
             StringTable::getString(IDS_CAPTION_BAD_INPUT),
             MB_ICONSTOP | MB_OK);
  textBox->setFocus();
  return false;
}

void WindowsAuthConfigDialog::updateUI()
{
  StringStorage name;
  showServerFingerprint();
  // The service always uses Windows logon.
  m_useWindowsAuth.check(isServiceMode() || m_config->isUsingWindowsAuthentication());
  m_config->getWindowsAuthFullAccessGroup(&name);
  m_fullAccessGroup.setText(name.getString());
  m_config->getWindowsAuthViewOnlyGroup(&name);
  m_viewOnlyGroup.setText(name.getString());
  m_groupCheckHours.setUnsignedInt(m_config->getGroupMembershipCheckHours());
  updateControlDependencies();
}

void WindowsAuthConfigDialog::apply()
{
  StringStorage name;
  if (!isServiceMode()) {
    // The service always uses Windows logon (see updateUI()).
    m_config->useWindowsAuthentication(m_useWindowsAuth.isChecked());
  }
  m_fullAccessGroup.getText(&name);
  m_config->setWindowsAuthFullAccessGroup(name.getString());
  m_viewOnlyGroup.getText(&name);
  m_config->setWindowsAuthViewOnlyGroup(name.getString());
  m_groupCheckHours.getText(&name);
  int hours = 0;
  if (StringParser::parseInt(name.getString(), &hours) && hours >= 0) {
    m_config->setGroupMembershipCheckHours((UINT32)hours);
  }
}

void WindowsAuthConfigDialog::initControls()
{
  HWND hwnd = m_ctrlThis.getWindow();
  m_tlsFingerprint.setWindow(GetDlgItem(hwnd, IDC_TLS_FINGERPRINT));
  m_useWindowsAuth.setWindow(GetDlgItem(hwnd, IDC_USE_WINDOWS_AUTH));
  m_fullAccessGroup.setWindow(GetDlgItem(hwnd, IDC_WINAUTH_FULL_GROUP));
  m_viewOnlyGroup.setWindow(GetDlgItem(hwnd, IDC_WINAUTH_VIEWONLY_GROUP));
  m_groupCheckHours.setWindow(GetDlgItem(hwnd, IDC_GROUP_CHECK_HOURS));
}

void WindowsAuthConfigDialog::showServerFingerprint()
{
  // Same store the server uses: the computer's for the service.
  bool machineStore = Configurator::getInstance()->getServiceFlag();
  StringStorage configured;
  Configurator::getInstance()->getServerConfig()->getWebCertificateThumbprint(&configured);
  TlsCertificate::ServerCertificateSource source;
  StringStorage problem;
  PCCERT_CONTEXT cert = TlsCertificate::selectServerCertificate(configured.getString(),
                                                                machineStore, false,
                                                                &source, &problem);
  if (cert == NULL && source == TlsCertificate::CONFIGURED) {
    // Viewer sessions then fall back to the self-signed certificate.
    cert = TlsCertificate::selectServerCertificate(_T(""), machineStore, false, &source,
                                                   &problem);
  }
  if (cert == NULL) {
    m_tlsFingerprint.setText(StringTable::getString(IDS_TLS_NO_CERTIFICATE_YET));
    return;
  }
  StringStorage fingerprint;
  TlsCertificate::getThumbprint(cert, &fingerprint);
  CertFreeCertificateContext(cert);
  m_tlsFingerprint.setText(fingerprint.getString());
}

void WindowsAuthConfigDialog::updateControlDependencies()
{
  bool serviceMode = isServiceMode();
  bool enabled = m_useWindowsAuth.isChecked();
  m_useWindowsAuth.setEnabled(!serviceMode);
  m_fullAccessGroup.setEnabled(enabled);
  m_viewOnlyGroup.setEnabled(enabled);
}
