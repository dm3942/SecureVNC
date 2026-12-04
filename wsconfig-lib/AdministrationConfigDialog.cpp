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

#include <string>
#include "tvnserver/resource.h"
#include "AdministrationConfigDialog.h"
#include "CommonInputValidation.h"
#include "UIDataAccess.h"
#include "ConfigDialog.h"
#include "file-lib/File.h"
#include "server-config-lib/ServerConfig.h"
#include "server-config-lib/Configurator.h"
#include "util/CommonHeader.h"
#include "util/StringParser.h"
#include "wsconfig-lib/ChangePasswordDialog.h"
#include "util/StringTable.h"
#include "win-system/Process.h"
#include "tvnserver-app/NamingDefs.h"

AdministrationConfigDialog::AdministrationConfigDialog()
: BaseDialog(IDD_CONFIG_ADMINISTRATION_PAGE), m_parentDialog(NULL)
{
}

AdministrationConfigDialog::~AdministrationConfigDialog()
{
}

void AdministrationConfigDialog::setParentDialog(BaseDialog *dialog)
{
  m_parentDialog = dialog;
}

BOOL AdministrationConfigDialog::onInitDialog()
{
  m_config = Configurator::getInstance()->getServerConfig();

  initControls();
  updateUI();

  return TRUE;
}

BOOL AdministrationConfigDialog::onCommand(UINT controlID, UINT notificationID)
{
  if (notificationID == BN_CLICKED) {
    if (controlID == IDC_SHARED_RADIO1) {
      onShareRadioButtonClick(0);
    } else if (controlID == IDC_SHARED_RADIO2) {
      onShareRadioButtonClick(1);
    } else if (controlID == IDC_SHARED_RADIO3) {
      onShareRadioButtonClick(2);
    } else if (controlID == IDC_SHARED_RADIO4) {
      onShareRadioButtonClick(3);
    } else if (controlID == IDC_SHARED_RADIO5) {
      onShareRadioButtonClick(4);
    } else if (controlID == IDC_OPEN_LOG_FOLDER_BUTTON) {
      onOpenFolderButtonClick();
    } else if (controlID == IDC_DO_NOTHING) {
      onDARadioButtonClick(0);
    } else if (controlID == IDC_LOCK_WORKSTATION) {
      onDARadioButtonClick(1);
    } else if (controlID == IDC_LOGOFF_WORKSTATION) {
      onDARadioButtonClick(2);
    } else if (controlID == IDC_LOG_FOR_ALL_USERS) {
      onLogForAllUsersClick();
    } else if (controlID == IDC_SESSION_ACTIVE) {
      onSessionModeClick(0);
    } else if (controlID == IDC_SESSION_FOLLOW) {
      onSessionModeClick(1);
    } else if (controlID == IDC_SESSION_CONSOLE_ONLY) {
      onSessionModeClick(2);
    } else if (controlID == IDC_SESSION_USER) {
      onSessionModeClick(3);
    } else if (controlID == IDC_NO_SESSION_SWITCHING ||
               controlID == IDC_RESTRICT_SESSION_SWITCHING) {
      onSessionSwitchingClick();
    }

  } else if (notificationID == EN_UPDATE) {
    if (controlID == IDC_LOG_LEVEL || controlID == IDC_SYSLOG_SERVER ||
        controlID == IDC_SESSION_SWITCHING_GROUP) {
      onLogLevelUpdate();
    }
  }
  return TRUE;
}

// The group offered for "Restrict session switching to" (WindowsAccess::ADMINS_GROUP).
static const TCHAR DEFAULT_SWITCHING_GROUP[] = _T("SecureVNC Admins");

// Removes spaces around a group name.
static void trimSpaces(StringStorage *text)
{
  const TCHAR *s = text->getString();
  size_t start = 0;
  size_t end = _tcslen(s);
  while (start < end && (s[start] == _T(' ') || s[start] == _T('\t'))) {
    start++;
  }
  while (end > start && (s[end - 1] == _T(' ') || s[end - 1] == _T('\t'))) {
    end--;
  }
  std::basic_string<TCHAR> trimmed(s + start, end - start);
  text->setString(trimmed.c_str());
}

bool AdministrationConfigDialog::validateInput()
{
  if (!CommonInputValidation::validateUINT(
    &m_logLevel,
    StringTable::getString(IDS_INVALID_LOG_LEVEL))) {
    return false;
  }

  unsigned int logLevel;

  UIDataAccess::queryValueAsUInt(&m_logLevel, &logLevel);

  if (logLevel > 10) {
    CommonInputValidation::notifyValidationError(
      &m_logLevel,
      StringTable::getString(IDS_INVALID_LOG_LEVEL));
    return false;
  }

  StringStorage syslog, host;
  unsigned short port;
  m_syslogServer.getText(&syslog);
  if (!syslog.isEmpty() && !ServerConfig::parseSyslogServer(syslog.getString(), &host, &port)) {
    CommonInputValidation::notifyValidationError(
      &m_syslogServer,
      StringTable::getString(IDS_INVALID_SYSLOG_SERVER));
    return false;
  }

  StringStorage group;
  m_sessionSwitchingGroup.getText(&group);
  trimSpaces(&group);
  if (m_restrictSessionSwitching.isChecked() && !m_noSessionSwitching.isChecked() &&
      group.isEmpty()) {
    CommonInputValidation::notifyValidationError(
      &m_sessionSwitchingGroup,
      _T("Enter the group whose members may switch sessions, for example ")
      _T("\"SecureVNC Admins\" or DOMAIN\\Helpdesk."));
    return false;
  }

  return true;
}

void AdministrationConfigDialog::updateUI()
{
  m_logLevel.setSignedInt(m_config->getLogLevel());
  StringStorage syslog;
  m_config->getSyslogServer(&syslog);
  m_syslogServer.setText(syslog.getString());

  ConfigDialog *configDialog = (ConfigDialog *)m_parentDialog;

  StringStorage logPath;

  m_config->getLogFileDir(&logPath);

  if (logPath.isEmpty()) {
    logPath.setString(StringTable::getString(IDS_LOGPATH_UNAVALIABLE));
    m_openLogPathButton.setEnabled(false);
    m_logPathTB.setEnabled(false);
  }

  m_logPathTB.setText(logPath.getString());

  StringStorage folder;
  getFolderName(logPath.getString(), &folder);

  File folderFile(folder.getString());

  if (folderFile.canRead()) {
    m_openLogPathButton.setEnabled(true);
  } else {
    m_openLogPathButton.setEnabled(false);
  }

  for (int i = 0; i < 5; i++) {
    m_shared[0].check(false);
  }

  if (m_config->isAlwaysShared() && !m_config->isNeverShared() && !m_config->isDisconnectingExistingClients()) {
    m_shared[0].check(true);
  }
  if (!m_config->isAlwaysShared() && m_config->isNeverShared() && !m_config->isDisconnectingExistingClients()) {
    m_shared[1].check(true);
  }
  if (!m_config->isAlwaysShared() && m_config->isNeverShared() && m_config->isDisconnectingExistingClients()) {
    m_shared[2].check(true);
  }
  if (!m_config->isAlwaysShared() && !m_config->isNeverShared() && !m_config->isDisconnectingExistingClients()) {
    m_shared[3].check(true);
  }
  if (!m_config->isAlwaysShared() && !m_config->isNeverShared() && m_config->isDisconnectingExistingClients()) {
    m_shared[4].check(true);
  }

  //
  // When last client disconnects
  //

  for (int i = 0; i < 3; i++) {
    m_disconnectAction[i].check(false);
  }
  switch (m_config->getDisconnectAction()) {
  case ServerConfig::DA_DO_NOTHING:
    m_disconnectAction[0].check(true);
    break;
  case ServerConfig::DA_LOCK_WORKSTATION:
    m_disconnectAction[1].check(true);
    break;
  case ServerConfig::DA_LOGOUT_WORKSTATION:
    m_disconnectAction[2].check(true);
    break;
  }

  m_logForAllUsers.check(m_config->isSaveLogToAllUsersPathFlagEnabled());

  // Only the service switches between Windows sessions.
  bool service = Configurator::getInstance()->getServiceFlag();
  for (int i = 0; i < SESSION_MODES; i++) {
    m_sessionMode[i].check(m_config->getSessionMode() == i);
    m_sessionMode[i].setEnabled(service);
  }
  StringStorage group;
  m_config->getSessionSwitchingGroup(&group);
  m_noSessionSwitching.check(m_config->isSessionSwitchingDisabled());
  m_restrictSessionSwitching.check(!group.isEmpty());
  // Not restricted (the default): offer SecureVNC Admins, used once the box
  // is ticked. Nothing is saved while it stays unticked.
  m_sessionSwitchingGroup.setText(group.isEmpty() ? DEFAULT_SWITCHING_GROUP : group.getString());
  m_noSessionSwitching.setEnabled(service);
  m_restrictSessionSwitching.setEnabled(service && !m_noSessionSwitching.isChecked());
  m_sessionSwitchingGroup.setEnabled(service && !m_noSessionSwitching.isChecked() &&
                                     m_restrictSessionSwitching.isChecked());
}

void AdministrationConfigDialog::apply()
{
  StringStorage logLevelStringStorage;
  m_logLevel.getText(&logLevelStringStorage);

  int logLevel = 0;

  StringParser::parseInt(logLevelStringStorage.getString(), &logLevel);

  m_config->setLogLevel(logLevel);
  StringStorage syslog;
  m_syslogServer.getText(&syslog);
  m_config->setSyslogServer(syslog.getString());

  bool alwaysShared = false;
  bool neverShared = false;
  bool disconnectClients = false;

  if (m_shared[0].isChecked()) {
    alwaysShared = true;
    neverShared = false;
    disconnectClients = false;
  } else if (m_shared[1].isChecked()) {
    alwaysShared = false;
    neverShared = true;
    disconnectClients = false;
  } else if (m_shared[2].isChecked()) {
    alwaysShared = false;
    neverShared = true;
    disconnectClients = true;
  } else if (m_shared[3].isChecked()) {
    alwaysShared = false;
    neverShared = false;
    disconnectClients = false;
  } else if (m_shared[4].isChecked()) {
    alwaysShared = false;
    neverShared = false;
    disconnectClients = true;
  }

  // The control password is replaced by administrator approval (Windows
  // credentials) when settings are saved: drop any old one.
  m_config->useControlAuth(false);
  m_config->setControlAuthAlwaysChecking(false);
  m_config->deleteControlPassword();

  if (m_disconnectAction[0].isChecked()) {
    m_config->setDisconnectAction(ServerConfig::DA_DO_NOTHING);
  } else if (m_disconnectAction[1].isChecked()) {
    m_config->setDisconnectAction(ServerConfig::DA_LOCK_WORKSTATION);
  } else if (m_disconnectAction[2].isChecked()) {
    m_config->setDisconnectAction(ServerConfig::DA_LOGOUT_WORKSTATION);
  }

  m_config->setAlwaysShared(alwaysShared);
  m_config->setNeverShared(neverShared);
  m_config->disconnectExistingClients(disconnectClients);
  m_config->saveLogToAllUsersPath(m_logForAllUsers.isChecked());
  for (int i = 0; i < SESSION_MODES; i++) {
    if (m_sessionMode[i].isChecked()) {
      m_config->setSessionMode(i);
    }
  }
  m_config->setSessionSwitchingDisabled(m_noSessionSwitching.isChecked());
  StringStorage group;
  if (m_restrictSessionSwitching.isChecked()) {
    m_sessionSwitchingGroup.getText(&group);
    trimSpaces(&group);
  }
  m_config->setSessionSwitchingGroup(group.getString());
}

void AdministrationConfigDialog::initControls()
{
  HWND hwnd = m_ctrlThis.getWindow();
  m_logLevel.setWindow(GetDlgItem(hwnd, IDC_LOG_LEVEL));
  m_logPathTB.setWindow(GetDlgItem(hwnd, IDC_LOG_FILEPATH_EDIT));
  m_syslogServer.setWindow(GetDlgItem(hwnd, IDC_SYSLOG_SERVER));
  m_syslogServer.setTextLengthLimit(300);

  m_openLogPathButton.setWindow(GetDlgItem(hwnd, IDC_OPEN_LOG_FOLDER_BUTTON));
  m_setControlPasswordButton.setWindow(GetDlgItem(hwnd, IDC_CONTROL_PASSWORD_BUTTON));
  m_unsetControlPasswordButton.setWindow(GetDlgItem(hwnd, IDC_UNSET_CONTROL_PASWORD_BUTTON));
  m_useControlAuth.setWindow(GetDlgItem(hwnd, IDC_USE_CONTROL_AUTH_CHECKBOX));
  m_repeatControlAuth.setWindow(GetDlgItem(hwnd, IDC_REPEAT_CONTROL_AUTH_CHECKBOX));

  m_shared[0].setWindow(GetDlgItem(hwnd, IDC_SHARED_RADIO1));
  m_shared[1].setWindow(GetDlgItem(hwnd, IDC_SHARED_RADIO2));
  m_shared[2].setWindow(GetDlgItem(hwnd, IDC_SHARED_RADIO3));
  m_shared[3].setWindow(GetDlgItem(hwnd, IDC_SHARED_RADIO4));
  m_shared[4].setWindow(GetDlgItem(hwnd, IDC_SHARED_RADIO5));

  m_disconnectAction[0].setWindow(GetDlgItem(hwnd, IDC_DO_NOTHING));
  m_disconnectAction[1].setWindow(GetDlgItem(hwnd, IDC_LOCK_WORKSTATION));
  m_disconnectAction[2].setWindow(GetDlgItem(hwnd, IDC_LOGOFF_WORKSTATION));

  m_sessionMode[0].setWindow(GetDlgItem(hwnd, IDC_SESSION_ACTIVE));
  m_sessionMode[1].setWindow(GetDlgItem(hwnd, IDC_SESSION_FOLLOW));
  m_sessionMode[2].setWindow(GetDlgItem(hwnd, IDC_SESSION_CONSOLE_ONLY));
  m_sessionMode[3].setWindow(GetDlgItem(hwnd, IDC_SESSION_USER));
  m_noSessionSwitching.setWindow(GetDlgItem(hwnd, IDC_NO_SESSION_SWITCHING));
  m_restrictSessionSwitching.setWindow(GetDlgItem(hwnd, IDC_RESTRICT_SESSION_SWITCHING));
  m_sessionSwitchingGroup.setWindow(GetDlgItem(hwnd, IDC_SESSION_SWITCHING_GROUP));
  m_sessionSwitchingGroup.setTextLengthLimit(256);

  m_logForAllUsers.setWindow(GetDlgItem(hwnd, IDC_LOG_FOR_ALL_USERS));

  m_logSpin.setWindow(GetDlgItem(hwnd, IDC_LOG_LEVEL_SPIN));

  m_logSpin.setBuddy(&m_logLevel);
  m_logSpin.setRange(0, 10);
  m_logSpin.setAccel(0, 1);

  m_cpControl = new PasswordControl(&m_setControlPasswordButton, &m_unsetControlPasswordButton);
}

void AdministrationConfigDialog::onShareRadioButtonClick(int number)
{
  if (!m_shared[number].isChecked()) {
    m_shared[number].check(true);
    for (int i = 0; i < 5; i++) {
      if (i != number) {
        m_shared[i].check(false);
      } // if
    } // for
    ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
  } // if
}

void AdministrationConfigDialog::onOpenFolderButtonClick()
{
  StringStorage logDir;

  m_config->getLogFileDir(&logDir);

  StringStorage command;

  command.format(_T("explorer /select,%s\\%s.log"), logDir.getString(),
                 LogNames::SERVER_LOG_FILE_STUB_NAME);

  Process explorer(command.getString());

  try {
    explorer.start();
  } catch (...) {
    // TODO: Place error notification here.
  }
}

void AdministrationConfigDialog::onDARadioButtonClick(int number)
{
  if (!m_disconnectAction[number].isChecked()) {
    m_disconnectAction[number].check(true);
    for (int i = 0; i < 3; i++) {
      if (i != number) {
        m_disconnectAction[i].check(false);
      } // if
    } // for
    ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
  } // if
}

void AdministrationConfigDialog::onSessionModeClick(int number)
{
  bool wasUserMode = m_sessionMode[3].isChecked();
  for (int i = 0; i < SESSION_MODES; i++) {
    m_sessionMode[i].check(i == number);
  }
  if (number == 3 && !wasUserMode) {
    MessageBox(m_ctrlThis.getWindow(),
               _T("Each user is connected to their own Windows session: their console ")
               _T("session, or their active Remote Desktop session.\n\n")
               _T("Remote Desktop Services needs to be running, but a firewall rule for ")
               _T("port 3389 is not required: SecureVNC does not use that port from ")
               _T("outside this computer.\n\n")
               _T("Users with a disconnected session, or no session while someone else ")
               _T("uses the console, are told to sign in with Remote Desktop Connection ")
               _T("first. SecureVNC never disconnects or locks someone else's session."),
               _T("Connect like Remote Desktop Connection"), MB_OK | MB_ICONINFORMATION);
  }
  ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
}

void AdministrationConfigDialog::onSessionSwitchingClick()
{
  m_restrictSessionSwitching.setEnabled(!m_noSessionSwitching.isChecked());
  m_sessionSwitchingGroup.setEnabled(!m_noSessionSwitching.isChecked() &&
                                     m_restrictSessionSwitching.isChecked());
  ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
}

void AdministrationConfigDialog::onLogForAllUsersClick()
{
  ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
}

void AdministrationConfigDialog::onUseControlAuthClick()
{
  m_cpControl->setEnabled(m_useControlAuth.isChecked());
  m_repeatControlAuth.setEnabled(m_useControlAuth.isChecked());

  ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
}

void AdministrationConfigDialog::onRepeatControlAuthClick()
{
  ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
}

void AdministrationConfigDialog::onChangeControlPasswordClick()
{
  if (m_cpControl->showChangePasswordModalDialog(&m_ctrlThis)) {
    ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
  }
}

void AdministrationConfigDialog::onUnsetControlPasswordClick()
{
  m_cpControl->unsetPassword(true, m_ctrlThis.getWindow());

  ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
}

void AdministrationConfigDialog::onLogLevelUpdate()
{
  ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
}

//
// FIXME: Dublicating code (see RegistrySettingsManager::getFolderName method)
//

void AdministrationConfigDialog::getFolderName(const TCHAR *key, StringStorage *folder)
{
  std::vector<TCHAR> folderString(_tcslen(key) + 1);
  memcpy(&folderString.front(), key, folderString.size() * sizeof(TCHAR));
  TCHAR *token = _tcsrchr(&folderString.front(), _T('\\'));
  if (token != NULL) {
    *token = _T('\0');
    folder->setString(&folderString.front());
  } else {
    folder->setString(_T(""));
  }
}
