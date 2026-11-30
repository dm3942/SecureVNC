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
#include "RecordingConfigDialog.h"
#include "ConfigDialog.h"
#include "CommonInputValidation.h"
#include "UIDataAccess.h"

#include <shlobj.h>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

// Retention choices, in the order of the list.
static const UINT32 RETENTION_DAYS[] = { 1, 7, 30, 0 };
static const UINT RETENTION_TEXT[] = { IDS_RECORDING_KEEP_DAY, IDS_RECORDING_KEEP_WEEK,
                                       IDS_RECORDING_KEEP_MONTH, IDS_RECORDING_KEEP_SIZE };
static const int RETENTION_COUNT = sizeof(RETENTION_DAYS) / sizeof(RETENTION_DAYS[0]);

RecordingConfigDialog::RecordingConfigDialog()
: BaseDialog(IDD_CONFIG_RECORDING_PAGE), m_parentDialog(NULL)
{
}

RecordingConfigDialog::~RecordingConfigDialog()
{
}

void RecordingConfigDialog::setParentDialog(BaseDialog *dialog)
{
  m_parentDialog = dialog;
}

void RecordingConfigDialog::getDefaultFolder(StringStorage *folder)
{
  TCHAR programData[MAX_PATH];
  if (SHGetFolderPath(NULL, CSIDL_COMMON_APPDATA, NULL, SHGFP_TYPE_CURRENT, programData) != S_OK) {
    lstrcpy(programData, _T("C:\\ProgramData"));
  }
  folder->format(_T("%s\\vncrecordings"), programData);
}

BOOL RecordingConfigDialog::onInitDialog()
{
  m_config = Configurator::getInstance()->getServerConfig();
  initControls();
  updateUI();
  return TRUE;
}

void RecordingConfigDialog::onChange()
{
  ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
}

BOOL RecordingConfigDialog::onCommand(UINT controlID, UINT notificationID)
{
  if (controlID == IDC_RECORDING_ENABLED && notificationID == BN_CLICKED) {
    updateControlDependencies();
    onChange();
  } else if (controlID == IDC_RECORDING_BROWSE && notificationID == BN_CLICKED) {
    browseForFolder();
  } else if ((controlID == IDC_RECORDING_PATH || controlID == IDC_RECORDING_MAX_GB) &&
             notificationID == EN_UPDATE) {
    onChange();
  } else if (controlID == IDC_RECORDING_RETENTION && notificationID == CBN_SELCHANGE) {
    onChange();
  }
  return TRUE;
}

bool RecordingConfigDialog::validateInput()
{
  if (!m_enabled.isChecked()) {
    return true;
  }
  return CommonInputValidation::validateUINT(&m_maxSize,
                                             StringTable::getString(IDS_RECORDING_INVALID_SIZE));
}

void RecordingConfigDialog::updateUI()
{
  m_enabled.check(m_config->isRecordingEnabled());
  StringStorage path;
  m_config->getRecordingPath(&path);
  if (path.isEmpty()) {
    getDefaultFolder(&path);
  }
  m_path.setText(path.getString());
  StringStorage size;
  size.format(_T("%u"), (unsigned int)m_config->getRecordingMaxSizeGB());
  m_maxSize.setText(size.getString());
  int selected = 2;
  for (int i = 0; i < RETENTION_COUNT; i++) {
    if (RETENTION_DAYS[i] == m_config->getRecordingRetentionDays()) {
      selected = i;
    }
  }
  m_retention.setSelectedItem(selected);
  updateControlDependencies();
}

void RecordingConfigDialog::apply()
{
  m_config->enableRecording(m_enabled.isChecked());
  StringStorage path;
  StringStorage defaultPath;
  m_path.getText(&path);
  getDefaultFolder(&defaultPath);
  // Keep following %ProgramData% unless another folder was chosen.
  if (path.isEmpty() || _tcsicmp(path.getString(), defaultPath.getString()) == 0) {
    path.setString(_T(""));
  }
  m_config->setRecordingPath(path.getString());
  unsigned int size;
  if (UIDataAccess::queryValueAsUInt(&m_maxSize, &size)) {
    m_config->setRecordingMaxSizeGB(size);
  }
  int selected = m_retention.getSelectedItemIndex();
  if (selected >= 0 && selected < RETENTION_COUNT) {
    m_config->setRecordingRetentionDays(RETENTION_DAYS[selected]);
  }
}

void RecordingConfigDialog::initControls()
{
  HWND hwnd = m_ctrlThis.getWindow();
  m_enabled.setWindow(GetDlgItem(hwnd, IDC_RECORDING_ENABLED));
  m_path.setWindow(GetDlgItem(hwnd, IDC_RECORDING_PATH));
  m_browseButton.setWindow(GetDlgItem(hwnd, IDC_RECORDING_BROWSE));
  m_maxSize.setWindow(GetDlgItem(hwnd, IDC_RECORDING_MAX_GB));
  m_retention.setWindow(GetDlgItem(hwnd, IDC_RECORDING_RETENTION));
  for (int i = 0; i < RETENTION_COUNT; i++) {
    m_retention.addItem(StringTable::getString(RETENTION_TEXT[i]));
  }
}

void RecordingConfigDialog::updateControlDependencies()
{
  bool enabled = m_enabled.isChecked();
  m_path.setEnabled(enabled);
  m_browseButton.setEnabled(enabled);
  m_maxSize.setEnabled(enabled);
  m_retention.setEnabled(enabled);
}

void RecordingConfigDialog::browseForFolder()
{
  TCHAR folder[MAX_PATH];
  folder[0] = 0;
  BROWSEINFO info;
  memset(&info, 0, sizeof(info));
  info.hwndOwner = m_ctrlThis.getWindow();
  info.pszDisplayName = folder;
  info.lpszTitle = StringTable::getString(IDS_RECORDING_BROWSE_TITLE);
  info.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
  LPITEMIDLIST item = SHBrowseForFolder(&info);
  if (item == NULL) {
    return;
  }
  if (SHGetPathFromIDList(item, folder)) {
    m_path.setText(folder);
    onChange();
  }
  CoTaskMemFree(item);
}
