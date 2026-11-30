// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "tvnserver/resource.h"
#include "FileTransferTypesDialog.h"
#include "UIDataAccess.h"
#include "util/StringTable.h"
#include "server-config-lib/ServerConfig.h"

#include <string>
#include <vector>
#include <algorithm>

// Age choices, as for session recordings.
static const UINT32 RETENTION_DAYS[] = { 1, 7, 30, 0 };
static const UINT RETENTION_TEXT[] = { IDS_RECORDING_KEEP_DAY, IDS_RECORDING_KEEP_WEEK,
                                       IDS_RECORDING_KEEP_MONTH, IDS_RECORDING_KEEP_SIZE };
static const int RETENTION_COUNT = sizeof(RETENTION_DAYS) / sizeof(RETENTION_DAYS[0]);

FileTransferTypesDialog::FileTransferTypesDialog(Control *parent, const TCHAR *extensions,
                                                 UINT32 maxSizeGB, UINT32 retentionDays)
: BaseDialog(IDD_FILE_TRANSFER_TYPES), m_extensions(extensions), m_maxSizeGB(maxSizeGB),
  m_retentionDays(retentionDays)
{
  setParent(parent);
}

FileTransferTypesDialog::~FileTransferTypesDialog()
{
}

void FileTransferTypesDialog::normalize(const TCHAR *text, StringStorage *out)
{
  std::vector<std::wstring> seen;
  std::wstring all(text), cur, result;
  for (size_t i = 0; i <= all.size(); i++) {
    wchar_t c = i < all.size() ? all[i] : L' ';
    if (c == L' ' || c == L',' || c == L';' || c == L'\t' || c == L'\r' || c == L'\n') {
      while (!cur.empty() && cur[0] == L'*') cur.erase(0, 1);  // "*.pdf"
      if (!cur.empty() && cur != L".") {
        if (cur[0] != L'.') cur = L"." + cur;
        std::transform(cur.begin(), cur.end(), cur.begin(), ::towlower);
        if (std::find(seen.begin(), seen.end(), cur) == seen.end()) {
          seen.push_back(cur);
          if (!result.empty()) result += L" ";
          result += cur;
        }
      }
      cur.clear();
    } else {
      cur += c;
    }
  }
  out->setString(result.c_str());
}

BOOL FileTransferTypesDialog::onInitDialog()
{
  HWND hwnd = m_ctrlThis.getWindow();
  m_extensionsBox.setWindow(GetDlgItem(hwnd, IDC_FILE_TYPES_EXTENSIONS));
  m_maxSizeBox.setWindow(GetDlgItem(hwnd, IDC_FILE_TYPES_MAX_GB));
  m_retentionBox.setWindow(GetDlgItem(hwnd, IDC_FILE_TYPES_RETENTION_DAYS));
  m_extensionsBox.setTextLengthLimit(2000);
  m_extensionsBox.setText(m_extensions.getString());
  StringStorage text;
  text.format(_T("%u"), (unsigned int)m_maxSizeGB);
  m_maxSizeBox.setText(text.getString());
  int selected = 2;
  for (int i = 0; i < RETENTION_COUNT; i++) {
    m_retentionBox.addItem(StringTable::getString(RETENTION_TEXT[i]));
    if (RETENTION_DAYS[i] == m_retentionDays) selected = i;
  }
  m_retentionBox.setSelectedItem(selected);
  return TRUE;
}

BOOL FileTransferTypesDialog::onCommand(UINT controlID, UINT notificationID)
{
  if (notificationID != BN_CLICKED) {
    return TRUE;
  }
  if (controlID == IDC_FILE_TYPES_DEFAULTS) {
    ServerConfig::ShareProxySettings defaults;
    m_extensionsBox.setText(defaults.allowedExtensions.getString());
  } else if (controlID == IDOK) {
    StringStorage text, normalized;
    m_extensionsBox.getText(&text);
    normalize(text.getString(), &normalized);
    if (normalized.isEmpty()) {
      MessageBox(m_ctrlThis.getWindow(), StringTable::getString(IDS_FILE_TYPES_EMPTY),
                 StringTable::getString(IDS_CAPTION_BAD_INPUT), MB_ICONSTOP | MB_OK);
      m_extensionsBox.setFocus();
      return TRUE;
    }
    unsigned int size = 0;
    if (!UIDataAccess::queryValueAsUInt(&m_maxSizeBox, &size) || size > 100000) {
      MessageBox(m_ctrlThis.getWindow(), StringTable::getString(IDS_FILE_TYPES_BAD_RETENTION),
                 StringTable::getString(IDS_CAPTION_BAD_INPUT), MB_ICONSTOP | MB_OK);
      m_maxSizeBox.setFocus();
      return TRUE;
    }
    m_extensions = normalized;
    m_maxSizeGB = size;
    int selected = m_retentionBox.getSelectedItemIndex();
    if (selected >= 0 && selected < RETENTION_COUNT) m_retentionDays = RETENTION_DAYS[selected];
    kill(IDOK);
  } else if (controlID == IDCANCEL) {
    kill(IDCANCEL);
  }
  return TRUE;
}
