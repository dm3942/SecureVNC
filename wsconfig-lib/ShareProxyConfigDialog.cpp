// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "tvnserver/resource.h"
#include "ShareProxyConfigDialog.h"
#include "ConfigDialog.h"
#include "UIDataAccess.h"

#include <string>

namespace {

std::wstring trim(const std::wstring &s)
{
  size_t b = s.find_first_not_of(L" \t\r\n");
  if (b == std::wstring::npos) return std::wstring();
  size_t e = s.find_last_not_of(L" \t\r\n");
  return s.substr(b, e - b + 1);
}

} // namespace

ShareProxyConfigDialog::ShareProxyConfigDialog()
: BaseDialog(IDD_CONFIG_SHARE_PROXY_PAGE), m_config(NULL), m_parentDialog(NULL), m_online(false)
{
}

ShareProxyConfigDialog::~ShareProxyConfigDialog()
{
}

void ShareProxyConfigDialog::setParentDialog(BaseDialog *dialog)
{
  m_parentDialog = dialog;
}

void ShareProxyConfigDialog::setOnline(bool online)
{
  m_online = online;
}

BOOL ShareProxyConfigDialog::onInitDialog()
{
  m_config = Configurator::getInstance()->getServerConfig();
  initControls();
  updateUI();
  return TRUE;
}

void ShareProxyConfigDialog::onChange()
{
  ((ConfigDialog *)m_parentDialog)->updateApplyButtonState();
}

BOOL ShareProxyConfigDialog::onCommand(UINT controlID, UINT notificationID)
{
  if (controlID == IDC_SHARE_PROXY_ENABLED && notificationID == BN_CLICKED) {
    updateControlDependencies();
    onChange();
  } else if (controlID == IDC_SHARE_PROXY_MULTI_CONTROL && notificationID == BN_CLICKED) {
    onChange();
  } else if (controlID == IDC_SHARE_PROXY_RECORDINGS && notificationID == BN_CLICKED) {
    updateControlDependencies();
    onChange();
  } else if (notificationID == EN_UPDATE &&
             (controlID == IDC_SHARE_PROXY_HOSTS || controlID == IDC_SHARE_PROXY_MAX_SESSIONS ||
              controlID == IDC_SHARE_PROXY_MAX_FILE_MB || controlID == IDC_SHARE_URL_GRACE_MIN ||
              controlID == IDC_SHARE_PROXY_CONTROL_SEC || controlID == IDC_SHARE_PROXY_RECORDINGS_GROUP)) {
    onChange();
  }
  return TRUE;
}

void ShareProxyConfigDialog::hostsToLines(const TCHAR *hosts, StringStorage *lines)
{
  std::wstring all(hosts), out;
  size_t start = 0;
  while (start <= all.size()) {
    size_t end = all.find(L';', start);
    if (end == std::wstring::npos) end = all.size();
    std::wstring entry = trim(all.substr(start, end - start));
    start = end + 1;
    if (entry.empty()) continue;
    if (!out.empty()) out += L"\r\n";
    out += entry;
  }
  lines->setString(out.c_str());
}

void ShareProxyConfigDialog::linesToHosts(const TCHAR *lines, StringStorage *hosts)
{
  std::wstring all(lines), out;
  size_t start = 0;
  while (start <= all.size()) {
    size_t end = all.find_first_of(L"\r\n;", start);
    if (end == std::wstring::npos) end = all.size();
    std::wstring entry = trim(all.substr(start, end - start));
    start = end + 1;
    if (entry.empty()) continue;
    if (!out.empty()) out += L";";
    out += entry;
  }
  hosts->setString(out.c_str());
}

bool ShareProxyConfigDialog::checkHostEntry(const TCHAR *entryText, StringStorage *reason)
{
  std::wstring entry(entryText);
  size_t eq = entry.find(L'=');
  if (eq == std::wstring::npos) {
    reason->setString(_T("there is no '=' before the thumbprint."));
    return false;
  }
  std::wstring hostPort = trim(entry.substr(0, eq));
  std::wstring thumb = trim(entry.substr(eq + 1));
  std::wstring host = hostPort;
  size_t colon = hostPort.rfind(L':');
  if (colon != std::wstring::npos && hostPort.find(L']') == std::wstring::npos) {
    host = hostPort.substr(0, colon);
    std::wstring port = hostPort.substr(colon + 1);
    if (port.empty() || port.size() > 5 || port.find_first_not_of(L"0123456789") != std::wstring::npos ||
        _wtoi(port.c_str()) < 1 || _wtoi(port.c_str()) > 65535) {
      reason->setString(_T("the port must be a number between 1 and 65535."));
      return false;
    }
  }
  if (trim(host).empty() || host.find_first_of(L" \t") != std::wstring::npos) {
    reason->setString(_T("the host name is missing or contains spaces."));
    return false;
  }
  size_t hex = 0;
  for (size_t i = 0; i < thumb.size(); i++) {
    wchar_t c = thumb[i];
    if ((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F')) {
      hex++;
    } else if (c != L':' && c != L' ' && c != L'-') {
      reason->setString(_T("the thumbprint may contain only hex digits (and : or spaces)."));
      return false;
    }
  }
  if (hex != 64) {
    reason->format(_T("the thumbprint has %d hex digits; a SHA-256 thumbprint has 64."), (int)hex);
    return false;
  }
  return true;
}

bool ShareProxyConfigDialog::readNumber(TextBox *box, UINT32 min, UINT32 max, UINT32 *value)
{
  unsigned int v = 0;
  if (!UIDataAccess::queryValueAsUInt(box, &v) || v < min || v > max) {
    return false;
  }
  *value = v;
  return true;
}

bool ShareProxyConfigDialog::validateInput()
{
  if (!m_enabled.isChecked()) {
    return true;
  }
  StringStorage lines;
  m_hosts.getText(&lines);
  std::wstring all(lines.getString());
  size_t start = 0;
  int lineNo = 0, entries = 0;
  while (start <= all.size()) {
    size_t end = all.find(L'\n', start);
    if (end == std::wstring::npos) end = all.size();
    std::wstring line = trim(all.substr(start, end - start));
    start = end + 1;
    lineNo++;
    if (line.empty()) continue;
    entries++;
    StringStorage reason;
    if (!checkHostEntry(line.c_str(), &reason)) {
      StringStorage message;
      message.format(StringTable::getString(IDS_SHARE_PROXY_BAD_HOST), lineNo, reason.getString());
      MessageBox(m_ctrlThis.getWindow(), message.getString(),
                 StringTable::getString(IDS_CAPTION_BAD_INPUT), MB_ICONSTOP | MB_OK);
      m_hosts.setFocus();
      return false;
    }
  }
  if (entries == 0) {
    MessageBox(m_ctrlThis.getWindow(), StringTable::getString(IDS_SHARE_PROXY_NO_HOSTS),
               StringTable::getString(IDS_CAPTION_BAD_INPUT), MB_ICONSTOP | MB_OK);
    m_hosts.setFocus();
    return false;
  }
  UINT32 v;
  TextBox *boxes[] = { &m_maxSessions, &m_maxFileMB, &m_graceMin, &m_controlSec };
  UINT32 mins[] = { 1, 1, 0, 5 };
  UINT32 maxs[] = { 100, 100000, 1440, 600 };
  for (int i = 0; i < 4; i++) {
    if (!readNumber(boxes[i], mins[i], maxs[i], &v)) {
      MessageBox(m_ctrlThis.getWindow(), StringTable::getString(IDS_SHARE_PROXY_BAD_NUMBER),
                 StringTable::getString(IDS_CAPTION_BAD_INPUT), MB_ICONSTOP | MB_OK);
      boxes[i]->setFocus();
      return false;
    }
  }
  return true;
}

void ShareProxyConfigDialog::updateUI()
{
  ServerConfig::ShareProxySettings sp;
  m_config->getShareProxySettings(&sp);
  m_enabled.check(sp.enabled);
  StringStorage lines;
  hostsToLines(sp.hosts.getString(), &lines);
  m_hosts.setText(lines.getString());
  StringStorage text;
  text.format(_T("%u"), (unsigned int)sp.maxSessions);
  m_maxSessions.setText(text.getString());
  text.format(_T("%u"), (unsigned int)sp.maxFileMB);
  m_maxFileMB.setText(text.getString());
  text.format(_T("%u"), (unsigned int)sp.shareUrlGraceMin);
  m_graceMin.setText(text.getString());
  text.format(_T("%u"), (unsigned int)sp.controlRequestSec);
  m_controlSec.setText(text.getString());
  m_multiControl.check(sp.multiControl);
  m_recordings.check(sp.allowRecordings);
  m_recordingsGroup.setText(sp.recordingsGroup.isEmpty() ? _T("Administrators") : sp.recordingsGroup.getString());

  // Status and share link come from the running server (online mode only;
  // offline, the copy read from the registry has no run-time values).
  StringStorage status;
  if (!m_online) {
    status.setString(_T("Open the settings from the running server to see the connection status."));
  } else {
    status.format(_T("%s"), sp.status.isEmpty() ? _T("-") : sp.status.getString());
    if (!sp.link.isEmpty()) {
      status.appendString(_T("\r\nShare link: "));
      status.appendString(sp.link.getString());
    }
  }
  m_status.setText(status.getString());
  updateControlDependencies();
}

void ShareProxyConfigDialog::apply()
{
  ServerConfig::ShareProxySettings sp;
  m_config->getShareProxySettings(&sp);
  sp.enabled = m_enabled.isChecked();
  StringStorage lines;
  m_hosts.getText(&lines);
  linesToHosts(lines.getString(), &sp.hosts);
  readNumber(&m_maxSessions, 1, 100, &sp.maxSessions);
  readNumber(&m_maxFileMB, 1, 100000, &sp.maxFileMB);
  readNumber(&m_graceMin, 0, 1440, &sp.shareUrlGraceMin);
  readNumber(&m_controlSec, 5, 600, &sp.controlRequestSec);
  sp.multiControl = m_multiControl.isChecked();
  sp.allowRecordings = m_recordings.isChecked();
  StringStorage group;
  m_recordingsGroup.getText(&group);
  // The local Administrators group is the default, stored as "" so it works in every language.
  sp.recordingsGroup.setString(group.isEqualTo(_T("Administrators")) ? _T("") : group.getString());
  m_config->setShareProxySettings(&sp);
}

void ShareProxyConfigDialog::initControls()
{
  HWND hwnd = m_ctrlThis.getWindow();
  m_enabled.setWindow(GetDlgItem(hwnd, IDC_SHARE_PROXY_ENABLED));
  m_hosts.setWindow(GetDlgItem(hwnd, IDC_SHARE_PROXY_HOSTS));
  m_maxSessions.setWindow(GetDlgItem(hwnd, IDC_SHARE_PROXY_MAX_SESSIONS));
  m_maxFileMB.setWindow(GetDlgItem(hwnd, IDC_SHARE_PROXY_MAX_FILE_MB));
  m_graceMin.setWindow(GetDlgItem(hwnd, IDC_SHARE_URL_GRACE_MIN));
  m_controlSec.setWindow(GetDlgItem(hwnd, IDC_SHARE_PROXY_CONTROL_SEC));
  m_multiControl.setWindow(GetDlgItem(hwnd, IDC_SHARE_PROXY_MULTI_CONTROL));
  m_recordings.setWindow(GetDlgItem(hwnd, IDC_SHARE_PROXY_RECORDINGS));
  m_recordingsGroup.setWindow(GetDlgItem(hwnd, IDC_SHARE_PROXY_RECORDINGS_GROUP));
  m_recordingsGroup.setTextLengthLimit(256);
  m_status.setWindow(GetDlgItem(hwnd, IDC_SHARE_PROXY_STATUS));
  m_hosts.setTextLengthLimit(4000);
}

void ShareProxyConfigDialog::updateControlDependencies()
{
  bool enabled = m_enabled.isChecked();
  m_hosts.setEnabled(enabled);
  m_maxSessions.setEnabled(enabled);
  m_maxFileMB.setEnabled(enabled);
  m_graceMin.setEnabled(enabled);
  m_controlSec.setEnabled(enabled);
  m_multiControl.setEnabled(enabled);
  m_recordings.setEnabled(enabled);
  m_recordingsGroup.setEnabled(enabled && m_recordings.isChecked());
}
