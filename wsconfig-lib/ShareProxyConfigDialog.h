// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef _SHARE_PROXY_CONFIG_DIALOG_H_
#define _SHARE_PROXY_CONFIG_DIALOG_H_

#include "server-config-lib/Configurator.h"

#include "gui/BaseDialog.h"
#include "gui/TextBox.h"
#include "gui/CheckBox.h"

//
// "Share Proxy" tab: the outbound connections to SecureVNC Share Proxy
// servers (ServerConfig::ShareProxySettings). The allowed file types and the
// FileTransfers folder size are edited from the Server tab (Types...).
//
class ShareProxyConfigDialog : public BaseDialog
{
public:
  ShareProxyConfigDialog();
  virtual ~ShareProxyConfigDialog();

  void setParentDialog(BaseDialog *dialog);
  // True when editing the running server's settings (status is live).
  void setOnline(bool online);

  virtual BOOL onInitDialog();
  virtual BOOL onNotify(UINT controlID, LPARAM data) { return TRUE; }
  virtual BOOL onCommand(UINT controlID, UINT notificationID);
  virtual BOOL onDestroy() { return TRUE; }

  bool validateInput();
  void updateUI();
  void apply();

  // "a;b" <-> one entry per line.
  static void hostsToLines(const TCHAR *hosts, StringStorage *lines);
  static void linesToHosts(const TCHAR *lines, StringStorage *hosts);
  // Checks one "host[:port]=thumbprint" entry; returns false with a reason.
  static bool checkHostEntry(const TCHAR *entry, StringStorage *reason);

protected:
  void initControls();
  void updateControlDependencies();
  void onChange();
  bool readNumber(TextBox *box, UINT32 min, UINT32 max, UINT32 *value);

  ServerConfig *m_config;
  CheckBox m_enabled;
  TextBox m_hosts;
  TextBox m_maxSessions;
  TextBox m_maxFileMB;
  TextBox m_graceMin;
  TextBox m_controlSec;
  CheckBox m_multiControl;
  CheckBox m_recordings;        // ShareProxyAllowRecordings
  TextBox m_recordingsGroup;    // ShareProxyRecordingsGroup ("" = Administrators)
  TextBox m_status;
  BaseDialog *m_parentDialog;
  bool m_online;
};

#endif
