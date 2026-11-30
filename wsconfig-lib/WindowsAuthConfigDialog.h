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

#ifndef _WINDOWS_AUTH_CONFIG_DIALOG_H_
#define _WINDOWS_AUTH_CONFIG_DIALOG_H_

#include "server-config-lib/Configurator.h"

#include "gui/BaseDialog.h"
#include "gui/TextBox.h"
#include "gui/CheckBox.h"

class WindowsAuthConfigDialog : public BaseDialog
{
public:
  WindowsAuthConfigDialog();
  virtual ~WindowsAuthConfigDialog();

  void setParentDialog(BaseDialog *dialog);

  //
  // BaseDialog overrided methods
  //

  virtual BOOL onInitDialog();
  virtual BOOL onNotify(UINT controlID, LPARAM data) { return TRUE; }
  virtual BOOL onCommand(UINT controlID, UINT notificationID);
  virtual BOOL onDestroy() { return TRUE; }

  //
  // Helper methods
  //

  bool validateInput();
  void updateUI();
  void apply();

protected:
  void initControls();
  void updateControlDependencies();

  // Returns true if the name is empty or resolves to a Windows account,
  // otherwise shows an error and returns false.
  bool validateAccountName(TextBox *textBox);

  // True when the service's settings are edited: the service always uses
  // Windows logon.
  bool isServiceMode();

protected:
  // Shows the server certificate fingerprint without creating a certificate.
  void showServerFingerprint();

  ServerConfig *m_config;
  TextBox m_tlsFingerprint;
  CheckBox m_useWindowsAuth;
  TextBox m_fullAccessGroup;
  TextBox m_viewOnlyGroup;
  TextBox m_groupCheckHours;
  BaseDialog *m_parentDialog;
};

#endif
