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

#ifndef _WEB_ACCESS_CONFIG_DIALOG_H_
#define _WEB_ACCESS_CONFIG_DIALOG_H_

#include "server-config-lib/Configurator.h"

#include "gui/BaseDialog.h"
#include "gui/TextBox.h"
#include "gui/CheckBox.h"
#include "gui/SpinControl.h"
#include "WebTotpDialogs.h"

//
// "Web Access" tab: HTTPS access for HTML5 browsers and its certificate.
//
class WebAccessConfigDialog : public BaseDialog
{
public:
  WebAccessConfigDialog();
  virtual ~WebAccessConfigDialog();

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

  // For the check that web access and viewers use different ports.
  bool isWebAccessEnabled();
  bool getEnteredPort(int *port);
  void showPortConflict();

protected:
  void initControls();
  void updateControlDependencies();
  // Describes the chosen certificate, or why it cannot be used.
  void updateCertificateInfo();
  // Lets the user pick a certificate with the Windows certificate dialog.
  void selectCertificate();
  // Shows the address browsers use (https://this computer:port/).
  void updateUrl();
  void copyUrl();
  void onChange();

  ServerConfig *m_config;
  CheckBox m_acceptHttpConnections;
  TextBox m_httpPort;
  SpinControl m_httpPortSpin;
  CheckBox m_selfSigned;
  CheckBox m_storeCertificate;
  TextBox m_thumbprint;
  Control m_selectButton;
  TextBox m_certificateInfo;
  TextBox m_url;
  Control m_copyUrlButton;
  CheckBox m_allowSessionSharing;
  CheckBox m_allowTls12;
  CheckBox m_requireTotp;
  Control m_totpUsersButton;
  WebTotpUsersDialog m_totpUsersDialog;
  CheckBox m_shareEndsWithSession;
  TextBox m_shareExpiryMinutes;
  TextBox m_shareMaxViewers;
  BaseDialog *m_parentDialog;
};

#endif
