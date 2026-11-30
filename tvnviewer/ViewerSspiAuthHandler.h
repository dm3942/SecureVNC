// Copyright (C) 2011,2012 GlavSoft LLC.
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

#ifndef __VIEWERSSPIAUTHHANDLER_H__
#define __VIEWERSSPIAUTHHANDLER_H__

#include "viewer-core/SspiAuthenticationHandler.h"
#include "ConnectionData.h"
#include "client-config-lib/ConnectionConfig.h"

#include <vector>

class ViewerSspiAuthHandler : public SspiAuthenticationHandler
{
public:
  ViewerSspiAuthHandler(ConnectionData *connectionData,
                        ConnectionConfig *connectionConfig);
  virtual ~ViewerSspiAuthHandler();

  // The credentials last typed in this handler's prompt (false if none):
  // after the server answered SIGN_IN_NEEDED they are the account that
  // logged on. Forgets them.
  // The password stays encrypted (protectPassword()).
  bool takeTypedCredentials(StringStorage *userName, std::vector<BYTE> *protectedPassword);

  // Starting a Windows session: credentials for the next connection to this
  // host (AuthDefs::SESSION_LOGON), taken once by takePresetCredentials().
  static void presetCredentials(const StringStorage *host, const StringStorage *userName,
                                const std::vector<BYTE> *protectedPassword);
  static bool takePresetCredentials(const StringStorage *host, StringStorage *userName,
                                    std::vector<BYTE> *protectedPassword);
  static void clearPresetCredentials();

  // Shows the Windows logon prompt in front, with the keyboard focus. The
  // user name field starts with *userName. False if the user canceled.
  static bool promptForCredentials(const StringStorage *host, const TCHAR *message,
                                   StringStorage *userName, StringStorage *password);

  // A password kept in memory encrypted for this process only.
  static void protectPassword(const StringStorage *password, std::vector<BYTE> *out);
  // Decrypts a copy of it (the original stays encrypted).
  static bool unprotectPassword(const std::vector<BYTE> *in, StringStorage *password);

private:
  virtual void getServerHost(StringStorage *host);
  virtual bool isPassthroughAllowed();
  virtual bool askForCredentials(const StringStorage *reason,
                                 StringStorage *userName,
                                 StringStorage *password);

  ConnectionData *m_connectionData;
  ConnectionConfig *m_connectionConfig;
  // Last typed credentials; the password encrypted in memory.
  StringStorage m_typedUser;
  std::vector<BYTE> m_typedPassword;
};

#endif // __VIEWERSSPIAUTHHANDLER_H__
