// Copyright (C) 2026 SecureVNC contributors.
//
//-------------------------------------------------------------------------
// This file is part of SecureVNC, based on TightVNC.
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

#ifndef __SESSIONLOGONAUTHHANDLER_H__
#define __SESSIONLOGONAUTHHANDLER_H__

#include "AuthHandler.h"

#include <vector>

//
// Logs on with a Windows user name and password (AuthDefs::SESSION_LOGON),
// so that the server can start the account's Windows session when it has
// none. Used for one connection after the server answered SIGN_IN_NEEDED.
//
class SessionLogonAuthHandler : public AuthHandler
{
public:
  SessionLogonAuthHandler();
  virtual ~SessionLogonAuthHandler();

  // The password encrypted with CryptProtectMemory (same process).
  void setCredentials(const StringStorage *user, const std::vector<BYTE> *protectedPassword);

  virtual void authenticate(DataInputStream *input, DataOutputStream *output);
  virtual void addAuthCapability(CapabilitiesManager *capabilitiesManager);

private:
  void wipe();

  StringStorage m_user;
  std::vector<BYTE> m_protectedPassword;
};

#endif // __SESSIONLOGONAUTHHANDLER_H__
