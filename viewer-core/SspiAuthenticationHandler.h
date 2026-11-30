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

#ifndef _SSPI_AUTHENTICATION_HANDLER_H_
#define _SSPI_AUTHENTICATION_HANDLER_H_

#include "viewer-core/AuthHandler.h"

#include <vector>

//
// Windows logon (AuthDefs::SSPI). Unless passthrough is turned off, the first
// attempt passes through the current Windows logon; if that fails (or
// passthrough is off), the user is asked for credentials.
//
class SspiAuthenticationHandler : public AuthHandler
{
public:
  SspiAuthenticationHandler();
  virtual ~SspiAuthenticationHandler();

  //
  // Overrides AuthHandler::authenticate().
  //
  virtual void authenticate(DataInputStream *input, DataOutputStream *output);

  //
  // Overrides AuthHandler::addAuthCapability().
  //
  virtual void addAuthCapability(CapabilitiesManager *capabilitiesManager);

protected:
  // Returns the host name of the server, used to build the Kerberos service
  // principal name. An empty name restricts the logon to NTLM.
  virtual void getServerHost(StringStorage *host) = 0;

  // Returns true if the first attempt may use the current Windows logon
  // without asking (passthrough).
  virtual bool isPassthroughAllowed() { return true; }

  // Asks the user for Windows credentials. "reason" explains why the
  // previous attempt failed. "userName" may be "DOMAIN\user" or a UPN.
  // Returns false if the user canceled.
  virtual bool askForCredentials(const StringStorage *reason,
                                 StringStorage *userName,
                                 StringStorage *password) = 0;

private:
  static void readToken(DataInputStream *input, std::vector<UINT8> *token);
  static void writeToken(DataOutputStream *output, const std::vector<UINT8> *token);
};

#endif
