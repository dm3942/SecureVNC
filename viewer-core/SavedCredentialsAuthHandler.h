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


#ifndef _SAVED_CREDENTIALS_AUTH_HANDLER_H_
#define _SAVED_CREDENTIALS_AUTH_HANDLER_H_

#include "viewer-core/AuthHandler.h"

#include <vector>

//
// Logs on with credentials saved in a .vnc file (AuthDefs::SAVED_CREDENTIALS):
// sends the encrypted blob and this computer's machine ID; only the server
// can open it, and only for connections from the address it was made for
// (see SavedCredentials).
//
class SavedCredentialsAuthHandler : public AuthHandler
{
public:
  SavedCredentialsAuthHandler();
  virtual ~SavedCredentialsAuthHandler();

  void setCredentials(const std::vector<UINT8> *blob);

  virtual void authenticate(DataInputStream *input, DataOutputStream *output);
  virtual void addAuthCapability(CapabilitiesManager *capabilitiesManager);

private:
  std::vector<UINT8> m_blob;
};

#endif
