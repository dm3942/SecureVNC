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


#include "SavedCredentialsAuthHandler.h"

#include "rfb/AuthDefs.h"
#include "rfb/VendorDefs.h"
#include "network/SavedCredentials.h"
#include "util/Utf8StringStorage.h"

SavedCredentialsAuthHandler::SavedCredentialsAuthHandler()
: AuthHandler(AuthDefs::SAVED_CREDENTIALS)
{
}

SavedCredentialsAuthHandler::~SavedCredentialsAuthHandler()
{
}

void SavedCredentialsAuthHandler::setCredentials(const std::vector<UINT8> *blob)
{
  m_blob = *blob;
}

void SavedCredentialsAuthHandler::authenticate(DataInputStream *input,
                                               DataOutputStream *output)
{
  if (m_blob.empty()) {
    throw AuthException(_T("No saved credentials"));
  }
  StringStorage machineId;
  SavedCredentials::getMachineId(&machineId);
  Utf8StringStorage utf8Id(&machineId);

  output->writeUInt32((UINT32)m_blob.size());
  output->writeFully(&m_blob.front(), m_blob.size());
  output->writeUInt32((UINT32)utf8Id.getLength());
  output->writeFully(utf8Id.getString(), utf8Id.getLength());
  output->flush();
}

void SavedCredentialsAuthHandler::addAuthCapability(CapabilitiesManager *capManager)
{
  capManager->addAuthCapability(this, AuthDefs::SAVED_CREDENTIALS, VendorDefs::WINAUTH,
                                AuthDefs::SIG_SAVED_CREDENTIALS);
}
