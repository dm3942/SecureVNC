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

#include "LongPasswordAuthenticationHandler.h"

#include "rfb/AuthDefs.h"
#include "rfb/VendorDefs.h"
#include "util/PasswordRecord.h"

LongPasswordAuthenticationHandler::LongPasswordAuthenticationHandler()
: AuthHandler(AuthDefs::LONGPASS)
{
}

LongPasswordAuthenticationHandler::~LongPasswordAuthenticationHandler()
{
}

void LongPasswordAuthenticationHandler::authenticate(DataInputStream *input,
                                                     DataOutputStream *output)
{
  UINT8 count = input->readUInt8();
  if (count == 0 || count > LongPassAuthDefs::MAX_PASSWORDS) {
    throw AuthException(_T("Invalid password logon request from the server"));
  }
  UINT32 iterations[LongPassAuthDefs::MAX_PASSWORDS];
  UINT8 salts[LongPassAuthDefs::MAX_PASSWORDS][PasswordRecord::SALT_SIZE];
  for (UINT8 i = 0; i < count; i++) {
    iterations[i] = input->readUInt32();
    input->readFully(salts[i], PasswordRecord::SALT_SIZE);
    if (iterations[i] < PasswordRecord::MIN_ITERATIONS ||
        iterations[i] > PasswordRecord::MAX_ITERATIONS) {
      throw AuthException(_T("The server asked for unsafe password parameters"));
    }
  }
  UINT8 challenge[PasswordRecord::CHALLENGE_SIZE];
  input->readFully(challenge, sizeof(challenge));

  StringStorage password;
  getPassword(&password);
  if (password.getLength() > PasswordRecord::MAX_PASSWORD_LENGTH) {
    throw AuthException(_T("The password is longer than 48 characters"));
  }

  // The server does not say which of its passwords we know, so answer for
  // each of them; it accepts the first one that matches.
  for (UINT8 i = 0; i < count; i++) {
    UINT8 key[PasswordRecord::KEY_SIZE];
    UINT8 response[PasswordRecord::RESPONSE_SIZE];
    PasswordRecord::deriveKey(password.getString(), salts[i], iterations[i], key);
    PasswordRecord::computeResponse(key, challenge, response);
    SecureZeroMemory(key, sizeof(key));
    output->writeFully(response, sizeof(response));
  }
  output->flush();
}

void LongPasswordAuthenticationHandler::addAuthCapability(CapabilitiesManager *capManager)
{
  capManager->addAuthCapability(this, AuthDefs::LONGPASS, VendorDefs::WINAUTH,
                                AuthDefs::SIG_LONGPASS);
}
