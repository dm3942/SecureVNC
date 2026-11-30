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

#include "SessionLogonAuthHandler.h"

#include "rfb/AuthDefs.h"
#include "rfb/VendorDefs.h"

#include <dpapi.h>

#pragma comment(lib, "crypt32.lib")

SessionLogonAuthHandler::SessionLogonAuthHandler()
: AuthHandler(AuthDefs::SESSION_LOGON)
{
}

SessionLogonAuthHandler::~SessionLogonAuthHandler()
{
  wipe();
}

void SessionLogonAuthHandler::wipe()
{
  if (!m_protectedPassword.empty()) {
    SecureZeroMemory(&m_protectedPassword.front(), m_protectedPassword.size());
    m_protectedPassword.clear();
  }
}

void SessionLogonAuthHandler::setCredentials(const StringStorage *user,
                                             const std::vector<BYTE> *protectedPassword)
{
  wipe();
  m_user = *user;
  m_protectedPassword = *protectedPassword;
}

void SessionLogonAuthHandler::authenticate(DataInputStream *input, DataOutputStream *output)
{
  if (m_user.isEmpty() || m_protectedPassword.empty()) {
    throw AuthException(_T("No Windows password to start the session with"));
  }
  std::vector<BYTE> plain(m_protectedPassword);
  wipe();
  if (!CryptUnprotectMemory(&plain.front(), (DWORD)plain.size(),
                            CRYPTPROTECTMEMORY_SAME_PROCESS)) {
    SecureZeroMemory(&plain.front(), plain.size());
    throw AuthException(_T("Cannot read the Windows password"));
  }
  plain[plain.size() - 1] = 0;
  plain[plain.size() - 2] = 0;
  output->writeUTF8(m_user.getString());
  output->writeUTF8((const TCHAR *)&plain.front());
  SecureZeroMemory(&plain.front(), plain.size());
  output->flush();
}

void SessionLogonAuthHandler::addAuthCapability(CapabilitiesManager *capManager)
{
  capManager->addAuthCapability(this, AuthDefs::SESSION_LOGON, VendorDefs::WINAUTH,
                                AuthDefs::SIG_SESSION_LOGON);
}
