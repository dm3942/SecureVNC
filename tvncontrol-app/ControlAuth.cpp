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

#include "ControlAuth.h"
#include "util/AnsiStringStorage.h"
#include "tvncontrol-app/ControlProto.h"

#include "thread/AutoLock.h"

#include "util/PasswordRecord.h"

ControlAuth::ControlAuth(ControlGate *gate, const TCHAR *password)
: m_gate(gate),
  m_password(password),
  m_hasRecord(false)
{
  memset(m_record, 0, sizeof(m_record));
  authenticate();
}

ControlAuth::ControlAuth(ControlGate *gate,
                         const UINT8 (&passwordRecord)[ServerConfig::PASSWORD_RECORD_SIZE])
: m_gate(gate),
  m_hasRecord(true)
{
  memcpy(m_record, passwordRecord, sizeof(m_record));
  authenticate();
}

void ControlAuth::authenticate()
{
  // FIXME: Why it's commented out?
  // AutoLock l(m_gate);

  m_gate->writeUInt32(ControlProto::AUTH_MSG_ID);
  m_gate->writeUInt32(0);

  authRfb();

  UINT8 result = m_gate->readUInt32();

  switch (result) {
  case ControlProto::REPLY_ERROR:
    {
      StringStorage authFailReason;

      m_gate->readUTF8(&authFailReason);

      throw ControlAuthException(authFailReason.getString());
    }
    break;
  case ControlProto::REPLY_OK:
    break;
  default:
    throw Exception(_T("Server return unknown auth result"));
    break;
  }
}

ControlAuth::~ControlAuth()
{
  SecureZeroMemory(m_record, sizeof(m_record));
}

void ControlAuth::authRfb()
{
  UINT32 iterations = m_gate->readUInt32();
  UINT8 salt[PasswordRecord::SALT_SIZE];
  UINT8 challenge[PasswordRecord::CHALLENGE_SIZE];
  UINT8 response[PasswordRecord::RESPONSE_SIZE];
  m_gate->readFully(salt, sizeof(salt));
  m_gate->readFully(challenge, sizeof(challenge));

  // Always answer so the server can report the result, but give a wrong
  // answer instead of deriving a key with unsafe parameters.
  memset(response, 0, sizeof(response));
  bool safeParameters = iterations >= PasswordRecord::MIN_ITERATIONS &&
                        iterations <= PasswordRecord::MAX_ITERATIONS;
  if (m_hasRecord) {
    UINT8 recordSalt[PasswordRecord::SALT_SIZE];
    PasswordRecord::getSalt(m_record, recordSalt);
    // The stored key only fits the server's current password record.
    if (safeParameters && PasswordRecord::getIterations(m_record) == iterations &&
        memcmp(recordSalt, salt, sizeof(salt)) == 0) {
      PasswordRecord::computeRecordResponse(m_record, challenge, response);
    }
  } else if (safeParameters &&
             m_password.getLength() <= PasswordRecord::MAX_PASSWORD_LENGTH) {
    UINT8 key[PasswordRecord::KEY_SIZE];
    PasswordRecord::deriveKey(m_password.getString(), salt, iterations, key);
    PasswordRecord::computeResponse(key, challenge, response);
    SecureZeroMemory(key, sizeof(key));
  }

  m_gate->writeFully(response, sizeof(response));
}
