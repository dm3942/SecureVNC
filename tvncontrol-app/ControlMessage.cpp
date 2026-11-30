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

#include "ControlMessage.h"
#include "ControlAuth.h"
#include "ControlAuthDialog.h"
#include "AdminApproval.h"
#include "ControlProto.h"
#include "server-config-lib/Configurator.h"
#include "config-lib/RegistrySettingsManager.h"
#include "util/VncPassCrypt.h"
#include "util/AnsiStringStorage.h"
#include "tvnserver-app/NamingDefs.h"
#include "file-lib/WinFile.h"

#include "tvnserver/resource.h"

#include <crtdbg.h>

ControlMessage::ControlMessage(UINT32 messageId, ControlGate *gate,
                               const TCHAR *passwordFile,
                               bool getPassFromConfigEnabled,
                               bool forService)
: DataOutputStream(0), m_messageId(messageId), m_gate(gate),
  m_passwordFile(passwordFile),
  m_getPassFromConfigEnabled(getPassFromConfigEnabled),
  m_forService(forService)
{
  m_tunnel = new ByteArrayOutputStream(2048);

  m_outStream = m_tunnel;
}

ControlMessage::~ControlMessage()
{
  delete m_tunnel;
}

void ControlMessage::send()
{
  sendData();

  checkRetCode();
}

void ControlMessage::sendData()
{
  m_gate->writeUInt32(m_messageId);
  _ASSERT((UINT32)m_tunnel->size() == m_tunnel->size());
  m_gate->writeUInt32((UINT32)m_tunnel->size());
  m_gate->writeFully(m_tunnel->toByteArray(), m_tunnel->size());
}

void ControlMessage::checkRetCode()
{
  UINT32 messageId = m_gate->readUInt32();

  switch (messageId) {
  case ControlProto::REPLY_ERROR:
    {
      StringStorage message;
      m_gate->readUTF8(&message);
      throw RemoteException(message.getString());
    }
    break;
  case ControlProto::REPLY_AUTH_NEEDED:
    if (m_passwordFile.getLength() != 0) {
      authFromFile();
    } else if (m_getPassFromConfigEnabled) {
      authFromRegistry();
    } else {
      ControlAuthDialog authDialog;

      int retCode = authDialog.showModal();
      switch (retCode) {
      case IDCANCEL:
        throw ControlAuthException(StringTable::getString(IDS_USER_CANCEL_CONTROL_AUTH), true);
      case IDOK:
        ControlAuth auth(m_gate, authDialog.getPassword());
        send();
        break;
      }
    }
    break;
  case ControlProto::REPLY_ADMIN_NEEDED:
    approveAsAdministrator();
    send();
    break;
  case ControlProto::REPLY_OK:
    break;
  default:
    _ASSERT(FALSE);
    throw RemoteException(_T("Unknown ret code."));
  }
}

void ControlMessage::approveAsAdministrator()
{
  // The server checks the credentials; a wrong one is asked for again.
  StringStorage reason;
  for (int attempt = 0; attempt < 3; attempt++) {
    StringStorage userName;
    StringStorage password;
    if (!AdminApproval::askForCredentials(&reason, &userName, &password)) {
      throw ControlAuthException(StringTable::getString(IDS_USER_CANCEL_CONTROL_AUTH), true);
    }
    ControlMessage approval(ControlProto::ADMIN_AUTH_MSG_ID, m_gate);
    approval.writeUTF8(userName.getString());
    approval.writeUTF8(password.getString());
    SecureZeroMemory((void *)password.getString(), password.getLength() * sizeof(TCHAR));
    try {
      approval.send();
      return;
    } catch (RemoteException &e) {
      reason.setString(e.getMessage());
    }
  }
  throw ControlAuthException(reason.getString(), false);
}

void ControlMessage::authFromFile()
{
  WinFile file(m_passwordFile.getString(), F_READ, FM_OPEN);
  const size_t maxLength = ServerConfig::MAX_PASSWORD_LENGTH;
  char ansiBuff[maxLength + 1];
  memset(ansiBuff, 0, sizeof(ansiBuff));
  file.read(ansiBuff, maxLength);
  // The password ends at the first line break.
  for (size_t i = 0; i < maxLength; i++) {
    if (ansiBuff[i] == '\r' || ansiBuff[i] == '\n') {
      ansiBuff[i] = '\0';
      break;
    }
  }
  AnsiStringStorage ansiPwd(ansiBuff);
  SecureZeroMemory(ansiBuff, sizeof(ansiBuff));
  StringStorage password;
  ansiPwd.toStringStorage(&password);
  ControlAuth auth(m_gate, password.getString());
  send();
}

void ControlMessage::authFromRegistry()
{
  HKEY rootKey = m_forService ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
  RegistrySettingsManager sm(rootKey, RegistryPaths::SERVER_PATH, 0);

  UINT8 storedPassword[ServerConfig::PASSWORD_RECORD_SIZE];
  memset(storedPassword, 0, sizeof(storedPassword));
  size_t passSize = sizeof(storedPassword);

  if (!sm.getBinaryData(_T("ControlPassword"),
                        storedPassword,
                        &passSize)) {
    // Ignore errors for silent.
    return;
  }

  if (passSize == PasswordRecord::CLASSIC_PASSWORD_LENGTH) {
    // Value written by an older version: recover the plain text.
    unsigned char plainPassword[] = { 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    VncPassCrypt::getPlainPass(plainPassword, storedPassword);

    AnsiStringStorage plainAnsiString((char *)plainPassword);
    StringStorage password;
    plainAnsiString.toStringStorage(&password);
    // Clear ansi plain password from memory.
    memset(plainPassword, 0, sizeof(plainPassword));
    ControlAuth auth(m_gate, password.getString());

    send();
  } else if (passSize == sizeof(storedPassword)) {
    ControlAuth auth(m_gate, storedPassword);
    SecureZeroMemory(storedPassword, sizeof(storedPassword));

    send();
  }
}
