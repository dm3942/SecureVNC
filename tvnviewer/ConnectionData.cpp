// Copyright (C) 2012 GlavSoft LLC.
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

#include <iomanip>
#include <sstream>

#include "ConnectionData.h"
#include "util/AnsiStringStorage.h"
#include "util/VncPassCrypt.h"
#include "util/PasswordRecord.h"
#include "viewer-core/VncAuthentication.h"

#include <vector>
#include <string>
#include <ctype.h>
#include <wincrypt.h>

#pragma comment(lib, "crypt32.lib")

ConnectionData::ConnectionData()
: m_isEmpty(true),
  m_isSetPassword(false),
  m_isSetDispatchId(false),
  m_isIncoming(false)
{
}

ConnectionData::ConnectionData(const ConnectionData &connectionData)
: m_isEmpty(connectionData.m_isEmpty),
  m_isSetPassword(connectionData.m_isSetPassword),
  m_isSetDispatchId(connectionData.m_isSetDispatchId),
  m_isIncoming(connectionData.m_isIncoming)
{
  if (!connectionData.isEmpty()) {
    m_hostPath.set(connectionData.m_hostPath.get());
  }
  if (m_isSetPassword) {
    m_defaultPassword = connectionData.m_defaultPassword;
  }
  if (m_isSetDispatchId) {
    m_dispatchId = connectionData.m_dispatchId;
  }
  m_savedCredentials = connectionData.m_savedCredentials;
}

void ConnectionData::setSavedCredentials(const StringStorage *hex)
{
  m_savedCredentials = *hex;
}

void ConnectionData::getSavedCredentials(StringStorage *hex) const
{
  *hex = m_savedCredentials;
}

void ConnectionData::setIncoming(bool isIncoming)
{
  m_isIncoming = isIncoming;
}

bool ConnectionData::isIncoming() const
{
  return m_isIncoming;
}

bool ConnectionData::isEmpty() const
{
  return m_isEmpty;
}

bool ConnectionData::isSetPassword() const
{
  return m_isSetPassword;
}

void ConnectionData::resetPassword()
{
  m_isSetPassword = false;
}

UINT32 ConnectionData::getDispatchId() const
{
  return (m_isSetDispatchId ? m_dispatchId : 0);
}

bool ConnectionData::isSetDispatchId() const
{
  return m_isSetDispatchId;
}

void ConnectionData::setDispatchId(UINT32 id)
{
  m_dispatchId = id;
  m_isSetDispatchId = true;
}

void ConnectionData::unsetDispatchId()
{
  m_isSetDispatchId = false;
}

void ConnectionData::setHost(const StringStorage *host)
{
  StringStorage chompedString = *host;
  TCHAR spaceChar[] = _T(" \t\n\r");
  chompedString.removeChars(spaceChar, sizeof(spaceChar)/sizeof(TCHAR));

  AnsiStringStorage ansiStr(&chompedString);

  m_hostPath.set(ansiStr.getString());
  m_isEmpty = false;
}

StringStorage ConnectionData::getCryptedPassword() const
{
  return m_defaultPassword;
}

void ConnectionData::setCryptedPassword(const StringStorage *hidePassword)
{
  if (hidePassword == 0) {
    m_isSetPassword = false;
  } else {
    m_defaultPassword = *hidePassword;
    m_isSetPassword = true;
  }
}

// The hidden password is a hex string of DES-obfuscated 8-byte blocks: one
// block for classic passwords (as in older versions), up to
// MAX_PASSWORD_BLOCKS blocks for passwords of up to 48 characters.
static const size_t PASSWORD_BLOCK_SIZE = VncAuthentication::VNC_PASSWORD_SIZE;
static const size_t MAX_PASSWORD_BLOCKS =
  PasswordRecord::MAX_PASSWORD_LENGTH / PASSWORD_BLOCK_SIZE;

StringStorage ConnectionData::getPlainPassword() const
{
  // Transform password from hex-string to raw data.
  AnsiStringStorage ansiHidePassword(&m_defaultPassword);
  size_t blockCount = ansiHidePassword.getLength() / (PASSWORD_BLOCK_SIZE * 2);
  if (blockCount == 0) {
    return StringStorage();
  }
  if (blockCount > MAX_PASSWORD_BLOCKS) {
    blockCount = MAX_PASSWORD_BLOCKS;
  }
  size_t byteCount = blockCount * PASSWORD_BLOCK_SIZE;
  std::vector<UINT8> encPassword(byteCount);
  for (size_t i = 0; i < byteCount; ++i) {
    std::stringstream passwordStream;
    passwordStream << ansiHidePassword.getString()[i * 2]
                   << ansiHidePassword.getString()[i * 2 + 1];
    int ordOfSymbol = 0;
    passwordStream >> std::hex >> ordOfSymbol;
    encPassword[i] = static_cast<UINT8>(ordOfSymbol);
  }
  // Decrypt password.
  std::vector<UINT8> plainPassword(byteCount + 1, 0);
  for (size_t block = 0; block < blockCount; ++block) {
    VncPassCrypt::getPlainPass(&plainPassword[block * PASSWORD_BLOCK_SIZE],
                               &encPassword[block * PASSWORD_BLOCK_SIZE]);
  }

  AnsiStringStorage ansiPlainPassword(reinterpret_cast<char *>(&plainPassword.front()));
  SecureZeroMemory(&plainPassword.front(), plainPassword.size());
  StringStorage password;
  ansiPlainPassword.toStringStorage(&password);
  return password;
}

void ConnectionData::setPlainPassword(const StringStorage *password)
{
  AnsiStringStorage ansiPlainPassword(password);
  size_t length = min(ansiPlainPassword.getLength(),
                      PasswordRecord::MAX_PASSWORD_LENGTH);
  size_t blockCount = (length + PASSWORD_BLOCK_SIZE - 1) / PASSWORD_BLOCK_SIZE;
  if (blockCount == 0) {
    blockCount = 1;
  }
  size_t byteCount = blockCount * PASSWORD_BLOCK_SIZE;
  std::vector<UINT8> plainPassword(byteCount, 0);
  std::vector<UINT8> encryptedPassword(byteCount, 0);
  if (length != 0) {
    memcpy(&plainPassword.front(), ansiPlainPassword.getString(), length);
  }
  for (size_t block = 0; block < blockCount; ++block) {
    VncPassCrypt::getEncryptedPass(&encryptedPassword[block * PASSWORD_BLOCK_SIZE],
                                   &plainPassword[block * PASSWORD_BLOCK_SIZE]);
  }
  SecureZeroMemory(&plainPassword.front(), plainPassword.size());
  std::vector<char> hidePasswordChars(byteCount * 2 + 1, 0);
  for (size_t i = 0; i < byteCount; ++i) {
    std::stringstream passwordStream;
    int ordOfSymbol = encryptedPassword[i];
    passwordStream << std::hex << std::setw(2) << std::setfill('0') << ordOfSymbol;
    passwordStream >> hidePasswordChars[i * 2] >> hidePasswordChars[i * 2 + 1];
  }
  AnsiStringStorage ansiHidePassword(&hidePasswordChars.front());

  // save password
  ansiHidePassword.toStringStorage(&m_defaultPassword);
  m_isSetPassword = true;
}

void ConnectionData::getPasswordEntropy(AnsiStringStorage *entropy) const
{
  std::string host = m_hostPath.getVncHost() != 0 ? m_hostPath.getVncHost() : "";
  for (size_t i = 0; i < host.size(); i++) {
    host[i] = static_cast<char>(tolower(static_cast<unsigned char>(host[i])));
  }
  // Kept from TightVNC days (not "SecureVNC"): it is part of the key, and
  // changing it would make passwords in existing .vnc files unreadable.
  entropy->format("TightVNC Viewer saved password\n%s:%d", host.c_str(), getPort());
}

bool ConnectionData::getProtectedPassword(StringStorage *protectedPassword) const
{
  if (!m_isSetPassword) {
    return false;
  }
  StringStorage plainPassword = getPlainPassword();
  AnsiStringStorage ansiPassword(&plainPassword);
  SecureZeroMemory((void *)plainPassword.getString(),
                   plainPassword.getLength() * sizeof(TCHAR));
  AnsiStringStorage entropy;
  getPasswordEntropy(&entropy);

  DATA_BLOB in = { (DWORD)ansiPassword.getLength(),
                   (BYTE *)ansiPassword.getString() };
  DATA_BLOB entropyBlob = { (DWORD)entropy.getLength(), (BYTE *)entropy.getString() };
  DATA_BLOB out = { 0, 0 };
  BOOL protectedOk = CryptProtectData(&in, L"TightVNC Viewer saved password",
                                      &entropyBlob, NULL, NULL,
                                      CRYPTPROTECT_UI_FORBIDDEN, &out);
  SecureZeroMemory((void *)ansiPassword.getString(), ansiPassword.getLength());
  if (!protectedOk) {
    return false;
  }

  static const char HEX_DIGITS[] = "0123456789ABCDEF";
  std::string hex;
  hex.reserve(out.cbData * 2);
  for (DWORD i = 0; i < out.cbData; i++) {
    hex += HEX_DIGITS[out.pbData[i] >> 4];
    hex += HEX_DIGITS[out.pbData[i] & 0xF];
  }
  LocalFree(out.pbData);
  AnsiStringStorage(hex.c_str()).toStringStorage(protectedPassword);
  return true;
}

bool ConnectionData::setProtectedPassword(const StringStorage *protectedPassword)
{
  AnsiStringStorage hex(protectedPassword);
  size_t length = hex.getLength();
  if (length == 0 || length % 2 != 0) {
    return false;
  }
  std::vector<BYTE> data(length / 2);
  for (size_t i = 0; i < data.size(); i++) {
    int value = 0;
    for (int j = 0; j < 2; j++) {
      char c = hex.getString()[i * 2 + j];
      int digit;
      if (c >= '0' && c <= '9') {
        digit = c - '0';
      } else if (c >= 'A' && c <= 'F') {
        digit = c - 'A' + 10;
      } else if (c >= 'a' && c <= 'f') {
        digit = c - 'a' + 10;
      } else {
        return false;
      }
      value = (value << 4) | digit;
    }
    data[i] = static_cast<BYTE>(value);
  }

  AnsiStringStorage entropy;
  getPasswordEntropy(&entropy);
  DATA_BLOB in = { (DWORD)data.size(), &data.front() };
  DATA_BLOB entropyBlob = { (DWORD)entropy.getLength(), (BYTE *)entropy.getString() };
  DATA_BLOB out = { 0, 0 };
  if (!CryptUnprotectData(&in, NULL, &entropyBlob, NULL, NULL,
                          CRYPTPROTECT_UI_FORBIDDEN, &out)) {
    return false;
  }
  std::vector<char> plain(out.cbData + 1, 0);
  if (out.cbData != 0) {
    memcpy(&plain.front(), out.pbData, out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
  }
  LocalFree(out.pbData);

  AnsiStringStorage ansiPassword(&plain.front());
  SecureZeroMemory(&plain.front(), plain.size());
  StringStorage password;
  ansiPassword.toStringStorage(&password);
  SecureZeroMemory((void *)ansiPassword.getString(), ansiPassword.getLength());
  setPlainPassword(&password);
  SecureZeroMemory((void *)password.getString(), password.getLength() * sizeof(TCHAR));
  return true;
}

StringStorage ConnectionData::getHost() const
{
  StringStorage host;
  AnsiStringStorage hostAnsi(m_hostPath.get());
  hostAnsi.toStringStorage(&host);
  return host;
}

void ConnectionData::getReducedHost(StringStorage *strHost) const
{
  AnsiStringStorage ansiStr(m_hostPath.getVncHost());
  ansiStr.toStringStorage(strHost);
}

int ConnectionData::getPort() const
{
  return m_hostPath.getVncPort();
}
