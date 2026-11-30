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


#include "SavedCredentials.h"

#include "util/Sha256.h"
#include "util/PasswordRecord.h"
#include "util/Utf8StringStorage.h"
#include "util/AnsiStringStorage.h"

#include <string>
#include <bcrypt.h>
#include <ncrypt.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")

// Declared only for newer Windows targets than this project's; crypt32 has
// had it since Windows Vista.
extern "C" BOOL WINAPI CryptImportPublicKeyInfoEx2(DWORD certEncodingType,
                                                   PCERT_PUBLIC_KEY_INFO info, DWORD flags,
                                                   void *auxInfo, BCRYPT_KEY_HANDLE *key);

#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#endif

static const UINT8 MAGIC[4] = { 'T', 'V', 'C', '3' };
static const UINT8 VERSION = 3;
static const size_t THUMBPRINT_SIZE = 20;
static const size_t KEY_SIZE = 32;
static const size_t NONCE_SIZE = 12;
static const size_t TAG_SIZE = 16;

void SavedCredentials::Contents::wipe()
{
  // StringStorage has no secure clear: overwrite before releasing.
  if (!password.isEmpty()) {
    std::vector<TCHAR> blanks(password.getLength() + 1, _T(' '));
    blanks.back() = 0;
    password.setString(&blanks.front());
  }
  password.setString(_T(""));
}

bool SavedCredentials::getMachineId(StringStorage *machineId)
{
  HKEY key;
  if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, _T("SOFTWARE\\Microsoft\\Cryptography"), 0,
                   KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
    return false;
  }
  TCHAR value[128];
  DWORD size = sizeof(value) - sizeof(TCHAR);
  DWORD type = 0;
  LONG result = RegQueryValueEx(key, _T("MachineGuid"), NULL, &type, (BYTE *)value, &size);
  RegCloseKey(key);
  if (result != ERROR_SUCCESS || type != REG_SZ) {
    return false;
  }
  value[size / sizeof(TCHAR)] = 0;
  machineId->setString(value);
  return !machineId->isEmpty();
}

static void putU16(std::vector<UINT8> *out, size_t value)
{
  out->push_back((UINT8)(value >> 8));
  out->push_back((UINT8)value);
}

static void putU32(std::vector<UINT8> *out, size_t value)
{
  out->push_back((UINT8)(value >> 24));
  out->push_back((UINT8)(value >> 16));
  out->push_back((UINT8)(value >> 8));
  out->push_back((UINT8)value);
}

static void putString(std::vector<UINT8> *out, const StringStorage *text)
{
  Utf8StringStorage utf8(text);
  size_t length = utf8.getLength();
  putU16(out, length);
  out->insert(out->end(), (const UINT8 *)utf8.getString(),
              (const UINT8 *)utf8.getString() + length);
}

class Reader
{
public:
  Reader(const UINT8 *data, size_t size) : m_data(data), m_size(size), m_pos(0), m_ok(true) {}
  bool ok() const { return m_ok; }
  bool atEnd() const { return m_pos == m_size; }
  const UINT8 *take(size_t n)
  {
    if (!m_ok || n > m_size - m_pos) {
      m_ok = false;
      return 0;
    }
    const UINT8 *p = m_data + m_pos;
    m_pos += n;
    return p;
  }
  size_t u16() { const UINT8 *p = take(2); return p ? ((size_t)p[0] << 8) | p[1] : 0; }
  size_t u32()
  {
    const UINT8 *p = take(4);
    return p ? ((size_t)p[0] << 24) | ((size_t)p[1] << 16) | ((size_t)p[2] << 8) | p[3] : 0;
  }
  void string(StringStorage *text)
  {
    size_t length = u16();
    const UINT8 *p = take(length);
    if (p == 0) {
      return;
    }
    std::vector<char> buffer(p, p + length);
    buffer.push_back(0);
    Utf8StringStorage utf8(&buffer);
    utf8.toStringStorage(text);
    SecureZeroMemory(&buffer.front(), buffer.size());
  }
private:
  const UINT8 *m_data;
  size_t m_size;
  size_t m_pos;
  bool m_ok;
};

static bool certThumbprint(PCCERT_CONTEXT cert, UINT8 *thumbprint)
{
  DWORD size = THUMBPRINT_SIZE;
  return CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, thumbprint, &size) &&
         size == THUMBPRINT_SIZE;
}

// MAGIC, the thumbprint, the IP address and SHA-256 of the machine ID:
// authenticated, not encrypted.
static void additionalData(const UINT8 *thumbprint, const std::string *address,
                           const StringStorage *machineId, std::vector<UINT8> *aad)
{
  aad->assign(MAGIC, MAGIC + sizeof(MAGIC));
  aad->insert(aad->end(), thumbprint, thumbprint + THUMBPRINT_SIZE);
  putU16(aad, address->size());
  aad->insert(aad->end(), address->begin(), address->end());
  StringStorage normalized(*machineId);
  normalized.toLowerCase();
  Utf8StringStorage utf8(&normalized);
  UINT8 digest[Sha256::DIGEST_SIZE];
  Sha256::hash(utf8.getString(), utf8.getLength(), digest);
  aad->insert(aad->end(), digest, digest + sizeof(digest));
}

static std::string toAscii(const StringStorage *text)
{
  AnsiStringStorage ansi(text);
  return std::string(ansi.getString());
}

// AES-256-GCM in place; encrypt or decrypt (checking the tag).
static bool aesGcm(bool encrypt, const UINT8 *key, const UINT8 *nonce,
                   const std::vector<UINT8> *aad, std::vector<UINT8> *data, UINT8 *tag)
{
  BCRYPT_ALG_HANDLE alg = 0;
  BCRYPT_KEY_HANDLE keyHandle = 0;
  bool ok = false;
  if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0)) &&
      NT_SUCCESS(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                                   sizeof(BCRYPT_CHAIN_MODE_GCM), 0)) &&
      NT_SUCCESS(BCryptGenerateSymmetricKey(alg, &keyHandle, NULL, 0, (PUCHAR)key,
                                            (ULONG)KEY_SIZE, 0))) {
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)nonce;
    info.cbNonce = (ULONG)NONCE_SIZE;
    info.pbAuthData = (PUCHAR)&aad->front();
    info.cbAuthData = (ULONG)aad->size();
    info.pbTag = tag;
    info.cbTag = (ULONG)TAG_SIZE;
    std::vector<UINT8> out(data->size() + 1);
    ULONG written = 0;
    NTSTATUS status = encrypt
      ? BCryptEncrypt(keyHandle, data->empty() ? NULL : &data->front(), (ULONG)data->size(),
                      &info, NULL, 0, &out.front(), (ULONG)data->size(), &written, 0)
      : BCryptDecrypt(keyHandle, data->empty() ? NULL : &data->front(), (ULONG)data->size(),
                      &info, NULL, 0, &out.front(), (ULONG)data->size(), &written, 0);
    if (NT_SUCCESS(status)) {
      if (!data->empty()) {
        SecureZeroMemory(&data->front(), data->size());
      }
      data->assign(out.begin(), out.begin() + written);
      ok = true;
    }
    SecureZeroMemory(&out.front(), out.size());
  }
  if (keyHandle != 0) BCryptDestroyKey(keyHandle);
  if (alg != 0) BCryptCloseAlgorithmProvider(alg, 0);
  return ok;
}

// RSA-OAEP (SHA-1) to the certificate's public key.
static bool wrapKey(PCCERT_CONTEXT cert, const UINT8 *key, std::vector<UINT8> *wrapped)
{
  BCRYPT_KEY_HANDLE publicKey = 0;
  if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &cert->pCertInfo->SubjectPublicKeyInfo,
                                   0, NULL, &publicKey)) {
    return false;
  }
  BCRYPT_OAEP_PADDING_INFO oaep = { BCRYPT_SHA1_ALGORITHM, NULL, 0 };
  ULONG size = 0;
  bool ok = false;
  if (NT_SUCCESS(BCryptEncrypt(publicKey, (PUCHAR)key, (ULONG)KEY_SIZE, &oaep,
                               NULL, 0, NULL, 0, &size, BCRYPT_PAD_OAEP))) {
    wrapped->resize(size);
    ok = NT_SUCCESS(BCryptEncrypt(publicKey, (PUCHAR)key, (ULONG)KEY_SIZE, &oaep, NULL, 0,
                                  &wrapped->front(), size, &size, BCRYPT_PAD_OAEP));
  }
  BCryptDestroyKey(publicKey);
  return ok;
}

// RSA-OAEP (SHA-1) decryption with the certificate's private key, CNG or
// CryptoAPI.
static bool unwrapKey(PCCERT_CONTEXT cert, const UINT8 *wrapped, size_t wrappedSize,
                      UINT8 *key, StringStorage *error)
{
  HCRYPTPROV_OR_NCRYPT_KEY_HANDLE handle = 0;
  DWORD keySpec = 0;
  BOOL mustFree = FALSE;
  if (!CryptAcquireCertificatePrivateKey(cert, CRYPT_ACQUIRE_SILENT_FLAG |
                                         CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG,
                                         NULL, &handle, &keySpec, &mustFree)) {
    error->format(_T("The server certificate's private key cannot be used (error %u)"),
                  (unsigned int)GetLastError());
    return false;
  }
  std::vector<UINT8> buffer(wrapped, wrapped + wrappedSize);
  bool ok = false;
  if (keySpec == CERT_NCRYPT_KEY_SPEC) {
    BCRYPT_OAEP_PADDING_INFO oaep = { BCRYPT_SHA1_ALGORITHM, NULL, 0 };
    DWORD size = 0;
    std::vector<UINT8> out(wrappedSize);
    if (NCryptDecrypt(handle, &buffer.front(), (DWORD)buffer.size(), &oaep, &out.front(),
                      (DWORD)out.size(), &size, NCRYPT_PAD_OAEP_FLAG) == ERROR_SUCCESS &&
        size == KEY_SIZE) {
      memcpy(key, &out.front(), KEY_SIZE);
      ok = true;
    }
    SecureZeroMemory(&out.front(), out.size());
    if (mustFree) NCryptFreeObject(handle);
  } else {
    HCRYPTKEY rsaKey = 0;
    if (CryptGetUserKey(handle, keySpec, &rsaKey)) {
      // CryptoAPI takes the ciphertext little-endian.
      for (size_t i = 0; i < buffer.size() / 2; i++) {
        UINT8 t = buffer[i];
        buffer[i] = buffer[buffer.size() - 1 - i];
        buffer[buffer.size() - 1 - i] = t;
      }
      DWORD size = (DWORD)buffer.size();
      if (CryptDecrypt(rsaKey, 0, TRUE, CRYPT_OAEP, &buffer.front(), &size) && size == KEY_SIZE) {
        memcpy(key, &buffer.front(), KEY_SIZE);
        ok = true;
      }
      CryptDestroyKey(rsaKey);
    }
    if (mustFree) CryptReleaseContext(handle, 0);
  }
  SecureZeroMemory(&buffer.front(), buffer.size());
  if (!ok) {
    error->setString(_T("The saved credentials cannot be decrypted with this server's certificate"));
  }
  return ok;
}

bool SavedCredentials::seal(PCCERT_CONTEXT serverCert, const Contents *contents,
                            std::vector<UINT8> *blob, StringStorage *error)
{
  UINT8 thumbprint[THUMBPRINT_SIZE];
  if (!certThumbprint(serverCert, thumbprint)) {
    error->setString(_T("Cannot read the server certificate"));
    return false;
  }
  std::string address = toAscii(&contents->address);

  // The plaintext.
  std::vector<UINT8> data;
  data.push_back(VERSION);
  putString(&data, &contents->user);
  putString(&data, &contents->password);
  putString(&data, &contents->machineId);
  putString(&data, &contents->address);
  FILETIME now;
  GetSystemTimeAsFileTime(&now);
  putU32(&data, now.dwHighDateTime);
  putU32(&data, now.dwLowDateTime);

  UINT8 key[KEY_SIZE];
  UINT8 nonce[NONCE_SIZE];
  UINT8 tag[TAG_SIZE];
  PasswordRecord::generateRandom(key, sizeof(key));
  PasswordRecord::generateRandom(nonce, sizeof(nonce));
  std::vector<UINT8> aad;
  additionalData(thumbprint, &address, &contents->machineId, &aad);
  std::vector<UINT8> wrapped;
  bool ok = aesGcm(true, key, nonce, &aad, &data, tag) && wrapKey(serverCert, key, &wrapped);
  SecureZeroMemory(key, sizeof(key));
  if (!ok) {
    SecureZeroMemory(&data.front(), data.size());
    error->setString(_T("Cannot encrypt the credentials with the server certificate"));
    return false;
  }

  blob->assign(MAGIC, MAGIC + sizeof(MAGIC));
  blob->insert(blob->end(), thumbprint, thumbprint + THUMBPRINT_SIZE);
  putU16(blob, address.size());
  blob->insert(blob->end(), address.begin(), address.end());
  putU16(blob, wrapped.size());
  blob->insert(blob->end(), wrapped.begin(), wrapped.end());
  blob->insert(blob->end(), nonce, nonce + sizeof(nonce));
  putU32(blob, data.size());
  blob->insert(blob->end(), data.begin(), data.end());
  blob->insert(blob->end(), tag, tag + sizeof(tag));
  return true;
}

bool SavedCredentials::open(PCCERT_CONTEXT serverCert, const std::vector<UINT8> *blob,
                            const StringStorage *machineId, const StringStorage *address,
                            Contents *contents, StringStorage *error)
{
  if (blob->size() < sizeof(MAGIC) || blob->size() > MAX_BLOB_SIZE ||
      memcmp(&blob->front(), MAGIC, sizeof(MAGIC)) != 0) {
    error->setString(_T("The saved credentials are not valid (save the session again)"));
    return false;
  }
  Reader reader(&blob->front(), blob->size());
  reader.take(sizeof(MAGIC));
  const UINT8 *thumbprint = reader.take(THUMBPRINT_SIZE);
  size_t addressSize = reader.u16();
  const UINT8 *addressBytes = reader.take(addressSize);
  size_t wrappedSize = reader.u16();
  const UINT8 *wrapped = reader.take(wrappedSize);
  const UINT8 *nonce = reader.take(NONCE_SIZE);
  size_t dataSize = reader.u32();
  const UINT8 *ciphertext = reader.take(dataSize);
  const UINT8 *tag = reader.take(TAG_SIZE);
  if (!reader.ok() || !reader.atEnd()) {
    error->setString(_T("The saved credentials are not valid"));
    return false;
  }

  UINT8 certPrint[THUMBPRINT_SIZE];
  if (!certThumbprint(serverCert, certPrint) ||
      memcmp(certPrint, thumbprint, THUMBPRINT_SIZE) != 0) {
    error->setString(_T("The credentials were saved for another certificate of this server ")
                     _T("(it has been renewed): save the session again"));
    return false;
  }
  // The address is authenticated below; checking it first gives the reason.
  std::string savedAddress((const char *)addressBytes, addressSize);
  std::string connectionAddress = toAscii(address);
  if (savedAddress != connectionAddress) {
    AnsiStringStorage ansiSaved(savedAddress.c_str());
    StringStorage saved;
    ansiSaved.toStringStorage(&saved);
    error->format(_T("The credentials were saved for connections from %s, but this one comes ")
                  _T("from %s: save the session again from this address"),
                  saved.getString(), address->getString());
    return false;
  }

  UINT8 key[KEY_SIZE];
  if (!unwrapKey(serverCert, wrapped, wrappedSize, key, error)) {
    return false;
  }
  std::vector<UINT8> aad;
  additionalData(thumbprint, &savedAddress, machineId, &aad);
  std::vector<UINT8> data(ciphertext, ciphertext + dataSize);
  UINT8 tagCopy[TAG_SIZE];
  memcpy(tagCopy, tag, TAG_SIZE);
  bool decrypted = aesGcm(false, key, nonce, &aad, &data, tagCopy);
  SecureZeroMemory(key, sizeof(key));
  if (!decrypted) {
    error->setString(_T("The saved credentials belong to another computer"));
    return false;
  }

  Reader inner(data.empty() ? (const UINT8 *)"" : &data.front(), data.size());
  const UINT8 *version = inner.take(1);
  inner.string(&contents->user);
  inner.string(&contents->password);
  inner.string(&contents->machineId);
  inner.string(&contents->address);
  contents->saved.dwHighDateTime = (DWORD)inner.u32();
  contents->saved.dwLowDateTime = (DWORD)inner.u32();
  bool valid = inner.ok() && version != 0 && *version == VERSION;
  if (!data.empty()) {
    SecureZeroMemory(&data.front(), data.size());
  }
  if (!valid) {
    contents->wipe();
    error->setString(_T("The saved credentials are not valid"));
    return false;
  }
  return true;
}

void SavedCredentials::toHex(const std::vector<UINT8> *data, StringStorage *hex)
{
  static const TCHAR DIGITS[] = _T("0123456789abcdef");
  std::vector<TCHAR> text;
  for (size_t i = 0; i < data->size(); i++) {
    text.push_back(DIGITS[(*data)[i] >> 4]);
    text.push_back(DIGITS[(*data)[i] & 0xF]);
  }
  text.push_back(0);
  hex->setString(&text.front());
}

bool SavedCredentials::fromHex(const StringStorage *hex, std::vector<UINT8> *data)
{
  const TCHAR *s = hex->getString();
  size_t length = hex->getLength();
  if (length % 2 != 0 || length / 2 > MAX_BLOB_SIZE) {
    return false;
  }
  data->clear();
  for (size_t i = 0; i < length; i += 2) {
    int value = 0;
    for (int j = 0; j < 2; j++) {
      TCHAR c = s[i + j];
      int digit;
      if (c >= _T('0') && c <= _T('9')) digit = c - _T('0');
      else if (c >= _T('a') && c <= _T('f')) digit = c - _T('a') + 10;
      else if (c >= _T('A') && c <= _T('F')) digit = c - _T('A') + 10;
      else return false;
      value = value * 16 + digit;
    }
    data->push_back((UINT8)value);
  }
  return true;
}
