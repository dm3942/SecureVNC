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

#include "TlsCertificate.h"

#include "util/Exception.h"
#include "util/Sha256.h"
#include "util/PasswordRecord.h"
#include "thread/LocalMutex.h"
#include "thread/AutoLock.h"

#include <string>
#include <vector>

#include <ncrypt.h>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ncrypt.lib")

// Serializes certificate creation between connections of one process.
static LocalMutex s_certificateMutex;

static const WCHAR SERVER_FRIENDLY_NAME[] = L"SecureVNC Server";
static const WCHAR USER_FRIENDLY_NAME[] = L"SecureVNC Viewer";
// Names given by versions released as TightVNC: such certificates are still
// this program's own, and get the new name when next used.
static const WCHAR LEGACY_SERVER_FRIENDLY_NAME[] = L"TightVNC Server";
static const WCHAR LEGACY_USER_FRIENDLY_NAME[] = L"TightVNC Viewer";
// Key containers this class creates start with one of these.
static const WCHAR CONTAINER_PREFIX[] = L"SecureVNC-";
static const WCHAR LEGACY_CONTAINER_PREFIX[] = L"TightVNC-";

static const ULONGLONG FILETIME_TICKS_PER_DAY = 24ULL * 60 * 60 * 10000000;

static bool hasFriendlyName(PCCERT_CONTEXT cert, const WCHAR *name)
{
  DWORD size = 0;
  if (!CertGetCertificateContextProperty(cert, CERT_FRIENDLY_NAME_PROP_ID, NULL, &size) ||
      size < sizeof(WCHAR)) {
    return false;
  }
  std::vector<BYTE> buffer(size + sizeof(WCHAR), 0);
  if (!CertGetCertificateContextProperty(cert, CERT_FRIENDLY_NAME_PROP_ID,
                                         &buffer.front(), &size)) {
    return false;
  }
  return wcscmp((const WCHAR *)&buffer.front(), name) == 0;
}

static bool isSelfSigned(PCCERT_CONTEXT cert)
{
  return CertCompareCertificateName(X509_ASN_ENCODING, &cert->pCertInfo->Subject,
                                    &cert->pCertInfo->Issuer) != FALSE;
}

static bool hasPrivateKeyInfo(PCCERT_CONTEXT cert)
{
  DWORD size = 0;
  return CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &size) != FALSE;
}

static bool isExpired(PCCERT_CONTEXT cert)
{
  FILETIME now;
  GetSystemTimeAsFileTime(&now);
  return CompareFileTime(&cert->pCertInfo->NotAfter, &now) <= 0;
}

// Made before the key size went up (or expired): replaced by a new one.
static bool isOutdated(PCCERT_CONTEXT cert)
{
  DWORD bits = CertGetPublicKeyLength(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                      &cert->pCertInfo->SubjectPublicKeyInfo);
  return isExpired(cert) || bits < TlsCertificate::KEY_BITS;
}

static void addDays(FILETIME *time, LONGLONG days)
{
  ULARGE_INTEGER value;
  value.LowPart = time->dwLowDateTime;
  value.HighPart = time->dwHighDateTime;
  value.QuadPart += days * (LONGLONG)FILETIME_TICKS_PER_DAY;
  time->dwLowDateTime = value.LowPart;
  time->dwHighDateTime = value.HighPart;
}

// Removes characters that would break the X.500 name string.
static void appendNamePart(std::wstring *out, const WCHAR *part)
{
  for (; *part != 0; part++) {
    if (*part != L'"' && *part != L'\\') {
      out->push_back(*part);
    }
  }
}

// The certificate carries the role's name, current or from TightVNC days.
static bool hasRoleName(PCCERT_CONTEXT cert, TlsCertificate::Role role)
{
  bool server = role == TlsCertificate::SERVER;
  return hasFriendlyName(cert, server ? SERVER_FRIENDLY_NAME : USER_FRIENDLY_NAME) ||
         hasFriendlyName(cert, server ? LEGACY_SERVER_FRIENDLY_NAME : LEGACY_USER_FRIENDLY_NAME);
}

// Gives a certificate from TightVNC days the current friendly name.
static void renameLegacy(PCCERT_CONTEXT cert, const WCHAR *name)
{
  if (hasFriendlyName(cert, name)) {
    return;
  }
  CRYPT_DATA_BLOB friendlyName;
  friendlyName.pbData = (BYTE *)name;
  friendlyName.cbData = (DWORD)((wcslen(name) + 1) * sizeof(WCHAR));
  CertSetCertificateContextProperty(cert, CERT_FRIENDLY_NAME_PROP_ID, 0, &friendlyName);
}

const WCHAR *TlsCertificate::getFriendlyName(Role role)
{
  return role == SERVER ? SERVER_FRIENDLY_NAME : USER_FRIENDLY_NAME;
}

HCERTSTORE TlsCertificate::openStore(bool machineStore)
{
  DWORD location = machineStore ? CERT_SYSTEM_STORE_LOCAL_MACHINE
                                : CERT_SYSTEM_STORE_CURRENT_USER;
  return CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, NULL, location, L"MY");
}

PCCERT_CONTEXT TlsCertificate::findByThumbprint(const TCHAR *thumbprint,
                                                bool machineStore,
                                                StringStorage *problem)
{
  std::vector<BYTE> hash;
  int pending = -1;
  for (const TCHAR *p = thumbprint; *p != 0; p++) {
    int digit;
    if (*p >= _T('0') && *p <= _T('9')) {
      digit = *p - _T('0');
    } else if (*p >= _T('a') && *p <= _T('f')) {
      digit = *p - _T('a') + 10;
    } else if (*p >= _T('A') && *p <= _T('F')) {
      digit = *p - _T('A') + 10;
    } else if (*p == _T(' ') || *p == _T(':') || *p == 0x200E) {
      // Copying from the certificate dialog can add an invisible mark.
      continue;
    } else {
      problem->setString(_T("The certificate thumbprint contains invalid characters"));
      return NULL;
    }
    if (pending < 0) {
      pending = digit;
    } else {
      hash.push_back((BYTE)((pending << 4) | digit));
      pending = -1;
    }
  }
  if (hash.size() != 20 || pending >= 0) {
    problem->setString(_T("The certificate thumbprint must be 40 hexadecimal digits"));
    return NULL;
  }

  HCERTSTORE store = openStore(machineStore);
  if (store == NULL) {
    problem->setString(_T("Cannot open the certificate store"));
    return NULL;
  }
  CRYPT_HASH_BLOB hashBlob = { (DWORD)hash.size(), &hash.front() };
  PCCERT_CONTEXT cert = CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                   0, CERT_FIND_SHA1_HASH, &hashBlob, NULL);
  CertCloseStore(store, 0);
  if (cert == NULL) {
    problem->format(_T("No certificate with this thumbprint is in the %s Personal store"),
                    machineStore ? _T("Local Computer") : _T("Current User"));
    return NULL;
  }
  if (CertVerifyTimeValidity(NULL, cert->pCertInfo) != 0) {
    CertFreeCertificateContext(cert);
    problem->setString(_T("The certificate has expired or is not valid yet"));
    return NULL;
  }
  HCRYPTPROV_OR_NCRYPT_KEY_HANDLE key = 0;
  DWORD keySpec = 0;
  BOOL mustFree = FALSE;
  if (!CryptAcquireCertificatePrivateKey(cert, CRYPT_ACQUIRE_SILENT_FLAG |
                                         CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG,
                                         NULL, &key, &keySpec, &mustFree)) {
    CertFreeCertificateContext(cert);
    problem->format(_T("The private key of the certificate cannot be used (error %u)"),
                    (unsigned int)GetLastError());
    return NULL;
  }
  if (mustFree) {
    if (keySpec == CERT_NCRYPT_KEY_SPEC) {
      NCryptFreeObject(key);
    } else {
      CryptReleaseContext(key, 0);
    }
  }
  return cert;
}

void TlsCertificate::getThumbprint(PCCERT_CONTEXT cert, StringStorage *thumbprint)
{
  BYTE hash[20];
  DWORD hashSize = sizeof(hash);
  thumbprint->setString(_T(""));
  if (!CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, hash, &hashSize)) {
    return;
  }
  for (DWORD i = 0; i < hashSize; i++) {
    StringStorage byte;
    byte.format(_T("%02X"), hash[i]);
    thumbprint->appendString(byte.getString());
  }
}

PCCERT_CONTEXT TlsCertificate::getOrCreate(Role role, bool machineStore)
{
  AutoLock al(&s_certificateMutex);

  HCERTSTORE store = openStore(machineStore);
  if (store == NULL) {
    throw Exception(_T("Cannot open the certificate store"));
  }
  PCCERT_CONTEXT cert = NULL;
  try {
    cert = findValid(store, role, machineStore, true);
    if (cert == NULL) {
      cert = create(store, role, machineStore);
    }
  } catch (...) {
    CertCloseStore(store, 0);
    throw;
  }
  // The certificate context keeps its own reference to the store.
  CertCloseStore(store, 0);
  return cert;
}

PCCERT_CONTEXT TlsCertificate::find(Role role, bool machineStore)
{
  DWORD location = machineStore ? CERT_SYSTEM_STORE_LOCAL_MACHINE
                                : CERT_SYSTEM_STORE_CURRENT_USER;
  HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, NULL,
                                   location | CERT_STORE_READONLY_FLAG, L"MY");
  if (store == NULL) {
    return NULL;
  }
  PCCERT_CONTEXT cert = findValid(store, role, machineStore, false);
  CertCloseStore(store, 0);
  return cert;
}

PCCERT_CONTEXT TlsCertificate::findValid(HCERTSTORE store, Role role,
                                         bool machineStore, bool deleteExpired)
{
  const WCHAR *friendlyName = getFriendlyName(role);
  PCCERT_CONTEXT best = NULL;
  std::vector<PCCERT_CONTEXT> expired;

  PCCERT_CONTEXT cert = NULL;
  while ((cert = CertEnumCertificatesInStore(store, cert)) != NULL) {
    // Only this program's own, self-signed certificates: one from a CA that
    // happens to have the same friendly name is never used or deleted here.
    if (!hasRoleName(cert, role) || !hasPrivateKeyInfo(cert) || !isSelfSigned(cert)) {
      continue;
    }
    if (isOutdated(cert)) {
      if (deleteExpired) {
        expired.push_back(CertDuplicateCertificateContext(cert));
      }
      continue;
    }
    if (best == NULL ||
        CompareFileTime(&cert->pCertInfo->NotAfter, &best->pCertInfo->NotAfter) > 0) {
      if (best != NULL) {
        CertFreeCertificateContext(best);
      }
      best = CertDuplicateCertificateContext(cert);
    }
  }

  for (size_t i = 0; i < expired.size(); i++) {
    deleteKeyContainer(expired[i], machineStore);
    // Frees the context as well.
    CertDeleteCertificateFromStore(expired[i]);
  }
  if (best != NULL) {
    // Keeps the certificate (and the thumbprint viewers remember) across the
    // rename; only its friendly name changes.
    renameLegacy(best, friendlyName);
  }
  return best;
}

PCCERT_CONTEXT TlsCertificate::create(HCERTSTORE store, Role role, bool machineStore)
{
  // A fresh key container for every certificate, so renewing never touches
  // the key of a certificate that is still in use.
  UINT8 random[8];
  PasswordRecord::generateRandom(random, sizeof(random));
  WCHAR container[64];
  swprintf_s(container, L"%s%s-%02X%02X%02X%02X%02X%02X%02X%02X", CONTAINER_PREFIX,
             role == SERVER ? L"Server" : L"Viewer",
             random[0], random[1], random[2], random[3],
             random[4], random[5], random[6], random[7]);

  DWORD keysetFlags = machineStore ? CRYPT_MACHINE_KEYSET : 0;
  HCRYPTPROV prov = 0;
  if (!CryptAcquireContextW(&prov, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES,
                            CRYPT_NEWKEYSET | keysetFlags)) {
    throw Exception(_T("Cannot create a key container for the TLS certificate"));
  }
  HCRYPTKEY key = 0;
  if (!CryptGenKey(prov, AT_KEYEXCHANGE, KEY_BITS << 16, &key)) {
    CryptReleaseContext(prov, 0);
    CryptAcquireContextW(&prov, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES,
                         CRYPT_DELETEKEYSET | keysetFlags);
    throw Exception(_T("Cannot create the TLS certificate key"));
  }
  CryptDestroyKey(key);

  // Subject: the computer for the server, user@computer for the viewer.
  WCHAR computerName[MAX_COMPUTERNAME_LENGTH + 1] = L"";
  DWORD computerNameLength = MAX_COMPUTERNAME_LENGTH + 1;
  GetComputerNameW(computerName, &computerNameLength);
  std::wstring commonName;
  if (role == USER) {
    WCHAR userName[257] = L"";
    DWORD userNameLength = 257;
    GetUserNameW(userName, &userNameLength);
    appendNamePart(&commonName, userName);
    commonName.push_back(L'@');
  }
  appendNamePart(&commonName, computerName);
  std::wstring x500Name = L"CN=\"" + commonName + L"\", O=\"" + getFriendlyName(role) + L"\"";

  DWORD subjectSize = 0;
  std::vector<BYTE> subject;
  if (CertStrToNameW(X509_ASN_ENCODING, x500Name.c_str(), CERT_X500_NAME_STR,
                     NULL, NULL, &subjectSize, NULL)) {
    subject.resize(subjectSize);
    if (!CertStrToNameW(X509_ASN_ENCODING, x500Name.c_str(), CERT_X500_NAME_STR,
                        NULL, &subject.front(), &subjectSize, NULL)) {
      subject.clear();
    }
  }
  if (subject.empty()) {
    CryptReleaseContext(prov, 0);
    CryptAcquireContextW(&prov, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES,
                         CRYPT_DELETEKEYSET | keysetFlags);
    throw Exception(_T("Cannot encode the TLS certificate subject"));
  }
  CERT_NAME_BLOB subjectBlob;
  subjectBlob.cbData = subjectSize;
  subjectBlob.pbData = &subject.front();

  CRYPT_KEY_PROV_INFO keyProvInfo;
  memset(&keyProvInfo, 0, sizeof(keyProvInfo));
  keyProvInfo.pwszContainerName = container;
  keyProvInfo.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
  keyProvInfo.dwProvType = PROV_RSA_AES;
  keyProvInfo.dwFlags = keysetFlags;
  keyProvInfo.dwKeySpec = AT_KEYEXCHANGE;

  CRYPT_ALGORITHM_IDENTIFIER signatureAlgorithm;
  memset(&signatureAlgorithm, 0, sizeof(signatureAlgorithm));
  signatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

  // Valid from yesterday, to tolerate clock differences, for VALIDITY_DAYS.
  FILETIME now;
  GetSystemTimeAsFileTime(&now);
  FILETIME startTime = now;
  FILETIME endTime = now;
  addDays(&startTime, -1);
  addDays(&endTime, VALIDITY_DAYS);
  SYSTEMTIME start;
  SYSTEMTIME end;
  FileTimeToSystemTime(&startTime, &start);
  FileTimeToSystemTime(&endTime, &end);

  LPSTR usageOid = (LPSTR)(role == SERVER ? szOID_PKIX_KP_SERVER_AUTH
                                          : szOID_PKIX_KP_CLIENT_AUTH);
  CERT_ENHKEY_USAGE usage;
  usage.cUsageIdentifier = 1;
  usage.rgpszUsageIdentifier = &usageOid;
  BYTE *usageBytes = NULL;
  DWORD usageSize = 0;
  CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, &usage,
                      CRYPT_ENCODE_ALLOC_FLAG, NULL, &usageBytes, &usageSize);
  CERT_EXTENSION extension;
  extension.pszObjId = (LPSTR)szOID_ENHANCED_KEY_USAGE;
  extension.fCritical = FALSE;
  extension.Value.cbData = usageSize;
  extension.Value.pbData = usageBytes;
  CERT_EXTENSIONS extensions;
  extensions.cExtension = usageBytes != NULL ? 1 : 0;
  extensions.rgExtension = &extension;

  PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subjectBlob, 0,
                                                      &keyProvInfo,
                                                      &signatureAlgorithm,
                                                      &start, &end, &extensions);
  if (usageBytes != NULL) {
    LocalFree(usageBytes);
  }

  PCCERT_CONTEXT stored = NULL;
  if (cert != NULL) {
    CRYPT_DATA_BLOB friendlyName;
    const WCHAR *name = getFriendlyName(role);
    friendlyName.cbData = (DWORD)((wcslen(name) + 1) * sizeof(WCHAR));
    friendlyName.pbData = (BYTE *)name;
    CertSetCertificateContextProperty(cert, CERT_FRIENDLY_NAME_PROP_ID, 0, &friendlyName);
    if (!CertAddCertificateContextToStore(store, cert, CERT_STORE_ADD_NEW, &stored)) {
      stored = NULL;
    }
    CertFreeCertificateContext(cert);
  }
  CryptReleaseContext(prov, 0);

  if (stored == NULL) {
    CryptAcquireContextW(&prov, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES,
                         CRYPT_DELETEKEYSET | keysetFlags);
    throw Exception(_T("Cannot create the TLS certificate"));
  }
  return stored;
}

void TlsCertificate::deleteKeyContainer(PCCERT_CONTEXT cert, bool machineStore)
{
  DWORD size = 0;
  if (!CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &size)) {
    return;
  }
  std::vector<BYTE> buffer(size);
  if (!CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID,
                                         &buffer.front(), &size)) {
    return;
  }
  CRYPT_KEY_PROV_INFO *info = (CRYPT_KEY_PROV_INFO *)&buffer.front();
  // Only delete containers this class created.
  if (info->pwszContainerName == NULL ||
      (wcsncmp(info->pwszContainerName, CONTAINER_PREFIX, wcslen(CONTAINER_PREFIX)) != 0 &&
       wcsncmp(info->pwszContainerName, LEGACY_CONTAINER_PREFIX,
               wcslen(LEGACY_CONTAINER_PREFIX)) != 0)) {
    return;
  }
  HCRYPTPROV prov = 0;
  CryptAcquireContextW(&prov, info->pwszContainerName, info->pwszProvName,
                       info->dwProvType,
                       CRYPT_DELETEKEYSET | (info->dwFlags & CRYPT_MACHINE_KEYSET));
}

// The DNS names a viewer or browser may use for this computer.
static void getComputerDnsNames(std::vector<std::wstring> *names)
{
  COMPUTER_NAME_FORMAT formats[] = { ComputerNameDnsFullyQualified, ComputerNameDnsHostname };
  for (size_t i = 0; i < sizeof(formats) / sizeof(formats[0]); i++) {
    WCHAR name[256];
    DWORD size = sizeof(name) / sizeof(name[0]);
    if (GetComputerNameExW(formats[i], name, &size) && size != 0) {
      names->push_back(name);
    }
  }
}

static bool canUsePrivateKey(PCCERT_CONTEXT cert)
{
  HCRYPTPROV_OR_NCRYPT_KEY_HANDLE key = 0;
  DWORD keySpec = 0;
  BOOL mustFree = FALSE;
  if (!CryptAcquireCertificatePrivateKey(cert, CRYPT_ACQUIRE_SILENT_FLAG |
                                         CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG,
                                         NULL, &key, &keySpec, &mustFree)) {
    return false;
  }
  if (mustFree) {
    if (keySpec == CERT_NCRYPT_KEY_SPEC) {
      NCryptFreeObject(key);
    } else {
      CryptReleaseContext(key, 0);
    }
  }
  return true;
}

bool TlsCertificate::checkCaIssuedServerCertificate(PCCERT_CONTEXT cert,
                                                    HCERTCHAINENGINE engine,
                                                    StringStorage *problem)
{
  if (isSelfSigned(cert)) {
    problem->setString(_T("The certificate is self-signed, not issued by a certificate authority"));
    return false;
  }
  if (CertVerifyTimeValidity(NULL, cert->pCertInfo) != 0) {
    problem->setString(_T("The certificate has expired or is not valid yet"));
    return false;
  }
  // TLS 1.3 signs the handshake: a key usage list must allow signatures.
  BYTE keyUsage[2] = { 0, 0 };
  if (CertGetIntendedKeyUsage(X509_ASN_ENCODING, cert->pCertInfo, keyUsage, sizeof(keyUsage)) &&
      (keyUsage[0] & CERT_DIGITAL_SIGNATURE_KEY_USAGE) == 0) {
    problem->setString(_T("The certificate's key usage does not allow digital signatures"));
    return false;
  }

  LPSTR serverAuth = (LPSTR)szOID_PKIX_KP_SERVER_AUTH;
  CERT_CHAIN_PARA chainPara;
  memset(&chainPara, 0, sizeof(chainPara));
  chainPara.cbSize = sizeof(chainPara);
  chainPara.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
  chainPara.RequestedUsage.Usage.cUsageIdentifier = 1;
  chainPara.RequestedUsage.Usage.rgpszUsageIdentifier = &serverAuth;
  PCCERT_CHAIN_CONTEXT chain = NULL;
  if (!CertGetCertificateChain(engine, cert, NULL, cert->hCertStore, &chainPara, 0, NULL,
                               &chain)) {
    problem->format(_T("The certificate chain cannot be built (error %u)"),
                    (unsigned int)GetLastError());
    return false;
  }
  bool issuedByCa = chain->cChain > 0 && chain->rgpChain[0]->cElement >= 2;

  // The SSL policy checks the chain's trust, the server authentication
  // usage and the name together.
  std::vector<std::wstring> names;
  getComputerDnsNames(&names);
  LONG policyError = CERT_E_CN_NO_MATCH;
  for (size_t i = 0; i < names.size() && policyError != 0; i++) {
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl;
    memset(&ssl, 0, sizeof(ssl));
    ssl.cbSize = sizeof(ssl);
    ssl.dwAuthType = AUTHTYPE_SERVER;
    ssl.pwszServerName = (WCHAR *)names[i].c_str();
    CERT_CHAIN_POLICY_PARA policyPara;
    memset(&policyPara, 0, sizeof(policyPara));
    policyPara.cbSize = sizeof(policyPara);
    policyPara.pvExtraPolicyPara = &ssl;
    CERT_CHAIN_POLICY_STATUS status;
    memset(&status, 0, sizeof(status));
    status.cbSize = sizeof(status);
    if (CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policyPara, &status)) {
      policyError = status.dwError;
    }
  }
  CertFreeCertificateChain(chain);

  if (!issuedByCa) {
    problem->setString(_T("The certificate is not issued by a certificate authority"));
    return false;
  }
  if (policyError == CERT_E_CN_NO_MATCH) {
    problem->setString(_T("The certificate does not name this computer"));
    return false;
  }
  if (policyError == CERT_E_WRONG_USAGE) {
    problem->setString(_T("The certificate is not for server authentication"));
    return false;
  }
  if (policyError == CERT_E_UNTRUSTEDROOT || policyError == CERT_E_CHAINING) {
    problem->setString(_T("The certificate authority is not trusted on this computer"));
    return false;
  }
  if (policyError != 0) {
    problem->format(_T("The certificate is not valid for this server (error 0x%08X)"),
                    (unsigned int)policyError);
    return false;
  }
  if (!canUsePrivateKey(cert)) {
    problem->setString(_T("The private key of the certificate cannot be used by this program"));
    return false;
  }
  return true;
}

PCCERT_CONTEXT TlsCertificate::findCaIssuedComputerCertificate(bool machineStore)
{
  PCCERT_CONTEXT best = NULL;
  // The computer's store always; the application also looks in its user's.
  for (int pass = 0; pass < (machineStore ? 1 : 2); pass++) {
    bool computer = pass == 0;
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, NULL,
                                     (computer ? CERT_SYSTEM_STORE_LOCAL_MACHINE
                                               : CERT_SYSTEM_STORE_CURRENT_USER) |
                                     CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG,
                                     L"MY");
    if (store == NULL) {
      continue;
    }
    HCERTCHAINENGINE engine = machineStore ? HCCE_LOCAL_MACHINE : NULL;
    PCCERT_CONTEXT cert = NULL;
    while ((cert = CertEnumCertificatesInStore(store, cert)) != NULL) {
      if (!hasPrivateKeyInfo(cert) || isSelfSigned(cert)) {
        continue;
      }
      StringStorage problem;
      if (!checkCaIssuedServerCertificate(cert, engine, &problem)) {
        continue;
      }
      if (best == NULL ||
          CompareFileTime(&cert->pCertInfo->NotAfter, &best->pCertInfo->NotAfter) > 0) {
        if (best != NULL) {
          CertFreeCertificateContext(best);
        }
        best = CertDuplicateCertificateContext(cert);
      }
    }
    CertCloseStore(store, 0);
  }
  return best;
}

PCCERT_CONTEXT TlsCertificate::selectServerCertificate(const TCHAR *configuredThumbprint,
                                                       bool machineStore, bool create,
                                                       ServerCertificateSource *source,
                                                       StringStorage *problem)
{
  if (configuredThumbprint != 0 && configuredThumbprint[0] != 0) {
    *source = CONFIGURED;
    return findByThumbprint(configuredThumbprint, machineStore, problem);
  }
  PCCERT_CONTEXT cert = findCaIssuedComputerCertificate(machineStore);
  if (cert != NULL) {
    *source = CA_ISSUED;
    return cert;
  }
  *source = SELF_SIGNED;
  if (create) {
    return getOrCreate(SERVER, machineStore);
  }
  cert = find(SERVER, machineStore);
  if (cert == NULL) {
    problem->setString(_T("The self-signed certificate has not been created yet"));
  }
  return cert;
}

int TlsCertificate::deleteOwnCertificates(Role role, bool machineStore)
{
  AutoLock al(&s_certificateMutex);
  HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, NULL,
                                   (machineStore ? CERT_SYSTEM_STORE_LOCAL_MACHINE
                                                 : CERT_SYSTEM_STORE_CURRENT_USER) |
                                   CERT_STORE_OPEN_EXISTING_FLAG, L"MY");
  if (store == NULL) {
    return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : -1;
  }
  std::vector<PCCERT_CONTEXT> own;
  PCCERT_CONTEXT cert = NULL;
  while ((cert = CertEnumCertificatesInStore(store, cert)) != NULL) {
    if (hasRoleName(cert, role) && isSelfSigned(cert)) {
      own.push_back(CertDuplicateCertificateContext(cert));
    }
  }
  int deleted = 0;
  for (size_t i = 0; i < own.size(); i++) {
    // Only key containers this class created ("SecureVNC-...") are deleted.
    deleteKeyContainer(own[i], machineStore);
    // Frees the context as well.
    if (CertDeleteCertificateFromStore(own[i])) {
      deleted++;
    }
  }
  CertCloseStore(store, 0);
  return deleted;
}

void TlsCertificate::getFingerprint(PCCERT_CONTEXT cert, StringStorage *fingerprint)
{
  UINT8 digest[Sha256::DIGEST_SIZE];
  Sha256::hash(cert->pbCertEncoded, cert->cbCertEncoded, digest);
  StringStorage result;
  for (size_t i = 0; i < sizeof(digest); i++) {
    StringStorage part;
    part.format(i == 0 ? _T("%02X") : _T(":%02X"), digest[i]);
    result.appendString(part.getString());
  }
  *fingerprint = result;
}
