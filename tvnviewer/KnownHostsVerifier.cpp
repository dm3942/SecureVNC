// Copyright (C) 2011,2012 GlavSoft LLC.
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

#include "KnownHostsVerifier.h"

#include "win-system/RegistryKey.h"

const TCHAR KnownHostsVerifier::KNOWN_HOSTS_PATH[] =
  _T("Software\\SecureVNC\\Viewer\\KnownHosts");

static const TCHAR CAPTION[] = _T("SecureVNC Viewer: Server Identity");

KnownHostsVerifier::KnownHostsVerifier(ConnectionData *connectionData)
: m_connectionData(connectionData)
{
}

KnownHostsVerifier::~KnownHostsVerifier()
{
}

void KnownHostsVerifier::getHostKey(StringStorage *key)
{
  StringStorage host;
  m_connectionData->getReducedHost(&host);
  if (host.isEmpty()) {
    key->setString(_T(""));
    return;
  }
  // Registry value names are case-insensitive, like host names.
  key->format(_T("%s:%u"), host.getString(), (unsigned int)m_connectionData->getPort());
}

bool KnownHostsVerifier::getKnownFingerprint(const TCHAR *key, StringStorage *fingerprint)
{
  if (key[0] == 0) {
    return false;
  }
  RegistryKey knownHosts(HKEY_CURRENT_USER, KNOWN_HOSTS_PATH, false);
  return knownHosts.getValueAsString(key, fingerprint) && !fingerprint->isEmpty();
}

void KnownHostsVerifier::rememberFingerprint(const TCHAR *key, const TCHAR *fingerprint)
{
  if (key[0] == 0) {
    return;
  }
  RegistryKey knownHosts(HKEY_CURRENT_USER, KNOWN_HOSTS_PATH, true);
  knownHosts.setValueAsString(key, fingerprint);
}

void KnownHostsVerifier::formatFingerprint(const TCHAR *fingerprint, StringStorage *out)
{
  // 32 bytes as "AB:" groups: break after the 16th byte.
  StringStorage value(fingerprint);
  const size_t half = 16 * 3;
  if (value.getLength() > half) {
    StringStorage first;
    StringStorage second;
    value.getSubstring(&first, 0, half - 2);
    value.getSubstring(&second, half, value.getLength() - 1);
    out->format(_T("    %s\n    %s"), first.getString(), second.getString());
  } else {
    out->format(_T("    %s"), value.getString());
  }
}

bool KnownHostsVerifier::ask(const TCHAR *message, bool warning)
{
  // "No" is the default, like SSH requiring an explicit "yes".
  UINT flags = MB_YESNO | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST |
               (warning ? MB_ICONWARNING : MB_ICONQUESTION);
  return MessageBox(NULL, message, CAPTION, flags) == IDYES;
}

bool KnownHostsVerifier::verifyServerCertificate(const TCHAR *thumbprint,
                                                 const TCHAR *sha256Fingerprint)
{
  StringStorage key;
  getHostKey(&key);
  StringStorage displayName = key.isEmpty() ? StringStorage(_T("(incoming connection)")) : key;
  StringStorage newThumbprint;
  formatFingerprint(thumbprint, &newThumbprint);

  StringStorage known;
  if (getKnownFingerprint(key.getString(), &known)) {
    // Thumbprints are hex: compare without regard to case (certmgr.msc
    // shows lower case, PowerShell upper case).
    if (_tcsicmp(known.getString(), thumbprint) == 0) {
      return true;
    }
    // Remembered by an older version as a SHA-256 fingerprint: the same
    // certificate, so switch the entry to its thumbprint.
    if (known.isEqualTo(sha256Fingerprint)) {
      rememberFingerprint(key.getString(), thumbprint);
      return true;
    }
    StringStorage oldThumbprint;
    formatFingerprint(known.getString(), &oldThumbprint);
    StringStorage message;
    message.format(_T("WARNING: THE SERVER'S IDENTITY HAS CHANGED!\n\n")
                   _T("Someone could be intercepting this connection (a man-in-the-middle ")
                   _T("attack), or the server may simply have a new certificate, for ")
                   _T("example because the old one expired.\n\n")
                   _T("Server: %s\n\n")
                   _T("Remembered certificate thumbprint:\n%s\n\n")
                   _T("Thumbprint of the certificate the server sent now:\n%s\n\n")
                   _T("Only continue if you have confirmed the new thumbprint with the ")
                   _T("server's administrator (Security tab of its SecureVNC settings, or ")
                   _T("the Thumbprint field of the certificate in certmgr.msc).\n\n")
                   _T("Trust the new certificate and connect?"),
                   displayName.getString(), oldThumbprint.getString(),
                   newThumbprint.getString());
    if (!ask(message.getString(), true)) {
      return false;
    }
    rememberFingerprint(key.getString(), thumbprint);
    return true;
  }

  StringStorage message;
  message.format(_T("The authenticity of server %s can't be established.\n\n")
                 _T("Its certificate thumbprint (SHA-1) is:\n%s\n\n")
                 _T("Compare it with the thumbprint on the Security tab of the server's ")
                 _T("SecureVNC settings, or with the Thumbprint field of the server's ")
                 _T("certificate (\"SecureVNC Server\", or a certificate from your certificate ")
                 _T("authority) in its certificate store (certlm.msc or certmgr.msc; ")
                 _T("the case of the letters does not matter).\n\n")
                 _T("Are you sure you want to continue connecting?%s"),
                 displayName.getString(), newThumbprint.getString(),
                 key.isEmpty() ? _T("") : _T(" The thumbprint will be remembered."));
  if (!ask(message.getString(), false)) {
    return false;
  }
  rememberFingerprint(key.getString(), thumbprint);
  return true;
}

bool KnownHostsVerifier::allowTls12Connection()
{
  StringStorage key;
  getHostKey(&key);
  StringStorage displayName = key.isEmpty() ? StringStorage(_T("(incoming connection)")) : key;
  StringStorage message;
  message.format(_T("Server %s does not support TLS 1.3.\n\n")
                 _T("Its version of Windows is probably older than Windows 11 or Windows ")
                 _T("Server 2022, so the connection can only be encrypted with TLS 1.2. ")
                 _T("TLS 1.2 is still encrypted, but older and weaker than TLS 1.3.\n\n")
                 _T("Continue with TLS 1.2?"),
                 displayName.getString());
  return ask(message.getString(), true);
}
