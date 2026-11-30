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


#ifndef __SAVEDCREDENTIALS_H__
#define __SAVEDCREDENTIALS_H__

#include "util/CommonHeader.h"

#include <wincrypt.h>
#include <vector>

//
// Logon credentials saved in a .vnc file. The server makes them (after
// checking the logon) and is the only one that can open them, and it
// accepts them only from the computer and IP address they were made for.
//
// They are encrypted with AES-256-GCM under a random key that is wrapped
// (RSA-OAEP) to the server's "SecureVNC Server" certificate. The salt is the
// viewer computer's MachineGuid (its SHA-256 is part of the authenticated
// data) and the viewer's IP address as the server saw it (kept in the clear
// so a refusal can name it, and authenticated): a connection from another
// address is refused, and another MachineGuid cannot decrypt.
//
// Layout: "TVC3", the server certificate's SHA-1 thumbprint (20 bytes), U16
// length and the IP address (ASCII), U16 length and the wrapped key, a
// 12-byte nonce, U32 length and the ciphertext, the 16-byte tag. Inside: U8
// version, then strings (U16 length, UTF-8) user, password, machine ID, IP
// address, and a U64 FILETIME of when it was made.
//
class SavedCredentials
{
public:
  static const size_t MAX_BLOB_SIZE = 8192;
  static const size_t MAX_TEXT_LENGTH = 256;

  struct Contents {
    StringStorage user;       // empty: the server's VNC password
    StringStorage password;
    StringStorage machineId;  // the viewer's MachineGuid
    StringStorage address;    // the viewer's IP address as the server saw it
    FILETIME saved;
    void wipe();
  };

  // This computer's MachineGuid (HKLM\SOFTWARE\Microsoft\Cryptography).
  static bool getMachineId(StringStorage *machineId);

  // Server: encrypts the contents for its own certificate.
  static bool seal(PCCERT_CONTEXT serverCert, const Contents *contents,
                   std::vector<UINT8> *blob, StringStorage *error);

  // Server: decrypts with its certificate's private key, given the machine
  // ID the viewer sent and the IP address the connection comes from. False
  // with a reason if they do not match or it cannot be opened.
  static bool open(PCCERT_CONTEXT serverCert, const std::vector<UINT8> *blob,
                   const StringStorage *machineId, const StringStorage *address,
                   Contents *contents, StringStorage *error);

  static void toHex(const std::vector<UINT8> *data, StringStorage *hex);
  static bool fromHex(const StringStorage *hex, std::vector<UINT8> *data);

private:
  SavedCredentials();
};

#endif // __SAVEDCREDENTIALS_H__
