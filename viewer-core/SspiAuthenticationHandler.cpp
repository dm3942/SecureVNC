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

#include "SspiAuthenticationHandler.h"

#include "rfb/AuthDefs.h"
#include "rfb/VendorDefs.h"

#include "viewer-core/SspiClientContext.h"

SspiAuthenticationHandler::SspiAuthenticationHandler()
: AuthHandler(AuthDefs::SSPI)
{
}

SspiAuthenticationHandler::~SspiAuthenticationHandler()
{
}

void SspiAuthenticationHandler::authenticate(DataInputStream *input,
                                             DataOutputStream *output)
{
  StringStorage host;
  getServerHost(&host);
  // The SPN is built from the host we connected to, never from anything the
  // server sends, so a rogue server cannot obtain a ticket for another one.
  StringStorage targetName;
  if (!host.isEmpty()) {
    targetName.format(_T("HOST/%s"), host.getString());
  }

  bool useCurrentLogon = isPassthroughAllowed();
  StringStorage reason;
  std::vector<UINT8> outToken;
  std::vector<UINT8> inToken;

  for (;;) {
    StringStorage userName;
    StringStorage domain;
    StringStorage password;
    if (!useCurrentLogon) {
      StringStorage fullName;
      if (!askForCredentials(&reason, &fullName, &password)) {
        // An empty token tells the server that we give up.
        outToken.clear();
        writeToken(output, &outToken);
        throw AuthCanceledException();
      }
      size_t separator = fullName.findChar(_T('\\'));
      if (separator != (size_t)-1) {
        if (separator > 0) {
          fullName.getSubstring(&domain, 0, separator - 1);
        }
        if (separator + 1 < fullName.getLength()) {
          fullName.getSubstring(&userName, separator + 1, fullName.getLength() - 1);
        }
      } else {
        userName = fullName;
      }
      // ".\user" means an account on the server computer: with no domain,
      // the server checks its own accounts (and its domain).
      if (domain.isEqualTo(_T("."))) {
        domain.setString(_T(""));
      }
    }

    SspiClientContext context(targetName.isEmpty() ? 0 : targetName.getString(),
                              useCurrentLogon ? 0 : userName.getString(),
                              domain.getString(),
                              password.getString());
    SspiClientContext::Status status = context.step(0, &outToken, &reason);
    if (status == SspiClientContext::REJECTED || outToken.empty()) {
      // Nothing has been sent to the server yet, so simply ask for
      // (other) credentials without spending one of the server's attempts.
      if (status != SspiClientContext::REJECTED) {
        reason.setString(_T("Windows logon produced no data to send"));
      }
      useCurrentLogon = false;
      continue;
    }

    bool retry = false;
    while (!retry) {
      writeToken(output, &outToken);

      UINT8 serverStatus = input->readUInt8();
      if (serverStatus == SspiAuthDefs::STATUS_OK) {
        readToken(input, &inToken);
        if (!context.isComplete()) {
          // The final server token proves the server's identity (Kerberos).
          if (context.step(&inToken, &outToken, &reason) != SspiClientContext::COMPLETE) {
            throw AuthException(reason.getString());
          }
        }
        return;
      } else if (serverStatus == SspiAuthDefs::STATUS_CONTINUE) {
        readToken(input, &inToken);
        if (context.isComplete()) {
          throw AuthException(_T("Unexpected Windows authentication message from the server"));
        }
        status = context.step(&inToken, &outToken, &reason);
        if (status == SspiClientContext::REJECTED || outToken.empty()) {
          if (status != SspiClientContext::REJECTED) {
            reason.setString(_T("Windows logon produced no data to send"));
          }
          // The server is waiting for a token; an empty one makes it stop.
          outToken.clear();
          writeToken(output, &outToken);
          throw AuthException(reason.getString());
        }
      } else if (serverStatus == SspiAuthDefs::STATUS_RETRY) {
        input->readUTF8(&reason);
        useCurrentLogon = false;
        retry = true;
      } else if (serverStatus == SspiAuthDefs::STATUS_FAILED) {
        input->readUTF8(&reason);
        throw AuthException(reason.getString());
      } else {
        throw AuthException(_T("Invalid Windows authentication message from the server"));
      }
    }
  }
}

void SspiAuthenticationHandler::addAuthCapability(CapabilitiesManager *capManager)
{
  capManager->addAuthCapability(this, AuthDefs::SSPI, VendorDefs::WINAUTH, AuthDefs::SIG_SSPI);
}

void SspiAuthenticationHandler::readToken(DataInputStream *input,
                                          std::vector<UINT8> *token)
{
  UINT32 length = input->readUInt32();
  if (length > SspiAuthDefs::MAX_MESSAGE_SIZE) {
    throw AuthException(_T("Windows authentication token from the server is too large"));
  }
  token->resize(length);
  if (length != 0) {
    input->readFully(&token->front(), length);
  }
}

void SspiAuthenticationHandler::writeToken(DataOutputStream *output,
                                           const std::vector<UINT8> *token)
{
  output->writeUInt32((UINT32)token->size());
  if (!token->empty()) {
    output->writeFully(&token->front(), token->size());
  }
  output->flush();
}
