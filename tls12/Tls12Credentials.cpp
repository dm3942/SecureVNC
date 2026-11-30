// Copyright (C) 2026 SecureVNC contributors.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "Tls12Credentials.h"

// SCH_CREDENTIALS, which TLS 1.3 needs, is declared only with this.
#define SCHANNEL_USE_BLACKLISTS
#include <subauth.h>
#include <schannel.h>

#pragma comment(lib, "secur32.lib")

SECURITY_STATUS WINAPI acquireTls12Credentials(unsigned long direction, PCCERT_CONTEXT cert,
                                               DWORD flags, BOOL tls13Windows,
                                               PCredHandle cred, PTimeStamp expiry)
{
  PCCERT_CONTEXT certs[1] = { cert };
  if (tls13Windows) {
    // SCH_CREDENTIALS lists the protocols to turn off: all but TLS 1.3 and 1.2.
    TLS_PARAMETERS tlsParameters;
    memset(&tlsParameters, 0, sizeof(tlsParameters));
    tlsParameters.grbitDisabledProtocols = ~(DWORD)(SP_PROT_TLS1_3 | SP_PROT_TLS1_2);
    SCH_CREDENTIALS schCred;
    memset(&schCred, 0, sizeof(schCred));
    schCred.dwVersion = SCH_CREDENTIALS_VERSION;
    if (cert != NULL) {
      schCred.cCreds = 1;
      schCred.paCred = certs;
    }
    schCred.dwFlags = flags;
    schCred.cTlsParameters = 1;
    schCred.pTlsParameters = &tlsParameters;
    return AcquireCredentialsHandle(NULL, (LPTSTR)UNISP_NAME, direction, NULL,
                                    &schCred, NULL, NULL, cred, expiry);
  }
  // Windows without TLS 1.3: TLS 1.2, with the credentials structure it knows.
  SCHANNEL_CRED schannelCred;
  memset(&schannelCred, 0, sizeof(schannelCred));
  schannelCred.dwVersion = SCHANNEL_CRED_VERSION;
  if (cert != NULL) {
    schannelCred.cCreds = 1;
    schannelCred.paCred = certs;
  }
  schannelCred.grbitEnabledProtocols = direction == SECPKG_CRED_INBOUND ? SP_PROT_TLS1_2_SERVER
                                                                        : SP_PROT_TLS1_2_CLIENT;
  schannelCred.dwFlags = flags;
  return AcquireCredentialsHandle(NULL, (LPTSTR)UNISP_NAME, direction, NULL,
                                  &schannelCred, NULL, NULL, cred, expiry);
}
