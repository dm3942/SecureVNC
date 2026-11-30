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

#ifndef __RFBINITIALIZER_H__
#define __RFBINITIALIZER_H__

#include "io-lib/Channel.h"
#include "network/TlsChannel.h"
#include "io-lib/DataOutputStream.h"
#include "io-lib/DataInputStream.h"
#include "CapContainer.h"
#include "region/Dimension.h"
#include "rfb/PixelFormat.h"
// External listeners
#include "ClientAuthListener.h"
#include "log-writer/LogWriter.h"

#include <vector>

class RfbInitializer
{
public:
  // transportEncrypted is true for web sessions: the browser connection is
  // already HTTPS and the user logged on through the web page, so RFB
  // neither offers its own TLS tunnel nor insists on it.
  RfbInitializer(TlsChannel *stream,
                 ClientAuthListener *extAuthListener,
                 RfbClient *client, bool authAllowed,
                 LogWriter *log, bool transportEncrypted = false);
  virtual ~RfbInitializer();

  void authPhase();
  void afterAuthPhase(const CapContainer *srvToClCaps,
                      const CapContainer *clToSrvCaps,
                      const CapContainer *encCaps,
                      const Dimension *dim,
                      const PixelFormat *pf);

  // Returns shared flag value. Shared flag value is valid only after
  // the authPhase() function calling.
  bool getSharedFlag() const { return m_shared; }
  bool getViewOnlyAuth() const { return m_viewOnlyAuth; }
  // Who logged on: the Windows account, "(VNC password)" or "(none)".
  const StringStorage &getAuthenticatedUser() const { return m_authUser; }

  // Checks typed or saved credentials with the server's logon rules: a
  // Windows account (user name given) or the VNC password (empty user name,
  // application only). Sets *who and *viewOnly, or *reason.
  // With tokenOut, a Windows logon hands over its token (closed by the caller).
  static bool checkCredentials(const StringStorage *user, const StringStorage *password,
                               StringStorage *who, bool *viewOnly, StringStorage *reason,
                               HANDLE *tokenOut = 0);

  // The token of the Windows account that logged on (null for other
  // logons). The caller then owns it.
  HANDLE takeUserToken() { HANDLE t = m_userToken; m_userToken = NULL; return t; }

  // True when the service shows each viewer the session of its own Windows
  // account (SessionSelector::MODE_USER_SESSION).
  static bool isUserSessionMode();
  // Thumbprint of the viewer's TLS certificate (empty without TLS).
  const StringStorage &getViewerCertificate() const { return m_viewerCertificate; }
  // Windows user and computer name the viewer reported (empty when it did
  // not; viewers before 2.9.0 and web browsers do not).
  const StringStorage &getViewerUser() const { return m_viewerUser; }
  const StringStorage &getViewerComputer() const { return m_viewerComputer; }

  // Appended to the desktop name while sessions are recorded, so viewers
  // show it (the web viewer shows a banner for it).
  static const TCHAR RECORDING_NOTICE[];

  bool getTightEnabledFlag() const { return m_tightEnabled; }

protected:
  void initVersion();
  // @throw Exception if loopback isn't allowed.
  void checkForLoopback();
  void initAuthenticate();
  void readClientInit();
  void sendServerInit(const Dimension *dim,
                      const PixelFormat *pf);
  void sendDesktopName();
  void sendInteractionCaps(const CapContainer *srvToClCaps,
                           const CapContainer *clToSrvCaps,
                           const CapContainer *encCaps);

  void doAuth(UINT32 authType);
  void doTightAuth();
  void doVncAuth();
  void doLongPassAuth();
  void doSspiAuth();
  void doSavedCredentialsAuth();
  static bool checkPassword(const StringStorage *password, bool *viewOnly);
  void doAuthNone();

  // Reports a wrong password to the listener and throws AuthException.
  void failPasswordAuth();

  // In the user-session mode: false, with the reason, if the account that
  // logged on (m_userToken) has no session that can be shown.
  bool checkUserSession(const StringStorage *userName, StringStorage *reason,
                        StringStorage *signInPrompt = 0);
  // After a Windows logon (m_userToken set): checks the account's session.
  // With the password (typed, saved or web logons), starts or reconnects the
  // account's session when it has none; without it (SSPI), SESSION_SIGN_IN
  // asks a viewer that can to send it (AuthDefs::SESSION_LOGON).
  enum SessionCheck { SESSION_OK, SESSION_REFUSED, SESSION_SIGN_IN };
  SessionCheck checkSessionAfterLogon(const StringStorage *userName, StringStorage *reason,
                                      const StringStorage *password = 0);
  void doSessionLogonAuth();

  // True if a viewer password is short enough for classic VNC logon.
  bool hasClassicPassword();

  // Which logons may be offered: password-based ones and Windows logon.
  void getAllowedAuth(bool *vncAuth, bool *windowsAuth);
  // A viewer (not a web session, already logged on) with no logon method
  // enabled: refused rather than let in without credentials.
  bool hasNoLogonMethod();

  // Offers the TLS tunnel (and the plain one unless encryption is required)
  // and starts TLS if the viewer picks it.
  void negotiateTunnel();
  void startTls();
  void readViewerIdentity();
  void readIdentityString(StringStorage *out);

  // Helpers for the AuthDefs::SSPI message exchange.
  void readSspiToken(std::vector<UINT8> *token);
  void writeSspiToken(UINT8 status, const std::vector<UINT8> *token);
  void writeSspiReason(UINT8 status, const TCHAR *reason);

  // Sends a "connection failed" reason string of the RFB handshake.
  void writeReasonString(const TCHAR *reason);

  // Calls the onCheckForBan() function by the external listener
  // @throw AuthException if current is banned.
  void checkForBan();

  // Parse RFB version string which should look like "RFB 003.008\n", check
  // that the format is valid and that the major version number is 3. Returns
  // minor version number without checking its value. If the format is invalid
  // or major version number is not 3, an Exception will be thrown.
  unsigned int getProtocolMinorVersion(const char str[12]) throw(Exception);

  TlsChannel *m_tls;
  DataOutputStream *m_output;
  DataInputStream *m_input;

  bool m_shared;
  unsigned int m_minorVerNum;
  bool m_viewOnlyAuth;
  StringStorage m_authUser;
  HANDLE m_userToken;
  StringStorage m_viewerCertificate;
  StringStorage m_viewerUser;
  StringStorage m_viewerComputer;
  // The viewer chose TunnelDefs::TLS_IDENTITY_SIGN_IN.
  bool m_viewerCanSignIn;
  bool m_tightEnabled;
  bool m_authAllowed;
  bool m_transportEncrypted;

  ClientAuthListener *m_extAuthListener;
  RfbClient *m_client;
  LogWriter *m_log;

  // Number of Windows logon attempts allowed per connection.
  static const unsigned int MAX_SSPI_ATTEMPTS = 3;
};

#endif // __RFBINITIALIZER_H__
