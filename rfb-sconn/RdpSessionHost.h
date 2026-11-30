// Copyright (C) 2026 SecureVNC contributors.
//
//-------------------------------------------------------------------------
// This file is part of SecureVNC, based on TightVNC.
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

#ifndef __RDPSESSIONHOST_H__
#define __RDPSESSIONHOST_H__

#include "util/CommonHeader.h"
#include "log-writer/LogWriter.h"

#include <string>

//
// Windows creates (or reconnects) a user's session only for a Remote
// Desktop connection. In the "Connect like Remote Desktop Connection" mode,
// when an account that has logged on to SecureVNC has no session to show,
// the service signs it in through this computer's own Remote Desktop
// (127.0.0.2, so port 3389 needs no firewall rule) with the account's
// password: a helper process ("SecureVNC.exe -rdpsessionhost", in the
// service's session) hosts the Windows Remote Desktop control, out of
// sight, and keeps the connection while the account's viewers use the
// session. Two minutes after the last of them has gone it disconnects; the
// user stays signed in to Windows, and their next logon reconnects.
//
class RdpSessionHost
{
public:
  // Signs the account in (sid; account "DOMAIN\user") and waits until its
  // session is there. False with the reason for the viewer.
  static bool signIn(PSID sid, const TCHAR *account, const TCHAR *password,
                     StringStorage *reason, LogWriter *log);

  // Ends every hidden Remote Desktop connection (the service stops).
  static void stopAll();

  // The helper process. Reads the request from standard input, reports on
  // standard output (one "STATE text" line per event) and disconnects when
  // standard input closes.
  static const TCHAR HOST_KEY[];
  static int runHost();

  // One line of the helper's report: "STATE" or "STATE text" (UTF-8).
  static void parseReport(const std::string &line, std::string *state, StringStorage *message);

  // The TCP port Remote Desktop listens on (3389 unless changed).
  static unsigned short getRdpPort();
};

#endif // __RDPSESSIONHOST_H__
