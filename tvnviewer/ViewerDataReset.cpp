// Copyright (C) 2010,2011,2012 GlavSoft LLC.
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

#include "ViewerDataReset.h"
#include "NamingDefs.h"
#include "KnownHostsVerifier.h"

#include "win-system/DataReset.h"
#include "win-system/Environment.h"
#include "network/TlsCertificate.h"

static const unsigned int VIEWER_PARTS = DataReset::SETTINGS | DataReset::CERTIFICATES |
                                         DataReset::KNOWN_HOSTS | DataReset::LOGS;
static const TCHAR CAPTION[] = _T("SecureVNC Viewer: reset");

bool ViewerDataReset::runIfRequested(const TCHAR *cmdLine, int *exitCode)
{
  unsigned int what = 0;
  bool silent = false;
  StringStorage error;
  if (!DataReset::parseCommandLine(cmdLine, VIEWER_PARTS, &what, &silent, &error)) {
    return false;
  }
  if (!error.isEmpty()) {
    if (!silent) {
      StringStorage options;
      DataReset::describeOptions(VIEWER_PARTS, &options);
      StringStorage message;
      message.format(_T("%s\n\nReset options of SecureVNCViewer.exe: %s."), error.getString(),
                     options.getString());
      MessageBox(NULL, message.getString(), CAPTION, MB_OK | MB_ICONERROR);
    }
    *exitCode = DataReset::EXIT_BAD_OPTIONS;
    return true;
  }

  DataReset reset;
  reset.reportNote(_T("This user (SecureVNC Viewer):"));
  bool settings = (what & DataReset::SETTINGS) != 0;
  bool knownHosts = (what & DataReset::KNOWN_HOSTS) != 0;
  if (settings && knownHosts) {
    reset.deleteRegistryTree(HKEY_CURRENT_USER, RegistryPaths::VIEWER_PATH,
                             _T("settings, connection history and known hosts"));
    // Else they would be taken over again on the next start.
    reset.deleteRegistryTree(HKEY_CURRENT_USER, RegistryPaths::LEGACY_VIEWER_PATH,
                             _T("settings and known hosts from TightVNC"));
  } else if (settings) {
    reset.clearRegistryKeyExcept(HKEY_CURRENT_USER, RegistryPaths::VIEWER_PATH,
                                 _T("KnownHosts"), _T("settings and connection history"));
  } else if (knownHosts) {
    reset.deleteRegistryTree(HKEY_CURRENT_USER, KnownHostsVerifier::KNOWN_HOSTS_PATH,
                             _T("known hosts"));
  }
  if (settings || knownHosts) {
    DataReset::deleteRegistryKeyIfEmpty(HKEY_CURRENT_USER, _T("Software\\SecureVNC"));
    DataReset::deleteRegistryKeyIfEmpty(HKEY_CURRENT_USER, _T("Software\\TightVNC"));
  }
  if (what & DataReset::CERTIFICATES) {
    const TCHAR *label = _T("self-signed viewer certificate (Current User\\Personal)");
    int deleted = TlsCertificate::deleteOwnCertificates(TlsCertificate::USER, false);
    if (deleted < 0) {
      reset.reportFailed(label, _T("cannot open the certificate store"));
    } else if (deleted == 0) {
      reset.reportNothing(label);
    } else {
      StringStorage line;
      line.format(_T("%s, %d certificate%s with private key"), label, deleted,
                  deleted == 1 ? _T("") : _T("s"));
      reset.reportDeleted(line.getString(), -1);
    }
  }
  if (what & DataReset::LOGS) {
    StringStorage appData;
    Environment::getSpecialFolderPath(Environment::APPLICATION_DATA_SPECIAL_FOLDER, &appData);
    StringStorage folder;
    folder.format(_T("%s\\%s"), appData.getString(), LogNames::LOG_DIR_NAME);
    reset.deleteFiles(folder.getString(), _T("SecureVNCViewer*.log;tvnviewer*.log"), true,
                      _T("text logs"));
    folder.format(_T("%s\\TightVNC"), appData.getString());
    reset.deleteFiles(folder.getString(), _T("tvnviewer*.log"), true,
                      _T("text logs from TightVNC"));
  }
  reset.reportNote(_T("\nSaved .vnc files are not changed."));

  *exitCode = reset.finish(CAPTION, silent);
  return true;
}
