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

#include "ServerDataReset.h"
#include "NamingDefs.h"

#include "win-system/DataReset.h"
#include "win-system/Environment.h"
#include "network/TlsCertificate.h"

static const unsigned int SERVER_PARTS = DataReset::SETTINGS | DataReset::CERTIFICATES |
                                         DataReset::LOGS | DataReset::RECORDINGS;
static const TCHAR CAPTION[] = _T("SecureVNC Server: reset");
static const TCHAR PRODUCT_KEY[] = _T("Software\\SecureVNC");
// SecureVNC.log and its numbered copies (SecureVNC.1.log, ...), not
// SecureVNCViewer.log, which shares the folder; and the logs of versions
// released as TightVNC.
static const TCHAR LOG_PATTERN[] = _T("SecureVNC.log;SecureVNC.*.log;tvnserver*.log");
static const TCHAR LEGACY_KEY[] = _T("Software\\TightVNC");

static void deleteCertificates(DataReset *reset, bool machineStore, const TCHAR *label)
{
  int deleted = TlsCertificate::deleteOwnCertificates(TlsCertificate::SERVER, machineStore);
  if (deleted < 0) {
    reset->reportFailed(label, _T("cannot open the certificate store"));
  } else if (deleted == 0) {
    reset->reportNothing(label);
  } else {
    StringStorage line;
    line.format(_T("%s, %d certificate%s with private key"), label, deleted,
                deleted == 1 ? _T("") : _T("s"));
    reset->reportDeleted(line.getString(), -1);
  }
}

bool ServerDataReset::runIfRequested(const TCHAR *cmdLine, int *exitCode)
{
  unsigned int what = 0;
  bool silent = false;
  StringStorage error;
  if (!DataReset::parseCommandLine(cmdLine, SERVER_PARTS, &what, &silent, &error)) {
    return false;
  }
  if (!error.isEmpty()) {
    if (!silent) {
      StringStorage options;
      DataReset::describeOptions(SERVER_PARTS, &options);
      StringStorage message;
      message.format(_T("%s\n\nReset options of SecureVNC.exe: %s."), error.getString(),
                     options.getString());
      MessageBox(NULL, message.getString(), CAPTION, MB_OK | MB_ICONERROR);
    }
    *exitCode = DataReset::EXIT_BAD_OPTIONS;
    return true;
  }

  DataReset reset;
  bool admin = DataReset::isAdministrator();

  StringStorage appData;
  StringStorage programData;
  Environment::getSpecialFolderPath(Environment::APPLICATION_DATA_SPECIAL_FOLDER, &appData);
  Environment::getSpecialFolderPath(Environment::COMMON_APPLICATION_DATA_SPECIAL_FOLDER,
                                    &programData);
  StringStorage defaultRecordings;
  defaultRecordings.format(_T("%s\\vncrecordings"), programData.getString());

  // The recording folders are read before the settings naming them go
  // (settings not yet taken over from TightVNC count too).
  StringStorage userRecordings;
  StringStorage machineRecordings;
  if ((!DataReset::readRegistryString(HKEY_CURRENT_USER, RegistryPaths::SERVER_PATH,
                                      _T("RecordingPath"), &userRecordings) &&
       !DataReset::readRegistryString(HKEY_CURRENT_USER, RegistryPaths::LEGACY_SERVER_PATH,
                                      _T("RecordingPath"), &userRecordings)) ||
      userRecordings.isEmpty()) {
    userRecordings = defaultRecordings;
  }
  if ((!DataReset::readRegistryString(HKEY_LOCAL_MACHINE, RegistryPaths::SERVER_PATH,
                                      _T("RecordingPath"), &machineRecordings) &&
       !DataReset::readRegistryString(HKEY_LOCAL_MACHINE, RegistryPaths::LEGACY_SERVER_PATH,
                                      _T("RecordingPath"), &machineRecordings)) ||
      machineRecordings.isEmpty()) {
    machineRecordings = defaultRecordings;
  }

  reset.reportNote(_T("This user (SecureVNC Server in application mode):"));
  if (what & DataReset::SETTINGS) {
    reset.deleteRegistryTree(HKEY_CURRENT_USER, RegistryPaths::SERVER_PATH, _T("settings"));
    reset.deleteRegistryTree(HKEY_CURRENT_USER, RegistryPaths::LEGACY_SERVER_PATH,
                             _T("settings from TightVNC"));
    DataReset::deleteRegistryKeyIfEmpty(HKEY_CURRENT_USER, PRODUCT_KEY);
    DataReset::deleteRegistryKeyIfEmpty(HKEY_CURRENT_USER, LEGACY_KEY);
  }
  if (what & DataReset::CERTIFICATES) {
    deleteCertificates(&reset, false, _T("self-signed certificate (Current User\\Personal)"));
  }
  if (what & DataReset::LOGS) {
    StringStorage folder;
    folder.format(_T("%s\\%s"), appData.getString(), LogNames::LOG_DIR_NAME);
    reset.deleteFiles(folder.getString(), LOG_PATTERN, true, _T("text logs"));
    folder.format(_T("%s\\%s"), appData.getString(), LogNames::LEGACY_LOG_DIR_NAME);
    reset.deleteFiles(folder.getString(), LOG_PATTERN, true, _T("text logs from TightVNC"));
  }
  if (what & DataReset::RECORDINGS) {
    reset.deleteRecordings(userRecordings.getString(),
                           userRecordings.isEqualTo(&defaultRecordings), _T("recordings"));
  }

  reset.reportNote(_T(""));
  reset.reportNote(_T("This computer (SecureVNC Server as a service):"));
  if (!admin) {
    reset.reportSkipped(_T("service settings, certificates, logs and recordings"),
                        _T("run SecureVNC.exe as an administrator to reset them"));
  } else {
    if (what & DataReset::SETTINGS) {
      reset.deleteRegistryTree(HKEY_LOCAL_MACHINE, RegistryPaths::SERVER_PATH, _T("settings"));
      reset.deleteRegistryTree(HKEY_LOCAL_MACHINE, RegistryPaths::LEGACY_SERVER_PATH,
                               _T("settings from TightVNC"));
      DataReset::deleteRegistryKeyIfEmpty(HKEY_LOCAL_MACHINE, PRODUCT_KEY);
      DataReset::deleteRegistryKeyIfEmpty(HKEY_LOCAL_MACHINE, LEGACY_KEY);
    }
    if (what & DataReset::CERTIFICATES) {
      deleteCertificates(&reset, true, _T("self-signed certificate (Local Computer\\Personal)"));
    }
    if (what & DataReset::LOGS) {
      StringStorage shared;
      shared.format(_T("%s\\%s"), programData.getString(), LogNames::LOG_DIR_NAME);
      StringStorage serviceLogs;
      serviceLogs.format(_T("%s\\log"), shared.getString());
      reset.deleteFiles(serviceLogs.getString(), LOG_PATTERN, true, _T("service text logs"));
      // Application-mode logs kept for all users ("save logs for all users").
      reset.deleteFiles(shared.getString(), LOG_PATTERN, true, _T("shared text logs"));
      StringStorage legacyShared;
      legacyShared.format(_T("%s\\%s"), programData.getString(), LogNames::LEGACY_LOG_DIR_NAME);
      StringStorage legacyServiceLogs;
      legacyServiceLogs.format(_T("%s\\log"), legacyShared.getString());
      reset.deleteFiles(legacyServiceLogs.getString(), LOG_PATTERN, true,
                        _T("service text logs from TightVNC"));
      reset.deleteFiles(legacyShared.getString(), LOG_PATTERN, true,
                        _T("shared text logs from TightVNC"));
    }
    if ((what & DataReset::RECORDINGS) &&
        !machineRecordings.isEqualTo(&userRecordings)) {
      reset.deleteRecordings(machineRecordings.getString(),
                             machineRecordings.isEqualTo(&defaultRecordings),
                             _T("recordings"));
    }
  }

  if (what & DataReset::SETTINGS) {
    StringStorage iniFile;
    if (Environment::getCurrentModulePath(&iniFile)) {
      if (iniFile.getLength() > 4) {
        // SecureVNC.exe -> SecureVNC.ini, as Configurator looks for it.
        iniFile.truncate(4);
        iniFile.appendString(_T(".ini"));
        if (GetFileAttributes(iniFile.getString()) != INVALID_FILE_ATTRIBUTES) {
          StringStorage note;
          note.format(_T("\nNot changed: %s, which overrides the registry settings."),
                      iniFile.getString());
          reset.reportNote(note.getString());
        }
      }
    }
  }
  if (what & DataReset::CERTIFICATES) {
    reset.reportNote(_T("\nCertificates issued by a certificate authority are never deleted."));
  }

  *exitCode = reset.finish(CAPTION, silent);
  return true;
}
