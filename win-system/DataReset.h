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

#ifndef __DATARESET_H__
#define __DATARESET_H__

#include "util/CommonHeader.h"

#include <vector>

//
// The -reset-* command-line options of SecureVNC.exe and SecureVNCViewer.exe:
// parsing them, deleting registry keys and files, and the report shown (or,
// with -silent, only returned as the exit code) at the end.
//
class DataReset
{
public:
  // What to reset; combined as a bit mask.
  enum What {
    SETTINGS = 1,
    CERTIFICATES = 2,   // the program's own certificates and private keys
    KNOWN_HOSTS = 4,    // viewer only
    LOGS = 8,           // text logs
    RECORDINGS = 16,    // server only
    ALL = 31
  };

  // Exit codes of a reset run.
  static const int EXIT_OK = 0;
  static const int EXIT_FAILED = 1;
  static const int EXIT_BAD_OPTIONS = 2;

  // Reads the command line. Returns false when it holds no reset option
  // (the program then starts normally). Otherwise sets *what to the parts
  // asked for (ALL for -reset-all) limited to allowed, and *silent for
  // -silent; options may start with "-" or "--". Anything else on the line,
  // or a part not in allowed, makes *error non-empty.
  static bool parseCommandLine(const TCHAR *cmdLine, unsigned int allowed,
                               unsigned int *what, bool *silent, StringStorage *error);

  // The option names, for usage messages ("-reset-settings, -reset-all, ...").
  static void describeOptions(unsigned int allowed, StringStorage *out);

  DataReset();

  // True if the process may change computer-wide data: an elevated
  // administrator or the SYSTEM account.
  static bool isAdministrator();

  // Deletes a registry key with all its subkeys and values.
  void deleteRegistryTree(HKEY root, const TCHAR *path, const TCHAR *label);
  // Deletes the values and subkeys of a key, except the subkey named keep.
  void clearRegistryKeyExcept(HKEY root, const TCHAR *path, const TCHAR *keep,
                              const TCHAR *label);
  // Deletes the key only if it has nothing left in it (no report line).
  static void deleteRegistryKeyIfEmpty(HKEY root, const TCHAR *path);
  // Copies legacyPath (settings of versions released as TightVNC) to path,
  // once: only when path does not exist yet and legacyPath does. sa, if
  // given, protects the new key. Returns true if it copied.
  static bool migrateLegacyKey(HKEY root, const TCHAR *path, const TCHAR *legacyPath,
                               SECURITY_ATTRIBUTES *sa);

  // Reads a REG_SZ value; false if it is missing.
  static bool readRegistryString(HKEY root, const TCHAR *path, const TCHAR *name,
                                 StringStorage *value);

  // Deletes the files in folder matching pattern (several may be given,
  // separated by ";", for example "SecureVNC.log;SecureVNC.*.log"; formerly
  // "tvnserver*.log"), then the folder itself if removeEmptyFolder and it is
  // empty.
  void deleteFiles(const TCHAR *folder, const TCHAR *pattern, bool removeEmptyFolder,
                   const TCHAR *label);

  // Deletes session recordings in root: day folders named yyyyMMdd and, in
  // them, only the recorder's files ("yyyyMMdd_*.png" and "yyyyMMdd_*.txt").
  // Day folders left empty are removed, and root too if removeEmptyRoot.
  void deleteRecordings(const TCHAR *root, bool removeEmptyRoot, const TCHAR *label);

  // Report lines.
  void reportDeleted(const TCHAR *label, int count);
  void reportNothing(const TCHAR *label);
  void reportFailed(const TCHAR *label, const TCHAR *reason);
  void reportSkipped(const TCHAR *label, const TCHAR *reason);
  void reportNote(const TCHAR *text);

  bool hasFailures() const { return m_failures > 0; }
  // Shows the report in a message box (title caption) unless silent, and
  // returns the exit code.
  int finish(const TCHAR *caption, bool silent);

private:
  void addLine(const TCHAR *line);

  StringStorage m_report;
  int m_failures;
};

#endif // __DATARESET_H__
