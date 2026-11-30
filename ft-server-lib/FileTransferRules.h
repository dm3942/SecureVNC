// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef __FILETRANSFERRULES_H__
#define __FILETRANSFERRULES_H__

#include "util/CommonHeader.h"
#include "log-writer/LogWriter.h"

//
// File transfer rules on the server (Share Proxy spec section 8, decisions
// D17, D19, D21-D23):
//  - only extensions on the server's allowed list (FileTransferAllowedExtensions)
//    may be uploaded, downloaded or renamed to; executables and scripts never;
//  - uploads are written to a staging folder, hashed and renamed
//    <sha256>.<ext>.tmp, checked against filesignatures.json and scanned by
//    Windows Defender before they are copied to their destination;
//  - a read-only copy and a <sha256>.log of every scanned upload are kept in
//    the FileTransfers folder (FileTransfersMaxSizeGB, default 2, and
//    FileTransfersRetentionDays, default 30).
//
class FileTransferRules
{
public:
  // Checks the file name at the end of a path. On failure returns false and
  // a reason for the viewer. *extension gets ".ext" in lower case.
  static bool checkName(const TCHAR *path, StringStorage *reason, StringStorage *extension);

  // A new, empty staging file under a random name.
  // @throw Exception if the staging folder cannot be created.
  static void newStagingFile(StringStorage *path);

  // Who sent an upload, for the .log metadata.
  struct Origin {
    StringStorage user;
    StringStorage peer;
    StringStorage proxySessionId;
  };

  // Copies a scanned file to its destination (as the user whose files these
  // are, when the server impersonates one). Returns false and an error text.
  class Deliverer {
  public:
    virtual ~Deliverer() {}
    virtual bool deliver(const TCHAR *scanned, const TCHAR *destination, bool overwrite,
                         StringStorage *error) = 0;
  };

  // Scans a completely received staging file and, if it is clean, hands it to
  // deliverer. Keeps the scanned copy and its metadata in FileTransfers.
  // Called without impersonation (the staging folder is the server's own).
  // @throw FileTransferException with the reason when the file is blocked.
  static void scanAndDeliver(const TCHAR *staged, const TCHAR *destination, bool overwrite,
                             const TCHAR *extension, const Origin *origin, LogWriter *log,
                             Deliverer *deliverer);

private:
  static void folder(const TCHAR *name, StringStorage *path);
  static void stagingFolder(StringStorage *path);
  static bool contentMatches(const TCHAR *file, const TCHAR *extension, StringStorage *detail);
  static int defenderScan(const TCHAR *file, StringStorage *detail);
  static void retain(const TCHAR *scanned, const TCHAR *sha, const TCHAR *extension,
                     const char *metadataJson);
};

#endif // __FILETRANSFERRULES_H__
