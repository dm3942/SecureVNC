// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef _FILE_TRANSFER_TYPES_DIALOG_H_
#define _FILE_TRANSFER_TYPES_DIALOG_H_

#include "gui/BaseDialog.h"
#include "gui/TextBox.h"
#include "gui/ComboBox.h"

//
// Modal "File Transfer Types" dialog, opened by Types... next to "Enable file
// transfers" on the Server tab: the allowed extensions (all file transfers,
// direct and through a Share Proxy) and the FileTransfers folder size and age limits.
//
class FileTransferTypesDialog : public BaseDialog
{
public:
  FileTransferTypesDialog(Control *parent, const TCHAR *extensions, UINT32 maxSizeGB,
                          UINT32 retentionDays);
  virtual ~FileTransferTypesDialog();

  const TCHAR *getExtensions() const { return m_extensions.getString(); }
  UINT32 getMaxSizeGB() const { return m_maxSizeGB; }
  UINT32 getRetentionDays() const { return m_retentionDays; }

  // ".PDF, docx;txt" -> ".pdf .docx .txt" (duplicates removed).
  static void normalize(const TCHAR *text, StringStorage *out);

protected:
  virtual BOOL onInitDialog();
  virtual BOOL onCommand(UINT controlID, UINT notificationID);

  StringStorage m_extensions;
  UINT32 m_maxSizeGB;
  UINT32 m_retentionDays;
  TextBox m_extensionsBox;
  TextBox m_maxSizeBox;
  ComboBox m_retentionBox;
};

#endif
