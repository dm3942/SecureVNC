// Copyright (C) 2012 GlavSoft LLC.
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


#include "ShareSessionDialog.h"

ShareSessionDialog::ShareSessionDialog(const TCHAR *message, const TCHAR *link)
: BaseDialog(IDD_SHARE_SESSION),
  m_message(message),
  m_link(link)
{
}

BOOL ShareSessionDialog::onInitDialog()
{
  setControlById(m_text, IDC_SHARE_TEXT);
  setControlById(m_linkBox, IDC_SHARE_LINK);
  setControlById(m_copyButton, IDC_SHARE_COPY);
  setControlById(m_stopButton, IDC_SHARE_STOP);

  m_text.setText(m_message.getString());
  m_linkBox.setText(m_link.getString());
  bool hasLink = !m_link.isEmpty();
  m_linkBox.setVisible(hasLink);
  m_copyButton.setVisible(hasLink);
  m_stopButton.setVisible(hasLink);
  if (hasLink) {
    m_linkBox.setFocus();
    m_linkBox.selectText(0, m_link.getLength());
    return FALSE;
  }
  return TRUE;
}

BOOL ShareSessionDialog::onCommand(UINT controlID, UINT notificationID)
{
  switch (controlID) {
  case IDC_SHARE_COPY:
    copyLink();
    return TRUE;
  case IDC_SHARE_STOP:
    kill(IDC_SHARE_STOP);
    return TRUE;
  case IDOK:
  case IDCANCEL:
    kill(IDCANCEL);
    return TRUE;
  }
  return FALSE;
}

void ShareSessionDialog::copyLink()
{
  if (!OpenClipboard(m_ctrlThis.getWindow())) {
    return;
  }
  EmptyClipboard();
  size_t bytes = (m_link.getLength() + 1) * sizeof(TCHAR);
  HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
  if (memory != NULL) {
    memcpy(GlobalLock(memory), m_link.getString(), bytes);
    GlobalUnlock(memory);
#ifdef UNICODE
    UINT format = CF_UNICODETEXT;
#else
    UINT format = CF_TEXT;
#endif
    if (SetClipboardData(format, memory) == NULL) {
      GlobalFree(memory);
    }
  }
  CloseClipboard();
  m_copyButton.setText(_T("Copied"));
  m_linkBox.setFocus();
  m_linkBox.selectText(0, m_link.getLength());
}
