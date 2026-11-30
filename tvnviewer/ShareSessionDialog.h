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


#ifndef _SHARE_SESSION_DIALOG_H_
#define _SHARE_SESSION_DIALOG_H_

#include "gui/BaseDialog.h"
#include "gui/TextBox.h"
#include "resource.h"

//
// Shows the answer to "Share session": the link to give to people who
// should watch the session, or why there is none.
//
class ShareSessionDialog : public BaseDialog
{
public:
  // An empty link means the message stands alone (sharing stopped, or it
  // failed). showModal() returns IDC_SHARE_STOP if the user stopped sharing.
  ShareSessionDialog(const TCHAR *message, const TCHAR *link);

protected:
  BOOL onInitDialog();
  BOOL onCommand(UINT controlID, UINT notificationID);

private:
  void copyLink();

  StringStorage m_message;
  StringStorage m_link;
  Control m_text;
  TextBox m_linkBox;
  Control m_copyButton;
  Control m_stopButton;
};

#endif
