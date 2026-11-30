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

#ifndef __ADMINAPPROVAL_H__
#define __ADMINAPPROVAL_H__

#include "util/CommonHeader.h"

//
// Changing the server settings needs a member of the local Administrators
// group; this asks for those credentials and makes sure they only go to
// the real SecureVNC server.
//
class AdminApproval
{
public:
  // Asks for the user name and password of a local administrator. "reason"
  // explains why a previous attempt failed (may be empty).
  // Returns false if the user canceled.
  static bool askForCredentials(const StringStorage *reason,
                                StringStorage *userName, StringStorage *password);

  // Checks that the program at the other end of the control pipe is the
  // SecureVNC service (service) or a SecureVNC server running as this user
  // from the same program file (application), so that no other program can
  // pose as the server and collect administrator passwords.
  static bool isTrustedServer(HANDLE pipe, bool service, StringStorage *problem);
};

#endif // __ADMINAPPROVAL_H__
