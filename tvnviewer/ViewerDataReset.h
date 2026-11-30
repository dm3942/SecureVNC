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

#ifndef __VIEWERDATARESET_H__
#define __VIEWERDATARESET_H__

#include "util/CommonHeader.h"

//
// SecureVNCViewer.exe -reset-settings | -reset-certificates | -reset-knownhosts |
// -reset-logs | -reset-all [-silent]
//
// Resets the current user's viewer data. Saved .vnc files are not touched.
//
class ViewerDataReset
{
public:
  // Returns false if the command line holds no reset option; otherwise runs
  // the reset and sets *exitCode (see DataReset).
  static bool runIfRequested(const TCHAR *cmdLine, int *exitCode);
};

#endif // __VIEWERDATARESET_H__
