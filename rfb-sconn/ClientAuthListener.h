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

#ifndef __CLIENTAUTHLISTENER_H__
#define __CLIENTAUTHLISTENER_H__

#include "desktop/Desktop.h"
#include "rfb-sconn/RfbClient.h"
#include "AuthException.h"

class ClientAuthListener
{
public:
  virtual ~ClientAuthListener() {}

  // Interface function
  // This function returns zero if a server refuse a client
  // connection, else returns pointer to a WinDesktop object
  virtual Desktop *onClientAuth(RfbClient *client) = 0;
  // Checks the client to ban.
  // Return true if client is banned else reurns false.
  virtual bool onCheckForBan(RfbClient *client) = 0;
  // This function notifies about auth failed of the client.
  virtual void onAuthFailed(RfbClient *client) = 0;
  virtual void onCheckAccessControl(RfbClient *client) throw(AuthException) = 0;
  // "Share session" from a connected viewer: start (or show again) or stop
  // the view-only web link of its session. Returns a status from
  // SessionShareDefs; text gets the link's token or the reason it failed.
  virtual UINT8 onShareRequest(RfbClient *client, bool start, unsigned short *webPort,
                               StringStorage *text) = 0;
};

#endif // __CLIENTAUTHLISTENER_H__
