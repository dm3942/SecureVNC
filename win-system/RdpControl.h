// Copyright (C) 2026 SecureVNC contributors.
//
//-------------------------------------------------------------------------
// This file is part of SecureVNC, based on TightVNC.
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

#ifndef __RDPCONTROL_H__
#define __RDPCONTROL_H__

#include "util/CommonHeader.h"

#include <ole2.h>
#include <ocidl.h>

class RdpControlSite;
class RdpEventSink;

// Events of the Remote Desktop control (IMsTscAxEvents), on the GUI thread.
class RdpControlListener
{
public:
  virtual ~RdpControlListener() {}
  virtual void onRdpEvent(DISPID id, DISPPARAMS *params) = 0;
};

//
// The Windows Remote Desktop control (mstscax.dll, an ActiveX control)
// filling a window, driven by name through IDispatch and the control's own
// type library (the Windows SDK has no header for it). Needs OleInitialize()
// on the calling (GUI) thread.
//
class RdpControl
{
public:
  // IMsTscAxEvents dispatch IDs.
  static const DISPID EVENT_CONNECTED = 2;
  static const DISPID EVENT_LOGIN_COMPLETE = 3;
  static const DISPID EVENT_DISCONNECTED = 4;
  static const DISPID EVENT_FATAL_ERROR = 10;
  static const DISPID EVENT_REQUEST_MINIMIZE = 14;
  static const DISPID EVENT_CONFIRM_CLOSE = 15;
  static const DISPID EVENT_AUTHENTICATION_WARNING = 18;
  static const DISPID EVENT_LOGON_ERROR = 22;

  // The Remote Desktop client refuses 127.0.0.1 ("this computer"); any
  // other loopback address works.
  static const unsigned long LOCAL_ADDRESS = 0x7F000002;

  RdpControl();
  virtual ~RdpControl();

  // Creates the control in the window. False if Windows has none.
  bool create(HWND window, RdpControlListener *listener);
  void release();
  bool isCreated() const { return m_control != 0; }

  // Fits the control to the window again, or gives it the keyboard focus.
  void resize();
  void focus();

  // Connects to 127.0.0.2 at the port, for a session of the given size.
  // With a user name (DOMAIN\user or user@domain) and password, Windows
  // signs in with them; without, Windows asks. Nothing of this computer is
  // redirected into the session (drives, printers, clipboard, devices), its
  // sound stays in the session, and the client shows no warnings.
  HRESULT connect(unsigned short port, long width, long height, const TCHAR *user,
                  const TCHAR *password);
  void disconnect();

  // Text for EVENT_DISCONNECTED's reason (empty if the control has none).
  void describeDisconnect(long reason, StringStorage *text);

  // Lets the parent window answer EVENT_CONFIRM_CLOSE.
  static void allowClose(DISPPARAMS *params);

private:
  HWND m_window;
  RdpControlSite *m_site;
  RdpEventSink *m_sink;
  IOleObject *m_oleObject;
  IDispatch *m_control;
  IConnectionPoint *m_connectionPoint;
  DWORD m_adviseCookie;
};

#endif // __RDPCONTROL_H__
