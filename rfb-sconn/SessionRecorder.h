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

#ifndef __SESSIONRECORDER_H__
#define __SESSIONRECORDER_H__

#include "util/CommonHeader.h"
#include "thread/Thread.h"
#include "thread/LocalMutex.h"
#include "win-system/WindowsEvent.h"
#include "desktop/Desktop.h"
#include "log-writer/LogWriter.h"

//
// Session recording: PNG screenshots of a viewer session, taken when the
// viewer clicks a mouse button or presses Space, Tab (also Alt+Tab), Enter,
// Esc or an arrow key, and when another application comes to the front.
//
// Files: <folder>\yyyyMMdd\yyyyMMdd_HHmmssfff_<session>.png, plus one
// <folder>\yyyyMMdd\yyyyMMdd_HHmmss_<session>.txt per session describing
// it (user, computer, IP address, client certificate) and listing every
// screenshot with what triggered it. The folder is readable only by
// SYSTEM and Administrators.
//
class SessionRecorder : private Thread
{
public:
  struct Details {
    StringStorage sessionId;       // GUID without braces
    StringStorage userName;        // the account that logged on
    StringStorage remoteUser;      // Windows user on the viewer's computer
    StringStorage computerName;
    StringStorage ipAddress;
    StringStorage clientCertificate;
    StringStorage connection;      // for example "SecureVNC Viewer, full control"
  };

  // Starts recording; the desktop must outlive this object.
  SessionRecorder(Desktop *desktop, const Details *details, LogWriter *log);
  // Stops recording and notes when the session ended.
  virtual ~SessionRecorder();

  // Input of this session that was passed to the desktop.
  void onKeyboardEvent(UINT32 keySym, bool down);
  void onMouseEvent(UINT8 buttonMask);

  // The configured folder, or %ProgramData%\vncrecordings.
  static void getRecordingFolder(StringStorage *folder);

  // Deletes the oldest recordings beyond the configured age and size.
  static void applyRetention(LogWriter *log);

protected:
  virtual void execute();
  virtual void onTerminate();

private:
  // Asks for a screenshot shortly after now (so it shows the effect).
  void trigger(const TCHAR *reason);
  void capture(const TCHAR *reason);
  bool writePng(const TCHAR *path, const FrameBuffer *fb);
  void appendLine(const TCHAR *line);
  bool prepareFolder(const SYSTEMTIME *time, StringStorage *dayFolder);

  Desktop *m_desktop;
  Details m_details;
  LogWriter *m_log;

  StringStorage m_indexFile;
  bool m_ready;
  int m_captureCount;

  LocalMutex m_mutex;
  bool m_pending;
  DWORD m_pendingAt;
  StringStorage m_pendingReason;
  WindowsEvent m_wakeUp;

  UINT8 m_buttons;
  bool m_altDown;
  UINT64 m_foreground;
  DWORD m_lastCapture;
};

#endif // __SESSIONRECORDER_H__
