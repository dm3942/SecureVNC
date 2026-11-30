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

#ifndef __EVENTLOGTEE_H__
#define __EVENTLOGTEE_H__

#include "log-writer/Logger.h"
#include "log-writer/LogWriter.h"
#include "win-event-log/WinEventLog.h"
#include "SyslogSender.h"

//
// Passes the server log on to its usual logger (the log file) and also
// writes errors, warnings and normal messages to the Windows Application
// event log (source "SecureVNC") and, when one is set, to the syslog
// server. Detailed and debug messages stay in the log file only.
//
class EventLogTee : public Logger
{
public:
  EventLogTee(Logger *logger);
  virtual ~EventLogTee();

  // Registers the event source; until then only the log file is written.
  void enable();

  virtual void print(int logLevel, const TCHAR *line);
  virtual bool acceptsLevel(int logLevel);

private:
  Logger *m_logger;
  // Problems with the event log itself go to the log file only.
  LogWriter m_fileLog;
  WinEventLog m_eventLog;
  SyslogSender m_syslog;
};

#endif // __EVENTLOGTEE_H__
