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

#include "EventLogTee.h"
#include "win-event-log/MessageProvider.h"

// The levels of LogWriter::error(), warning() and message().
static const int LEVEL_ERROR = 1;
static const int LEVEL_WARNING = 2;
static const int LEVEL_MESSAGE = 3;

EventLogTee::EventLogTee(Logger *logger)
: m_logger(logger),
  m_fileLog(logger),
  m_eventLog(&m_fileLog)
{
}

EventLogTee::~EventLogTee()
{
}

void EventLogTee::enable()
{
  m_eventLog.enable();
}

void EventLogTee::print(int logLevel, const TCHAR *line)
{
  if (m_logger != 0 && m_logger->acceptsLevel(logLevel)) {
    m_logger->print(logLevel, line);
  }
  if (logLevel <= LEVEL_ERROR) {
    m_eventLog.reportError(MSG_ERROR_MESSAGE, _T("%s"), line);
    m_syslog.send(3, line);
  } else if (logLevel == LEVEL_WARNING) {
    m_eventLog.reportWarning(MSG_WARNING_MESSAGE, _T("%s"), line);
    m_syslog.send(4, line);
  } else if (logLevel == LEVEL_MESSAGE) {
    m_eventLog.reportInfo(MSG_INFO_MESSAGE, _T("%s"), line);
    m_syslog.send(6, line);
  }
}

bool EventLogTee::acceptsLevel(int logLevel)
{
  return logLevel <= LEVEL_MESSAGE ||
         (m_logger != 0 && m_logger->acceptsLevel(logLevel));
}
