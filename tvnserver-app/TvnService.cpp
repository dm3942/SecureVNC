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

#include "TvnService.h"

#include "ServerCommandLine.h"
#include "tvnserver-app/NamingDefs.h"

#include "win-system/SCMClient.h"
#include "win-system/Environment.h"
#include "rfb-sconn/WindowsAccess.h"

#include <shlobj.h>
#include <sddl.h>
#include <aclapi.h>
#include <vector>
#pragma comment(lib, "advapi32.lib")

const TCHAR TvnService::SERVICE_COMMAND_LINE_KEY[] = _T("-service");

TvnService::TvnService(WinServiceEvents *winServiceEvents,
                       NewConnectionEvents *newConnectionEvents)
: Service(ServiceNames::SERVICE_NAME), m_tvnServer(0),
  m_winServiceEvents(winServiceEvents),
  m_newConnectionEvents(newConnectionEvents),
  m_logServer(LogNames::LOG_PIPE_PUBLIC_NAME),
  m_clientLogger(LogNames::LOG_PIPE_PUBLIC_NAME, LogNames::SERVER_LOG_FILE_STUB_NAME)
{
}

TvnService::~TvnService()
{
}

void TvnService::onStart()
{
  try {
    m_winServiceEvents->enable();
    // FIXME: Use real logger instead of zero.
    m_tvnServer = new TvnServer(true, m_newConnectionEvents, this, &m_clientLogger);
    m_tvnServer->addListener(this);
    m_winServiceEvents->onSuccServiceStart();
  } catch (Exception &e) {
    m_winServiceEvents->onFailedServiceStart(&StringStorage(e.getMessage()));
  }
}

void TvnService::main()
{
  m_shutdownEvent.waitForEvent();
  m_tvnServer->removeListener(this);
  delete m_tvnServer;
  m_tvnServer = 0;

  m_winServiceEvents->onServiceStop();
}

void TvnService::onStop()
{
  m_shutdownEvent.notify();
}

void TvnService::onTvnServerShutdown()
{
  TvnService::stop();
}

void TvnService::install()
{
  StringStorage binPath;

  TvnService::getBinPath(&binPath);

  SCMClient scManager;

  scManager.installService(ServiceNames::SERVICE_NAME,
                           ServiceNames::SERVICE_NAME_TO_DISPLAY,
                           binPath.getString(), _T(""));
}

void TvnService::remove()
{
  SCMClient scManager;

  scManager.removeService(ServiceNames::SERVICE_NAME);
}

void TvnService::reinstall()
{
  try {
    remove();
  } catch (...) { }

  TvnService::install();
}

void TvnService::start(bool waitCompletion)
{
  SCMClient scManager;

  scManager.startService(ServiceNames::SERVICE_NAME, waitCompletion);
}

void TvnService::stop(bool waitCompletion)
{
  SCMClient scManager;

  scManager.stopService(ServiceNames::SERVICE_NAME, waitCompletion);
}

bool TvnService::getBinPath(StringStorage *binPath)
{
  StringStorage pathToServiceBinary;

  // Get executable folder first.
  if (!Environment::getCurrentModulePath(&pathToServiceBinary)) {
    return false;
  }

  // Create formatted binary path.
  binPath->format(_T("\"%s\" %s"),
                  pathToServiceBinary.getString(),
                  SERVICE_COMMAND_LINE_KEY);

  return true;
}

// Makes folder a real directory (a junction or other reparse point left
// there is removed first) owned by Administrators with exactly the given
// protected DACL, so no user can redirect or reach what SYSTEM writes in it.
static void secureFolder(const TCHAR *folder, const TCHAR *sddl)
{
  DWORD attributes = GetFileAttributes(folder);
  if (attributes != INVALID_FILE_ATTRIBUTES &&
      ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) || !(attributes & FILE_ATTRIBUTE_DIRECTORY))) {
    // RemoveDirectory on a junction removes the link, not its target.
    if (attributes & FILE_ATTRIBUTE_DIRECTORY) {
      RemoveDirectory(folder);
    } else {
      DeleteFile(folder);
    }
  }
  CreateDirectory(folder, NULL);
  PSECURITY_DESCRIPTOR sd = NULL;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, SDDL_REVISION_1, &sd, NULL)) {
    return;
  }
  BOOL present = FALSE;
  BOOL defaulted = FALSE;
  PACL dacl = NULL;
  PSID owner = NULL;
  if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present &&
      GetSecurityDescriptorOwner(sd, &owner, &defaulted) && owner != NULL) {
    SetNamedSecurityInfo((LPTSTR)folder, SE_FILE_OBJECT,
                         OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
                         PROTECTED_DACL_SECURITY_INFORMATION,
                         owner, NULL, dacl, NULL);
  }
  LocalFree(sd);
}

// Creates the service log folder (%ProgramData%\SecureVNC\log) and its
// parent so that only SYSTEM and Administrators can change them: users may
// read the parent, not the logs. Owners are reset too, so a folder a user
// created first, or a junction, cannot be used to make SYSTEM write
// elsewhere. The logs themselves: SYSTEM and members of SecureVNC Admins
// only (read and delete); while that group has no members, Administrators.
static void prepareLogFolder(const TCHAR *logDir)
{
  StringStorage logSddl(_T("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
  std::vector<BYTE> adminsSid;
  if (WindowsAccess::adminsGroupInUse() &&
      WindowsAccess::lookupAccountSid(WindowsAccess::ADMINS_GROUP, &adminsSid)) {
    LPTSTR sidText = NULL;
    if (ConvertSidToStringSid((PSID)&adminsSid.front(), &sidText)) {
      // 0x1301bf: read, write, execute, delete (modify), not change permissions.
      logSddl.format(_T("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;%s)"), sidText);
      LocalFree(sidText);
    }
  }
  StringStorage parent(logDir);
  size_t length = parent.getLength();
  const TCHAR *path = parent.getString();
  size_t cut = length;
  while (cut > 0 && path[cut - 1] != _T('\\')) {
    cut--;
  }
  if (cut > 1) {
    parent.truncate(length - (cut - 1));
    secureFolder(parent.getString(), _T("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"));
  }
  secureFolder(logDir, logSddl.getString());
}

void TvnService::onLogInit(const TCHAR *logDir, const TCHAR *fileName,
                           unsigned char logLevel)
{
  prepareLogFolder(logDir);
  size_t headerLineCount = m_clientLogger.getLogDumpSize();
  m_logServer.start(logDir, logLevel, headerLineCount);
  m_clientLogger.connect();
}

void TvnService::onChangeLogProps(const TCHAR *newLogDir, unsigned char newLevel)
{
  prepareLogFolder(newLogDir);
  m_logServer.changeLogProps(newLogDir, newLevel);
}
