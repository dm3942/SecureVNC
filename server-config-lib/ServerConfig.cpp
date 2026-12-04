// Copyright (C) 2008,2009,2010,2011,2012 GlavSoft LLC.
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

#include "ServerConfig.h"
#include <algorithm>
#include <string>
#include <wctype.h>
#include "util/PasswordRecord.h"

#include "win-system/Environment.h"

#include "file-lib/File.h"

ServerConfig::ServerConfig()
: m_rfbPort(5900), m_httpPort(5800),
  m_disconnectAction(DA_DO_NOTHING), m_logLevel(DEFAULT_LOG_LEVEL), m_useControlAuth(false),
  m_controlAuthAlwaysChecking(false),
  m_acceptRfbConnections(true), m_useAuthentication(false),
  m_useWindowsAuthentication(true),
  m_forceViewOnly(false), m_blockCtrlAltDel(false), m_noClipboard(false),
  m_allowSessionSharing(true),
  m_webAllowTls12(false),
  m_webWindowsAccountsOnly(true),
  m_webRequireTotp(false),
  m_shareLinkEndsWithSession(true),
  m_shareLinkExpiryMinutes(DEFAULT_SHARE_LINK_EXPIRY_MINUTES),
  m_shareMaxViewers(1),
  m_groupMembershipCheckHours(DEFAULT_GROUP_CHECK_HOURS),
  m_recordingEnabled(false), m_recordingMaxSizeGB(10), m_recordingRetentionDays(30),
  m_onlyLoopbackConnections(false), m_acceptHttpConnections(false),
  // File transfer is off until an administrator turns it on.
  m_enableFileTransfers(false),
  // So is audio.
  m_audioEnabled(false),
  // Only the console session by default (SessionSelector::MODE_CONSOLE_ONLY).
  m_sessionMode(2),
  m_sessionSwitchingDisabled(false),
  m_D3DAllowed(true),
  m_mirrorDriverAllowed(true),
  m_removeWallpaper(true), m_hasReadOnlyPassword(false),
  m_hasPrimaryPassword(true), m_primaryPasswordEmpty(false), m_readOnlyPasswordEmpty(false),
  m_primaryPasswordWithheld(false), m_readOnlyPasswordWithheld(false),
  m_controlPasswordWithheld(false),
  // Viewers join each other by default: new ones are added, old ones kept.
  m_alwaysShared(true), m_neverShared(false),
  m_disconnectClients(false), m_pollingInterval(1000), m_localInputPriorityTimeout(3),
  m_blockLocalInput(false), m_blockRemoteInput(false), m_localInputPriority(false),
  m_defaultActionAccept(false), m_queryTimeout(30),
  m_allowLoopbackConnections(false),
  m_grabTransparentWindows(true),
  m_saveLogToAllUsersPath(false), m_hasControlPassword(false),
  m_showTrayIcon(true),
  m_connectToRdp(false),
  m_idleTimeout(0)
{
  m_windowsAuthFullAccessGroup.setString(DEFAULT_FULL_ACCESS_GROUP);
  m_windowsAuthViewOnlyGroup.setString(DEFAULT_VIEW_ONLY_GROUP);
  memset(m_readonlyPassword, 0, sizeof(m_readonlyPassword));
  memset(m_controlPassword,  0, sizeof(m_controlPassword));

  TCHAR randomPassword[PasswordRecord::RANDOM_PASSWORD_LENGTH + 1];
  PasswordRecord::generatePassword(randomPassword);
  PasswordRecord::create(randomPassword, m_primaryPassword);
  SecureZeroMemory(randomPassword, sizeof(randomPassword));
}

const TCHAR ServerConfig::DEFAULT_FULL_ACCESS_GROUP[] = _T("SecureVNC Users");
const TCHAR ServerConfig::DEFAULT_VIEW_ONLY_GROUP[] = _T("SecureVNC View-only Users");

// Records that are never accepted: the empty password, and passwords
// shorter than PasswordRecord::MIN_PASSWORD_LENGTH saved by older versions
// (only those of up to 8 characters can be recognised).
static bool isUnusablePassword(const UINT8 (&record)[PasswordRecord::SIZE])
{
  return PasswordRecord::hasClassicPassword(record) || PasswordRecord::isEmptyPassword(record);
}

ServerConfig::~ServerConfig()
{
}

static const UINT8 WITHHELD_BYTE = 0xFF;

static bool isWithheld(const UINT8 *record)
{
  for (size_t i = 0; i < ServerConfig::PASSWORD_RECORD_SIZE; i++) {
    if (record[i] != WITHHELD_BYTE) {
      return false;
    }
  }
  return true;
}

static void writeRecord(DataOutputStream *output, const UINT8 *record, bool withheld)
{
  if (withheld) {
    UINT8 marker[ServerConfig::PASSWORD_RECORD_SIZE];
    memset(marker, WITHHELD_BYTE, sizeof(marker));
    output->writeFully(marker, sizeof(marker));
  } else {
    output->writeFully(record, ServerConfig::PASSWORD_RECORD_SIZE);
  }
}

// Takes a record from the stream unless it is the withheld marker, in which
// case the current record stays.
static void readRecord(DataInputStream *input, UINT8 *record, bool *withheld)
{
  UINT8 received[ServerConfig::PASSWORD_RECORD_SIZE];
  input->readFully(received, sizeof(received));
  *withheld = isWithheld(received);
  if (!*withheld) {
    memcpy(record, received, sizeof(received));
  }
  SecureZeroMemory(received, sizeof(received));
}

void ServerConfig::serialize(DataOutputStream *output, bool withPasswords)
{
  AutoLock l(this);

  output->writeInt32(m_rfbPort);
  output->writeInt32(m_httpPort);
  output->writeInt8(m_enableFileTransfers ? 1 : 0);
  output->writeInt8(m_removeWallpaper ? 1 : 0);
  output->writeInt8(m_D3DAllowed ? 1 : 0);
  output->writeInt8(m_mirrorDriverAllowed ? 1 : 0);
  output->writeInt32(m_disconnectAction);
  output->writeInt8(m_acceptRfbConnections ? 1 : 0);
  output->writeInt8(m_acceptHttpConnections ? 1 : 0);
  writeRecord(output, m_primaryPassword, !withPasswords || m_primaryPasswordWithheld);
  writeRecord(output, m_readonlyPassword, !withPasswords || m_readOnlyPasswordWithheld);
  writeRecord(output, m_controlPassword, !withPasswords || m_controlPasswordWithheld);
  output->writeInt8(m_useAuthentication ? 1 : 0);
  output->writeInt8(m_onlyLoopbackConnections ? 1 : 0);
  output->writeUTF8(m_webCertificateThumbprint.getString());
  output->writeInt32(m_logLevel);
  output->writeUTF8(m_syslogServer.getString());
  output->writeInt8(m_useControlAuth ? 1 : 0);
  output->writeInt8(m_controlAuthAlwaysChecking ? 1 : 0);
  output->writeInt8(m_alwaysShared ? 1 : 0);
  output->writeInt8(m_neverShared ? 1 : 0);
  output->writeInt8(m_disconnectClients ? 1 : 0);
  output->writeUInt32(m_pollingInterval);
  output->writeInt8(m_blockRemoteInput ? 1 : 0);
  output->writeInt8(m_blockLocalInput ? 1 : 0);
  output->writeInt8(m_localInputPriority ? 1 : 0);
  output->writeUInt32(m_localInputPriorityTimeout);
  output->writeInt8(m_defaultActionAccept ? 1 : 0);
  output->writeUInt32(m_queryTimeout);
  output->writeInt8(m_connectToRdp ? 1 : 0);
  

  m_portMappings.serialize(output);

  m_accessControlContainer.serialize(output);

  output->writeInt8(m_allowLoopbackConnections ? 1 : 0);

  output->writeUInt32(m_idleTimeout);

output->writeInt8(m_grabTransparentWindows ? 1 : 0);

  output->writeInt8(m_saveLogToAllUsersPath ? 1 : 0);
  output->writeInt8(m_hasPrimaryPassword ? 1 : 0);
  output->writeInt8(m_hasReadOnlyPassword ? 1 : 0);
  output->writeInt8(m_hasControlPassword ? 1 : 0);
  output->writeInt8(m_showTrayIcon ? 1 : 0);

  output->writeUTF8(m_logFilePath.getString());

  output->writeInt8(m_useWindowsAuthentication ? 1 : 0);
  output->writeUTF8(m_windowsAuthFullAccessGroup.getString());
  output->writeUTF8(m_windowsAuthViewOnlyGroup.getString());
  output->writeInt8(m_forceViewOnly ? 1 : 0);
  output->writeInt8(m_blockCtrlAltDel ? 1 : 0);
  output->writeInt8(m_noClipboard ? 1 : 0);
  output->writeInt8(m_recordingEnabled ? 1 : 0);
  output->writeUTF8(m_recordingPath.getString());
  output->writeUInt32(m_recordingMaxSizeGB);
  output->writeUInt32(m_recordingRetentionDays);
  output->writeInt8(m_allowSessionSharing ? 1 : 0);
  output->writeInt8(m_audioEnabled ? 1 : 0);
  output->writeInt8((INT8)m_sessionMode);
  output->writeInt8(m_sessionSwitchingDisabled ? 1 : 0);
  output->writeUTF8(m_sessionSwitchingGroup.getString());
  output->writeInt8(m_webAllowTls12 ? 1 : 0);

  output->writeInt8(m_shareProxy.enabled ? 1 : 0);
  output->writeUTF8(m_shareProxy.hosts.getString());
  output->writeInt8(m_shareProxy.multiControl ? 1 : 0);
  output->writeUInt32(m_shareProxy.controlRequestSec);
  output->writeUInt32(m_shareProxy.maxSessions);
  output->writeUInt32(m_shareProxy.maxFileMB);
  output->writeUInt32(m_shareProxy.shareUrlGraceMin);
  output->writeUTF8(m_shareProxy.allowedExtensions.getString());
  output->writeUInt32(m_shareProxy.maxSizeGB);
  output->writeUInt32(m_shareProxy.retentionDays);
  output->writeInt8(m_shareProxy.allowRecordings ? 1 : 0);
  output->writeUTF8(m_shareProxy.recordingsGroup.getString());
  output->writeUTF8(m_shareProxy.link.getString());
  output->writeUTF8(m_shareProxy.status.getString());

  output->writeInt8(m_webWindowsAccountsOnly ? 1 : 0);
  output->writeInt8(m_shareLinkEndsWithSession ? 1 : 0);
  output->writeUInt32(m_shareLinkExpiryMinutes);
  output->writeUInt32(m_shareMaxViewers);
  output->writeUInt32(m_groupMembershipCheckHours);
  output->writeInt8(m_webRequireTotp ? 1 : 0);
}

void ServerConfig::deserialize(DataInputStream *input)
{
  AutoLock l(this);

  m_rfbPort = input->readInt32();
  m_httpPort = input->readInt32();

  m_enableFileTransfers = input->readInt8() == 1;
  m_removeWallpaper = input->readInt8() == 1;
  m_D3DAllowed = input->readInt8() != 0;
  m_mirrorDriverAllowed = input->readInt8() != 0;
  m_disconnectAction = (ServerConfig::DisconnectAction)input->readInt32();
  m_acceptRfbConnections = input->readInt8() == 1;
  m_acceptHttpConnections = input->readInt8() == 1;
  readRecord(input, m_primaryPassword, &m_primaryPasswordWithheld);
  readRecord(input, m_readonlyPassword, &m_readOnlyPasswordWithheld);
  readRecord(input, m_controlPassword, &m_controlPasswordWithheld);
  m_useAuthentication = input->readInt8() == 1;
  m_onlyLoopbackConnections = input->readInt8() == 1;
  input->readUTF8(&m_webCertificateThumbprint);
  m_logLevel = input->readInt32();
  input->readUTF8(&m_syslogServer);
  m_useControlAuth = input->readInt8() == 1;
  m_controlAuthAlwaysChecking = input->readInt8() != 0;
  m_alwaysShared = input->readInt8() == 1;
  m_neverShared = input->readInt8() == 1;
  m_disconnectClients = input->readInt8() == 1;
  m_pollingInterval = input->readUInt32();
  m_blockRemoteInput = input->readInt8() == 1;
  m_blockLocalInput = input->readInt8() == 1;
  m_localInputPriority = input->readInt8() == 1;
  m_localInputPriorityTimeout = input->readUInt32();
  m_defaultActionAccept = input->readInt8() == 1;
  m_queryTimeout = input->readUInt32();
  m_connectToRdp = input->readInt8() == 1;

  m_portMappings.deserialize(input);

  m_accessControlContainer.deserialize(input);

  m_allowLoopbackConnections = input->readInt8() == 1;

  m_idleTimeout = input->readUInt32();

  m_grabTransparentWindows = input->readInt8() == 1;

  m_saveLogToAllUsersPath = input->readInt8() == 1;
  m_hasPrimaryPassword = input->readInt8() == 1;
  m_hasReadOnlyPassword = input->readInt8() == 1;
  m_primaryPasswordEmpty = m_hasPrimaryPassword && isUnusablePassword(m_primaryPassword);
  m_readOnlyPasswordEmpty = m_hasReadOnlyPassword && isUnusablePassword(m_readonlyPassword);
  m_hasControlPassword = input->readInt8() == 1;
  m_showTrayIcon = input->readInt8() == 1;

  input->readUTF8(&m_logFilePath);

  m_useWindowsAuthentication = input->readInt8() == 1;
  input->readUTF8(&m_windowsAuthFullAccessGroup);
  input->readUTF8(&m_windowsAuthViewOnlyGroup);
  m_forceViewOnly = input->readInt8() == 1;
  m_blockCtrlAltDel = input->readInt8() == 1;
  m_noClipboard = input->readInt8() == 1;
  m_recordingEnabled = input->readInt8() == 1;
  input->readUTF8(&m_recordingPath);
  m_recordingMaxSizeGB = input->readUInt32();
  m_recordingRetentionDays = input->readUInt32();
  m_allowSessionSharing = input->readInt8() == 1;
  m_audioEnabled = input->readInt8() == 1;
  m_sessionMode = input->readInt8();
  m_sessionSwitchingDisabled = input->readInt8() == 1;
  input->readUTF8(&m_sessionSwitchingGroup);
  m_webAllowTls12 = input->readInt8() == 1;

  m_shareProxy.enabled = input->readInt8() == 1;
  input->readUTF8(&m_shareProxy.hosts);
  m_shareProxy.multiControl = input->readInt8() == 1;
  m_shareProxy.controlRequestSec = input->readUInt32();
  m_shareProxy.maxSessions = input->readUInt32();
  m_shareProxy.maxFileMB = input->readUInt32();
  m_shareProxy.shareUrlGraceMin = input->readUInt32();
  input->readUTF8(&m_shareProxy.allowedExtensions);
  m_shareProxy.maxSizeGB = input->readUInt32();
  m_shareProxy.retentionDays = input->readUInt32();
  m_shareProxy.allowRecordings = input->readInt8() == 1;
  input->readUTF8(&m_shareProxy.recordingsGroup);
  // Link and status belong to the running server; a settings window's copy
  // may be stale.
  StringStorage ignored;
  input->readUTF8(&ignored);
  input->readUTF8(&ignored);

  m_webWindowsAccountsOnly = input->readInt8() == 1;
  m_shareLinkEndsWithSession = input->readInt8() == 1;
  m_shareLinkExpiryMinutes = input->readUInt32();
  m_shareMaxViewers = input->readUInt32();
  m_groupMembershipCheckHours = input->readUInt32();
  m_webRequireTotp = input->readInt8() == 1;
}

bool ServerConfig::getShowTrayIconFlag()
{
  AutoLock l(this);

  return m_showTrayIcon;
}

void ServerConfig::setShowTrayIconFlag(bool val)
{
  AutoLock l(this);

  m_showTrayIcon = val;
}

bool ServerConfig::getConnectToRdpFlag()
{
  AutoLock l(this);

  return m_connectToRdp;
}

void ServerConfig::setConnectToRdpFlag(bool val)
{
  AutoLock l(this);

  m_connectToRdp = val;
}

void ServerConfig::getLogFileDir(StringStorage *logFilePath)
{
  AutoLock l(this);

  *logFilePath = m_logFilePath;
}

void ServerConfig::setLogFileDir(const TCHAR *logFilePath)
{
  AutoLock l(this);

  m_logFilePath.setString(logFilePath);
}

IpAccessRule::ActionType ServerConfig::getActionByAddress(unsigned long ip)
{
  AutoLock l(this);

  IpAccessControl *rules = &m_accessControlContainer;

  size_t rulesCount = rules->size();

  for (size_t i = 0; i < rulesCount; i++) {
    IpAccessRule *rule = rules->at(i);
    if (rule->isIncludingAddress(ip)) {
      return rule->getAction();
    }
  }

  return IpAccessRule::ACTION_TYPE_ALLOW;
}

bool ServerConfig::isControlAuthEnabled()
{
  AutoLock l(&m_objectCS);

  return m_useControlAuth;
}

void ServerConfig::useControlAuth(bool useAuth)
{
  AutoLock l(&m_objectCS);

  m_useControlAuth = useAuth;
}

bool ServerConfig::getControlAuthAlwaysChecking()
{
  AutoLock l(&m_objectCS);

  return m_controlAuthAlwaysChecking;
}

void ServerConfig::setControlAuthAlwaysChecking(bool value)
{
  AutoLock l(&m_objectCS);

  m_controlAuthAlwaysChecking = value;
}

void ServerConfig::setRfbPort(int port)
{
  AutoLock lock(&m_objectCS);
  if (port > 65535) {
    m_rfbPort = 65535;
  } else if (port <= 0) {
    m_rfbPort = 1;
  } else {
    m_rfbPort = port;
  }
}

int ServerConfig::getRfbPort()
{
  AutoLock lock(&m_objectCS);
  return m_rfbPort;
}

void ServerConfig::setHttpPort(int port)
{
  AutoLock lock(&m_objectCS);
  if (port > 65535) {
    m_httpPort = 65535;
  } else if (port < 0) {
    m_httpPort = 1;
  } else {
    m_httpPort = port;
  }
}

int ServerConfig::getHttpPort()
{
  AutoLock lock(&m_objectCS);
  return m_httpPort;
}

void ServerConfig::enableFileTransfers(bool enabled)
{
  AutoLock lock(&m_objectCS);
  m_enableFileTransfers = enabled;
}

bool ServerConfig::isFileTransfersEnabled()
{
  AutoLock lock(&m_objectCS);
  return m_enableFileTransfers;
}

void ServerConfig::enableAudio(bool enabled)
{
  AutoLock lock(&m_objectCS);
  m_audioEnabled = enabled;
}

void ServerConfig::setSessionMode(int mode)
{
  AutoLock l(this);
  m_sessionMode = (mode >= 0 && mode <= 3) ? mode : 0;
}

int ServerConfig::getSessionMode()
{
  AutoLock l(this);
  return m_sessionMode;
}

void ServerConfig::setSessionSwitchingDisabled(bool disabled)
{
  AutoLock l(this);
  m_sessionSwitchingDisabled = disabled;
}

bool ServerConfig::isSessionSwitchingDisabled()
{
  AutoLock l(this);
  return m_sessionSwitchingDisabled;
}

void ServerConfig::setSessionSwitchingGroup(const TCHAR *group)
{
  AutoLock l(this);
  m_sessionSwitchingGroup.setString(group);
}

void ServerConfig::getSessionSwitchingGroup(StringStorage *group)
{
  AutoLock l(this);
  *group = m_sessionSwitchingGroup;
}

bool ServerConfig::isAudioEnabled()
{
  AutoLock lock(&m_objectCS);
  return m_audioEnabled;
}

void ServerConfig::enableRemovingDesktopWallpaper(bool enabled)
{
  AutoLock lock(&m_objectCS);
  m_removeWallpaper = enabled;
}

bool ServerConfig::isRemovingDesktopWallpaperEnabled()
{
  AutoLock lock(&m_objectCS);
  return m_removeWallpaper;
}

void ServerConfig::setDisconnectAction(DisconnectAction action)
{
  AutoLock lock(&m_objectCS);
  m_disconnectAction = action;
}

ServerConfig::DisconnectAction ServerConfig::getDisconnectAction()
{
  AutoLock lock(&m_objectCS);
  return m_disconnectAction;
}

bool ServerConfig::getD3DIsAllowed()
{
  AutoLock lock(&m_objectCS);
  return m_D3DAllowed;
}

void ServerConfig::setD3DAllowing(bool value)
{
  AutoLock lock(&m_objectCS);
  m_D3DAllowed = value;
}

bool ServerConfig::getMirrorIsAllowed()
{
  AutoLock lock(&m_objectCS);
  return m_mirrorDriverAllowed;
}

void ServerConfig::setMirrorAllowing(bool value)
{
  AutoLock lock(&m_objectCS);
  m_mirrorDriverAllowed = value;
}

bool ServerConfig::isAcceptingRfbConnections()
{
  AutoLock lock(&m_objectCS);
  return m_acceptRfbConnections;
}

void ServerConfig::acceptRfbConnections(bool accept)
{
  AutoLock lock(&m_objectCS);
  m_acceptRfbConnections = accept;
}

void ServerConfig::getPrimaryPassword(UINT8 (&record)[PASSWORD_RECORD_SIZE])
{
  AutoLock lock(&m_objectCS);

  memcpy(record, m_primaryPassword, PASSWORD_RECORD_SIZE);
}

void ServerConfig::setPrimaryPassword(const UINT8 (&record)[PASSWORD_RECORD_SIZE])
{
  AutoLock lock(&m_objectCS);

  m_hasPrimaryPassword = true;

  memcpy(m_primaryPassword, record, PASSWORD_RECORD_SIZE);
  m_primaryPasswordEmpty = isUnusablePassword(m_primaryPassword);
  m_primaryPasswordWithheld = false;
}

void ServerConfig::getReadOnlyPassword(UINT8 (&record)[PASSWORD_RECORD_SIZE])
{
  AutoLock lock(&m_objectCS);

  memcpy(record, m_readonlyPassword, PASSWORD_RECORD_SIZE);
}

void ServerConfig::setReadOnlyPassword(const UINT8 (&record)[PASSWORD_RECORD_SIZE])
{
  AutoLock lock(&m_objectCS);

  m_hasReadOnlyPassword = true;

  memcpy(m_readonlyPassword, record, PASSWORD_RECORD_SIZE);
  m_readOnlyPasswordEmpty = isUnusablePassword(m_readonlyPassword);
  m_readOnlyPasswordWithheld = false;
}

void ServerConfig::getControlPassword(UINT8 (&record)[PASSWORD_RECORD_SIZE])
{
  AutoLock lock(&m_objectCS);

  memcpy(record, m_controlPassword, PASSWORD_RECORD_SIZE);
}

void ServerConfig::setControlPassword(const UINT8 (&record)[PASSWORD_RECORD_SIZE])
{
  AutoLock lock(&m_objectCS);

  memcpy(m_controlPassword, record, PASSWORD_RECORD_SIZE);

  m_hasControlPassword = true;
  m_controlPasswordWithheld = false;
}

bool ServerConfig::hasPrimaryPassword()
{
  AutoLock lock(&m_objectCS);

  // A blank password is never accepted.
  return m_hasPrimaryPassword && !m_primaryPasswordEmpty;
}

bool ServerConfig::hasReadOnlyPassword()
{
  AutoLock lock(&m_objectCS);

  return m_hasReadOnlyPassword && !m_readOnlyPasswordEmpty;
}

bool ServerConfig::hasControlPassword()
{
  AutoLock lock(&m_objectCS);

  return m_hasControlPassword;
}

void ServerConfig::deletePrimaryPassword()
{
  AutoLock lock(&m_objectCS);

  m_hasPrimaryPassword = false;
}

void ServerConfig::deleteReadOnlyPassword()
{
  AutoLock lock(&m_objectCS);

  m_hasReadOnlyPassword = false;
}

void ServerConfig::deleteControlPassword()
{
  AutoLock lock(&m_objectCS);

  m_hasControlPassword = false;
}

// VNC passwords are no longer supported: viewers log on with Windows
// accounts only. Always false, whatever the registry (UseVncAuthentication)
// or an older settings window says, so nothing can turn them back on.
bool ServerConfig::isUsingAuthentication()
{
  return false;
}

void ServerConfig::useAuthentication(bool enabled)
{
  AutoLock lock(&m_objectCS);
  m_useAuthentication = false;
}

bool ServerConfig::isUsingWindowsAuthentication()
{
  AutoLock lock(&m_objectCS);
  return m_useWindowsAuthentication;
}

void ServerConfig::useWindowsAuthentication(bool enabled)
{
  AutoLock lock(&m_objectCS);
  m_useWindowsAuthentication = enabled;
}

void ServerConfig::getWindowsAuthFullAccessGroup(StringStorage *name)
{
  AutoLock lock(&m_objectCS);
  *name = m_windowsAuthFullAccessGroup;
}

void ServerConfig::setWindowsAuthFullAccessGroup(const TCHAR *name)
{
  AutoLock lock(&m_objectCS);
  m_windowsAuthFullAccessGroup.setString(name);
}

bool ServerConfig::isViewOnlyForced()
{
  AutoLock lock(&m_objectCS);
  return m_forceViewOnly;
}

void ServerConfig::forceViewOnly(bool forced)
{
  AutoLock lock(&m_objectCS);
  m_forceViewOnly = forced;
}

bool ServerConfig::isSessionSharingAllowed()
{
  AutoLock lock(&m_objectCS);
  return m_allowSessionSharing;
}

void ServerConfig::allowSessionSharing(bool allowed)
{
  AutoLock lock(&m_objectCS);
  m_allowSessionSharing = allowed;
}

bool ServerConfig::isWebTls12Allowed()
{
  AutoLock lock(&m_objectCS);
  return m_webAllowTls12;
}

void ServerConfig::allowWebTls12(bool allowed)
{
  AutoLock lock(&m_objectCS);
  m_webAllowTls12 = allowed;
}

bool ServerConfig::isWebWindowsAccountsOnly()
{
  AutoLock lock(&m_objectCS);
  return m_webWindowsAccountsOnly;
}

void ServerConfig::setWebWindowsAccountsOnly(bool only)
{
  AutoLock lock(&m_objectCS);
  m_webWindowsAccountsOnly = only;
}

bool ServerConfig::isWebTotpRequired()
{
  AutoLock lock(&m_objectCS);
  return m_webRequireTotp;
}

void ServerConfig::requireWebTotp(bool required)
{
  AutoLock lock(&m_objectCS);
  m_webRequireTotp = required;
}

bool ServerConfig::isShareLinkEndingWithSession()
{
  AutoLock lock(&m_objectCS);
  return m_shareLinkEndsWithSession;
}

void ServerConfig::setShareLinkEndsWithSession(bool ends)
{
  AutoLock lock(&m_objectCS);
  m_shareLinkEndsWithSession = ends;
}

UINT32 ServerConfig::getShareLinkExpiryMinutes()
{
  AutoLock lock(&m_objectCS);
  return m_shareLinkExpiryMinutes;
}

void ServerConfig::setShareLinkExpiryMinutes(UINT32 minutes)
{
  AutoLock lock(&m_objectCS);
  // At most a week.
  m_shareLinkExpiryMinutes = minutes > 7 * 24 * 60 ? 7 * 24 * 60 : minutes;
}

UINT32 ServerConfig::getShareMaxViewers()
{
  AutoLock lock(&m_objectCS);
  return m_shareMaxViewers;
}

void ServerConfig::setShareMaxViewers(UINT32 viewers)
{
  AutoLock lock(&m_objectCS);
  m_shareMaxViewers = viewers < 1 ? 1 : viewers > MAX_SHARE_VIEWERS ? MAX_SHARE_VIEWERS : viewers;
}

UINT32 ServerConfig::getGroupMembershipCheckHours()
{
  AutoLock lock(&m_objectCS);
  return m_groupMembershipCheckHours;
}

void ServerConfig::setGroupMembershipCheckHours(UINT32 hours)
{
  AutoLock lock(&m_objectCS);
  m_groupMembershipCheckHours = hours > 720 ? 720 : hours;
}

ServerConfig::ShareProxySettings::ShareProxySettings()
: enabled(false),
  multiControl(false),
  controlRequestSec(30),
  maxSessions(4),
  maxFileMB(500),
  shareUrlGraceMin(10),
  allowedExtensions(_T(".7z .zip .jpg .jpeg .png .pdf .txt .csv .log .xls .xlsx .doc .docx .iso")),
  maxSizeGB(2),
  retentionDays(30),
  allowRecordings(false),
  status(_T("Disabled"))
{
}

void ServerConfig::getShareProxySettings(ShareProxySettings *settings)
{
  AutoLock lock(&m_objectCS);
  *settings = m_shareProxy;
}

void ServerConfig::setShareProxySettings(const ShareProxySettings *settings)
{
  AutoLock lock(&m_objectCS);
  StringStorage link = m_shareProxy.link;
  StringStorage status = m_shareProxy.status;
  m_shareProxy = *settings;
  m_shareProxy.link = link;
  m_shareProxy.status = status;
}

void ServerConfig::setShareProxyRuntime(const TCHAR *link, const TCHAR *status)
{
  AutoLock lock(&m_objectCS);
  m_shareProxy.link.setString(link);
  m_shareProxy.status.setString(status);
}

bool ServerConfig::isRecordingEnabled()
{
  AutoLock lock(&m_objectCS);
  return m_recordingEnabled;
}

void ServerConfig::enableRecording(bool enabled)
{
  AutoLock lock(&m_objectCS);
  m_recordingEnabled = enabled;
}

void ServerConfig::getRecordingPath(StringStorage *path)
{
  AutoLock lock(&m_objectCS);
  *path = m_recordingPath;
}

void ServerConfig::setRecordingPath(const TCHAR *path)
{
  AutoLock lock(&m_objectCS);
  m_recordingPath.setString(path);
}

UINT32 ServerConfig::getRecordingMaxSizeGB()
{
  AutoLock lock(&m_objectCS);
  return m_recordingMaxSizeGB;
}

void ServerConfig::setRecordingMaxSizeGB(UINT32 gigabytes)
{
  AutoLock lock(&m_objectCS);
  m_recordingMaxSizeGB = gigabytes;
}

UINT32 ServerConfig::getRecordingRetentionDays()
{
  AutoLock lock(&m_objectCS);
  return m_recordingRetentionDays;
}

void ServerConfig::setRecordingRetentionDays(UINT32 days)
{
  AutoLock lock(&m_objectCS);
  m_recordingRetentionDays = days;
}

bool ServerConfig::isCtrlAltDelBlocked()
{
  AutoLock lock(&m_objectCS);
  return m_blockCtrlAltDel;
}

void ServerConfig::blockCtrlAltDel(bool blocked)
{
  AutoLock lock(&m_objectCS);
  m_blockCtrlAltDel = blocked;
}

bool ServerConfig::isClipboardDisabled()
{
  AutoLock lock(&m_objectCS);
  return m_noClipboard;
}

void ServerConfig::disableClipboard(bool disabled)
{
  AutoLock lock(&m_objectCS);
  m_noClipboard = disabled;
}

void ServerConfig::getWindowsAuthViewOnlyGroup(StringStorage *name)
{
  AutoLock lock(&m_objectCS);
  *name = m_windowsAuthViewOnlyGroup;
}

void ServerConfig::setWindowsAuthViewOnlyGroup(const TCHAR *name)
{
  AutoLock lock(&m_objectCS);
  m_windowsAuthViewOnlyGroup.setString(name);
}

bool ServerConfig::isOnlyLoopbackConnectionsAllowed()
{
  AutoLock lock(&m_objectCS);
  return m_onlyLoopbackConnections;
}

void ServerConfig::acceptOnlyLoopbackConnections(bool enabled)
{
  AutoLock lock(&m_objectCS);
  m_onlyLoopbackConnections = enabled;
}

bool ServerConfig::isAcceptingHttpConnections()
{
  AutoLock lock(&m_objectCS);
  return m_acceptHttpConnections;
}

void ServerConfig::acceptHttpConnections(bool accept)
{
  AutoLock lock(&m_objectCS);
  m_acceptHttpConnections = accept;
}

void ServerConfig::getWebCertificateThumbprint(StringStorage *thumbprint)
{
  AutoLock lock(&m_objectCS);
  *thumbprint = m_webCertificateThumbprint;
}

void ServerConfig::setWebCertificateThumbprint(const TCHAR *thumbprint)
{
  AutoLock lock(&m_objectCS);
  m_webCertificateThumbprint.setString(thumbprint);
}

void ServerConfig::getSyslogServer(StringStorage *server)
{
  AutoLock lock(&m_objectCS);
  *server = m_syslogServer;
}

void ServerConfig::setSyslogServer(const TCHAR *server)
{
  AutoLock lock(&m_objectCS);
  m_syslogServer.setString(server);
}

bool ServerConfig::parseSyslogServer(const TCHAR *value, StringStorage *host, unsigned short *port)
{
  std::wstring text(value);
  while (!text.empty() && iswspace(text[0])) text.erase(0, 1);
  while (!text.empty() && iswspace(text[text.size() - 1])) text.erase(text.size() - 1);
  std::wstring name = text, portText;
  if (!text.empty() && text[0] == L'[') {
    size_t close = text.find(L']');
    if (close == std::wstring::npos) return false;
    name = text.substr(1, close - 1);
    std::wstring rest = text.substr(close + 1);
    if (!rest.empty()) {
      if (rest[0] != L':') return false;
      portText = rest.substr(1);
    }
  } else if (std::count(text.begin(), text.end(), L':') == 1) {
    size_t colon = text.find(L':');
    name = text.substr(0, colon);
    portText = text.substr(colon + 1);
  }
  if (name.empty() || name.size() > 253) return false;
  for (size_t i = 0; i < name.size(); i++) {
    wchar_t c = name[i];
    if (!(iswalnum(c) || c == L'.' || c == L'-' || c == L'_' || c == L':')) return false;
  }
  unsigned long number = 514;
  if (!portText.empty()) {
    if (portText.size() > 5 || portText.find_first_not_of(L"0123456789") != std::wstring::npos) return false;
    number = wcstoul(portText.c_str(), 0, 10);
    if (number < 1 || number > 65535) return false;
  }
  host->setString(name.c_str());
  *port = (unsigned short)number;
  return true;
}

int ServerConfig::getLogLevel()
{
  AutoLock lock(&m_objectCS);
  return m_logLevel;
}

void ServerConfig::setLogLevel(int logLevel)
{
  AutoLock lock(&m_objectCS);
  if (logLevel < 0) {
    m_logLevel = 0;
  } else if (logLevel > 10) {
    m_logLevel = 10;
  } else {
    m_logLevel = logLevel;
  }
}

bool ServerConfig::isAlwaysShared()
{
  AutoLock lock(&m_objectCS);
  return m_alwaysShared;
}

bool ServerConfig::isNeverShared()
{
  AutoLock lock(&m_objectCS);
  return m_neverShared;
}

bool ServerConfig::isDisconnectingExistingClients()
{
  AutoLock lock(&m_objectCS);
  return m_disconnectClients;
}

void ServerConfig::setAlwaysShared(bool enabled)
{
  AutoLock lock(&m_objectCS);
  m_alwaysShared = enabled;
}

void ServerConfig::setNeverShared(bool enabled)
{
  AutoLock lock(&m_objectCS);
  m_neverShared = enabled;
}

void ServerConfig::disconnectExistingClients(bool disconnectExisting)
{
  AutoLock lock(&m_objectCS);
  m_disconnectClients = disconnectExisting;
}

void ServerConfig::setPollingInterval(unsigned int interval)
{
  AutoLock lock(&m_objectCS);
  if (interval < MINIMAL_POLLING_INTERVAL) {
    m_pollingInterval = MINIMAL_POLLING_INTERVAL;
  } else {
    m_pollingInterval = interval;
  }
}

unsigned int ServerConfig::getPollingInterval()
{
  AutoLock lock(&m_objectCS);
  return m_pollingInterval;
}

void ServerConfig::blockRemoteInput(bool blockEnabled)
{
  AutoLock lock(&m_objectCS);
  m_blockRemoteInput = blockEnabled;
}

bool ServerConfig::isBlockingRemoteInput()
{
  AutoLock lock(&m_objectCS);
  return m_blockRemoteInput;
}

void ServerConfig::setLocalInputPriority(bool localPriority)
{
  AutoLock lock(&m_objectCS);
  m_localInputPriority = localPriority;
}

bool ServerConfig::isLocalInputPriorityEnabled()
{
  AutoLock lock(&m_objectCS);
  return m_localInputPriority;
}

unsigned int ServerConfig::getLocalInputPriorityTimeout()
{
  AutoLock lock(&m_objectCS);
  return m_localInputPriorityTimeout;
}

void ServerConfig::setLocalInputPriorityTimeout(unsigned int value)
{
  AutoLock lock(&m_objectCS);
  if (value < MINIMAL_LOCAL_INPUT_PRIORITY_TIMEOUT) {
    m_localInputPriorityTimeout = MINIMAL_LOCAL_INPUT_PRIORITY_TIMEOUT;
  } else {
    m_localInputPriorityTimeout = value;
  }
}

void ServerConfig::blockLocalInput(bool enabled)
{
  AutoLock lock(&m_objectCS);
  m_blockLocalInput = enabled;
}

bool ServerConfig::isBlockingLocalInput()
{
  AutoLock lock(&m_objectCS);
  return m_blockLocalInput;
}

unsigned int ServerConfig::getQueryTimeout()
{
  AutoLock lock(&m_objectCS);
  return m_queryTimeout;
}

void ServerConfig::setQueryTimeout(unsigned int timeout)
{
  AutoLock lock(&m_objectCS);
  if (timeout < MINIMAL_QUERY_TIMEOUT) {
    m_queryTimeout = MINIMAL_QUERY_TIMEOUT;
  } else {
    m_queryTimeout = timeout;
  }
}

bool ServerConfig::isDefaultActionAccept()
{
  AutoLock lock(&m_objectCS);
  return m_defaultActionAccept;
}

void ServerConfig::setDefaultActionToAccept(bool accept)
{
  AutoLock lock(&m_objectCS);
  m_defaultActionAccept = accept;
}

PortMappingContainer *ServerConfig::getPortMappingContainer()
{
  return &m_portMappings;
}

//
// Ip access control config
//

IpAccessControl *ServerConfig::getAccessControl()
{
  return &m_accessControlContainer;
}

void ServerConfig::allowLoopbackConnections(bool allow)
{
  AutoLock lock(&m_objectCS);
  m_allowLoopbackConnections = allow;
}

bool ServerConfig::isLoopbackConnectionsAllowed()
{
  AutoLock l(&m_objectCS);

  return m_allowLoopbackConnections;
}

int ServerConfig::getIdleTimeout()
{
  AutoLock lock(&m_objectCS);
  return m_idleTimeout;
}

void ServerConfig::setIdleTimeout(int timeout)
{
  AutoLock lock(&m_objectCS);
  m_idleTimeout = timeout;
}

void ServerConfig::saveLogToAllUsersPath(bool enabled)
{
  AutoLock lock(&m_objectCS);

  m_saveLogToAllUsersPath = enabled;
}

bool ServerConfig::isSaveLogToAllUsersPathFlagEnabled()
{
  AutoLock l(&m_objectCS);

  return m_saveLogToAllUsersPath;
}

void ServerConfig::setGrabTransparentWindowsFlag(bool grab)
{
  AutoLock lock(&m_objectCS);
  m_grabTransparentWindows = grab;
}

bool ServerConfig::getGrabTransparentWindowsFlag()
{
  AutoLock lock(&m_objectCS);
  return m_grabTransparentWindows;
}
