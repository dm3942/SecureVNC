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

#include "win-system/Environment.h"
#include "wsconfig-lib/TvnLogFilename.h"
#include "config-lib/RegistrySettingsManager.h"
#include "config-lib/IniFileSettingsManager.h"

#include "win-system/Registry.h"
#include "win-system/RegistryKey.h"
#include "win-system/DataReset.h"

#include "Configurator.h"
#include "tvnserver-app/NamingDefs.h"

Configurator *Configurator::s_instance = NULL;
LocalMutex Configurator::m_instanceMutex;

// Reads a password stored either as a PasswordRecord or as the 8-byte
// DES-obfuscated value of older versions (converted on the fly).
// Saved with the settings; see loadServerConfig().
static const UINT ACCESS_GROUPS_VERSION = 2;

static bool loadPasswordRecord(SettingsManager *sm, const TCHAR *name,
                               UINT8 (&record)[ServerConfig::PASSWORD_RECORD_SIZE])
{
  UINT8 buffer[ServerConfig::PASSWORD_RECORD_SIZE] = {0};
  size_t size = sizeof(buffer);
  if (!sm->getBinaryData(name, buffer, &size)) {
    return false;
  }
  if (size == PasswordRecord::CLASSIC_PASSWORD_LENGTH) {
    PasswordRecord::fromLegacy(buffer, record);
    return true;
  }
  if (size == sizeof(buffer) && PasswordRecord::isValid(buffer)) {
    memcpy(record, buffer, sizeof(buffer));
    return true;
  }
  return false;
}

Configurator::Configurator(bool isConfiguringService)
: m_isConfiguringService(isConfiguringService), m_isConfigLoadedPartly(false),
  m_isFirstLoad(true), m_regSA(0)
{
  AutoLock al(&m_instanceMutex);
  if (s_instance != 0) {
    throw Exception(_T("Configurator instance already exists"));
  }
  s_instance = this;
  try {
    m_regSA = new RegistrySecurityAttributes();
  } catch (...) {
    // TODO: Place exception handler here.
  }
  //检测是否有INI配置文件
  GetModuleFileName(NULL, ConfigFile, MAX_PATH);
  size_t n = lstrlen(ConfigFile);
  lstrcpyn(&ConfigFile[n - 3], L"ini", 4);
  if (GetFileAttributes(ConfigFile) == INVALID_FILE_ATTRIBUTES) {
	  ConfigFile[0] = 0;
  }
}

Configurator::~Configurator()
{
  if (m_regSA != 0) delete m_regSA;
}

Configurator *Configurator::getInstance()
{
  AutoLock al(&m_instanceMutex);
  _ASSERT(s_instance != NULL);
  return s_instance;
}

void Configurator::setInstance(Configurator *conf)
{
  s_instance = conf;
}

void Configurator::notifyReload()
{
  AutoLock l(&m_listeners);

  for (size_t i = 0; i < m_listeners.size(); i++) {
    m_listeners.at(i)->onConfigReload(getServerConfig());
  }
}

bool Configurator::load()
{
  return load(m_isConfiguringService);
}

bool Configurator::save()
{
  return save(m_isConfiguringService);
}

bool Configurator::load(bool forService)
{
  bool isOk = false;

  HKEY rootKey = forService ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;

  SECURITY_ATTRIBUTES *sa = 0;
  if (forService && m_regSA != 0) {
    sa = m_regSA->getServiceSA();
  }

  // First start after the rename from TightVNC: take over its settings.
  DataReset::migrateLegacyKey(rootKey, RegistryPaths::SERVER_PATH,
                              RegistryPaths::LEGACY_SERVER_PATH, sa);

  RegistrySettingsManager sm(rootKey, RegistryPaths::SERVER_PATH, sa);
  isOk = load(&sm);

  if (ConfigFile[0] > 0) {
	  IniFileSettingsManager sm(ConfigFile, L"server");
	  isOk = load(&sm);
  }

  //IniFileSettingsManager sm(L".\\tvnserver.ini",L"server");
  //RegistrySettingsManager sm(rootKey, RegistryPaths::SERVER_PATH, sa);
  
  notifyReload();

  return isOk;
}

bool Configurator::save(bool forService)
{
  bool isOk = false;

  HKEY rootKey = forService ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;

  SECURITY_ATTRIBUTES *sa = 0;
  if (forService && m_regSA != 0) {
    sa = m_regSA->getServiceSA();
  }
  if (ConfigFile[0] > 0) {
	  IniFileSettingsManager sm(ConfigFile, L"server");
	  isOk = save(&sm);
  }
  else {
	  RegistrySettingsManager sm(rootKey, RegistryPaths::SERVER_PATH, sa);
	  isOk = save(&sm);
  }

  return isOk;
}

bool Configurator::save(SettingsManager *sm)
{
  bool saveResult = true;
  if (!savePortMappingContainer(sm)) {
    saveResult = false;
  }
  if (!saveQueryConfig(sm)) {
    saveResult = false;
  }
  if (!saveInputHandlingConfig(sm)) {
    saveResult = false;
  }
  if (!saveIpAccessControlContainer(sm)) {
    saveResult = false;
  }
  if (!saveServerConfig(sm)) {
    saveResult = false;
  }
  return saveResult;
}

bool Configurator::load(SettingsManager *sm)
{
  bool loadResult = true;

  {
    AutoLock l(&m_serverConfig);

    if (!loadPortMappingContainer(sm, m_serverConfig.getPortMappingContainer())) {
      loadResult = false;
    }
  }

  if (!loadQueryConfig(sm, &m_serverConfig)) {
    loadResult = false;
  }
  if (!loadInputHandlingConfig(sm, &m_serverConfig)) {
    loadResult = false;
  }

  {
    AutoLock l(&m_serverConfig);

    if (!loadIpAccessControlContainer(sm, m_serverConfig.getAccessControl())) {
      loadResult = false;
    }
  }

  if (!loadServerConfig(sm, &m_serverConfig)) {
    loadResult = false;
  }

  m_isFirstLoad = false;

  return loadResult;
}

bool Configurator::savePortMappingContainer(SettingsManager *sm)
{
  bool saveResult = true;

  //
  // Get port mappings from server config
  //

  AutoLock l(&m_serverConfig);

  PortMappingContainer *portMappings = m_serverConfig.getPortMappingContainer();

  size_t count = portMappings->count();
  StringStorage portMappingsString;
  StringStorage portMappingString;

  //
  // Create string to serialize
  //

  portMappingsString.setString(_T(""));
  for (size_t i = 0; i < count; i++) {
    const PortMapping *portMapping = portMappings->at(i);
    portMapping->toString(&portMappingString);
    portMappingsString.appendString(portMappingString.getString());
    if (i != count - 1) {
      portMappingsString.appendString(_T(","));
    }
  }

  //
  // Save port mappings
  //

  if (!sm->setString(_T("ExtraPorts"), portMappingsString.getString())) {
    saveResult = false;
  }
  return saveResult;
}

bool Configurator::loadPortMappingContainer(SettingsManager *sm,
                                            PortMappingContainer *portMapping)
{
  bool wasError = false;

  portMapping->removeAll();

  StringStorage extraPorts;

  if (!sm->getString(_T("ExtraPorts"), &extraPorts)) {
    return false;
  }

  size_t count = 0;

  extraPorts.split(_T(","), NULL, &count);
  if (count != 0) {
    std::vector<StringStorage> chunks(count);
    extraPorts.split(_T(","), &chunks.front(), &count);

    PortMapping mapping;

    for (size_t i = 0; i < count; i++) {
      if (PortMapping::parse(chunks[i].getString(), &mapping)) {
        portMapping->pushBack(mapping);
      } else {
        wasError = true;
      }
    }
  }

  return !wasError;
}

bool Configurator::saveQueryConfig(SettingsManager *sm)
{
  bool saveResult = true;
  if (!sm->setUINT(_T("QueryTimeout"), m_serverConfig.getQueryTimeout())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("QueryAcceptOnTimeout"), m_serverConfig.isDefaultActionAccept())) {
    saveResult = false;
  }
  return saveResult;
}

bool Configurator::loadQueryConfig(SettingsManager *sm, ServerConfig *config)
{
  bool loadResult = true;
  unsigned int uintValue;
  bool boolValue;
  if (!sm->getUINT(_T("QueryTimeout"), &uintValue)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setQueryTimeout(uintValue);
  }
  if (!sm->getBoolean(_T("QueryAcceptOnTimeout"), &boolValue)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setDefaultActionToAccept(boolValue);
  }
  return loadResult;
}

bool Configurator::saveInputHandlingConfig(SettingsManager *sm)
{
  bool saveResult = true;
  if (!sm->setUINT(_T("LocalInputPriorityTimeout"), m_serverConfig.getLocalInputPriorityTimeout())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("LocalInputPriority"), m_serverConfig.isLocalInputPriorityEnabled())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("BlockRemoteInput"), m_serverConfig.isBlockingRemoteInput())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("BlockLocalInput"), m_serverConfig.isBlockingLocalInput())) {
    saveResult = false;
  }
  return saveResult;
}

bool Configurator::loadInputHandlingConfig(SettingsManager *sm, ServerConfig *config)
{
  bool loadResult = true;

  //
  // Temporary variables
  //

  bool boolVal = false;
  UINT uintVal = 0;

  if (!sm->getUINT(_T("LocalInputPriorityTimeout"), &uintVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    config->setLocalInputPriorityTimeout(uintVal);
  }
  if (!sm->getBoolean(_T("LocalInputPriority"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    config->setLocalInputPriority(boolVal);
  }
  if (!sm->getBoolean(_T("BlockRemoteInput"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    config->blockRemoteInput(boolVal);
  }
  if (!sm->getBoolean(_T("BlockLocalInput"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    config->blockLocalInput(boolVal);
  }

  return loadResult;
}

bool Configurator::saveIpAccessControlContainer(SettingsManager *storage)
{
  AutoLock l(&m_serverConfig);

  // Get rules container
  IpAccessControl *rules = m_serverConfig.getAccessControl();
  // Remember rules count
  size_t rulesCount = rules->size();
  // 1 rule can contain 34 character max
  size_t maxStringBufferLength = 34 * 2 * rulesCount;
  // Buffer that we need to write to storage
  StringStorage buffer(_T(""));
  // Variable to save temporary result from toString method
  StringStorage ruleString;

  // Generate rules string
  for (size_t i = 0; i < rulesCount; i++) {
    IpAccessRule *rule = rules->at(i);
    // Get rule as string
    rule->toString(&ruleString);
    // Add it to result buffer
    buffer.appendString(ruleString.getString());
    // Add delimiter if we need it
    if (i != rulesCount - 1)
      buffer.appendString(_T(","));
  }
  if (!storage->setString(_T("IpAccessControl"), buffer.getString())) {
    return false;
  }
  return true;
}

bool
Configurator::loadIpAccessControlContainer(SettingsManager *sm, IpAccessControl *rules)
{
  bool wasError = false;
  rules->clear();

  StringStorage storage;
  if (!sm->getString(_T("IpAccessControl"), &storage)) {
    return false;
  } else {
    size_t maxBufSize = storage.getLength() + 1;
    std::vector<TCHAR> ipacStringBuffer(maxBufSize + 1);
    _tcscpy_s(&ipacStringBuffer.front(), maxBufSize, storage.getString());
    TCHAR *pch = _tcstok(&ipacStringBuffer[0], _T(","));
    while (pch != NULL) {
      if (IpAccessRule::parse(pch, NULL)) {
        IpAccessRule *rule = new IpAccessRule();
        IpAccessRule::parse(pch, rule);
        rules->push_back(rule);
      } else {
        wasError = true;
      }
      pch = _tcstok(NULL, _T(","));
    } // while
  } // else
  return !wasError;
}

bool Configurator::saveServerConfig(SettingsManager *sm)
{
  bool saveResult = true;
  if (!sm->setUINT(_T("RfbPort"), m_serverConfig.getRfbPort())) {
    saveResult = false;
  }
  if (!sm->setUINT(_T("HttpPort"), m_serverConfig.getHttpPort())) {
    saveResult = false;
  }
  if (!sm->setUINT(_T("DisconnectAction"), (UINT)m_serverConfig.getDisconnectAction())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("AcceptRfbConnections"), m_serverConfig.isAcceptingRfbConnections())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("UseVncAuthentication"), m_serverConfig.isUsingAuthentication())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("UseWindowsAuthentication"), m_serverConfig.isUsingWindowsAuthentication())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("ForceViewOnly"), m_serverConfig.isViewOnlyForced())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("BlockCtrlAltDel"), m_serverConfig.isCtrlAltDelBlocked())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("NoClipboard"), m_serverConfig.isClipboardDisabled())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("AllowSessionSharing"), m_serverConfig.isSessionSharingAllowed())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("WebAccessAllowTls12"), m_serverConfig.isWebTls12Allowed())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("WebAccessRequireTotp"), m_serverConfig.isWebTotpRequired())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("WebAccessWindowsAccountsOnly"), m_serverConfig.isWebWindowsAccountsOnly()) ||
      !sm->setBoolean(_T("ShareLinkEndsWithSession"), m_serverConfig.isShareLinkEndingWithSession()) ||
      !sm->setUINT(_T("ShareLinkExpiryMinutes"), m_serverConfig.getShareLinkExpiryMinutes()) ||
      !sm->setUINT(_T("ShareMaxViewers"), m_serverConfig.getShareMaxViewers()) ||
      !sm->setUINT(_T("GroupMembershipCheckHours"), m_serverConfig.getGroupMembershipCheckHours())) {
    saveResult = false;
  }
  {
    ServerConfig::ShareProxySettings sp;
    m_serverConfig.getShareProxySettings(&sp);
    if (!sm->setBoolean(_T("ShareProxyEnabled"), sp.enabled) ||
        !sm->setString(_T("ShareProxyHosts"), sp.hosts.getString()) ||
        !sm->setBoolean(_T("ShareProxyMultiControl"), sp.multiControl) ||
        !sm->setUINT(_T("ShareProxyControlRequestSec"), sp.controlRequestSec) ||
        !sm->setUINT(_T("ShareProxyMaxSessions"), sp.maxSessions) ||
        !sm->setUINT(_T("ShareProxyMaxFileMB"), sp.maxFileMB) ||
        !sm->setUINT(_T("ShareSessionUrlGraceMin"), sp.shareUrlGraceMin) ||
        !sm->setString(_T("FileTransferAllowedExtensions"), sp.allowedExtensions.getString()) ||
        !sm->setUINT(_T("FileTransfersMaxSizeGB"), sp.maxSizeGB) ||
        !sm->setUINT(_T("FileTransfersRetentionDays"), sp.retentionDays) ||
        !sm->setBoolean(_T("ShareProxyAllowRecordings"), sp.allowRecordings) ||
        !sm->setString(_T("ShareProxyRecordingsGroup"), sp.recordingsGroup.getString())) {
      saveResult = false;
    }
  }
  if (!sm->setBoolean(_T("SessionRecording"), m_serverConfig.isRecordingEnabled())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("EnableAudio"), m_serverConfig.isAudioEnabled())) {
    saveResult = false;
  }
  if (!sm->setUINT(_T("SessionMode"), (UINT)m_serverConfig.getSessionMode())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("SessionSwitchingDisabled"),
                      m_serverConfig.isSessionSwitchingDisabled())) {
    saveResult = false;
  }
  StringStorage switchingGroup;
  m_serverConfig.getSessionSwitchingGroup(&switchingGroup);
  if (!sm->setString(_T("SessionSwitchingGroup"), switchingGroup.getString())) {
    saveResult = false;
  }
  StringStorage recordingPath;
  m_serverConfig.getRecordingPath(&recordingPath);
  if (!sm->setString(_T("RecordingPath"), recordingPath.getString())) {
    saveResult = false;
  }
  if (!sm->setUINT(_T("RecordingMaxSizeGB"), m_serverConfig.getRecordingMaxSizeGB())) {
    saveResult = false;
  }
  if (!sm->setUINT(_T("RecordingRetentionDays"), m_serverConfig.getRecordingRetentionDays())) {
    saveResult = false;
  }
  StringStorage winAuthGroup;
  m_serverConfig.getWindowsAuthFullAccessGroup(&winAuthGroup);
  if (!sm->setString(_T("WindowsAuthFullAccessGroup"), winAuthGroup.getString())) {
    saveResult = false;
  }
  m_serverConfig.getWindowsAuthViewOnlyGroup(&winAuthGroup);
  if (!sm->setString(_T("WindowsAuthViewOnlyGroup"), winAuthGroup.getString())) {
    saveResult = false;
  }
  if (!sm->setUINT(_T("AccessGroupsVersion"), ACCESS_GROUPS_VERSION)) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("UseControlAuthentication"), m_serverConfig.isControlAuthEnabled())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("RepeatControlAuthentication"), m_serverConfig.getControlAuthAlwaysChecking())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("LoopbackOnly"), m_serverConfig.isOnlyLoopbackConnectionsAllowed())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("AcceptHttpConnections"), m_serverConfig.isAcceptingHttpConnections())) {
    saveResult = false;
  }
  StringStorage syslogServer;
  m_serverConfig.getSyslogServer(&syslogServer);
  if (!sm->setString(_T("SyslogServer"), syslogServer.getString())) {
    saveResult = false;
  }
  if (!sm->setUINT(_T("LogLevel"), (UINT)m_serverConfig.getLogLevel())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("EnableFileTransfers"), m_serverConfig.isFileTransfersEnabled())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("RemoveWallpaper"), m_serverConfig.isRemovingDesktopWallpaperEnabled())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("UseD3D"), m_serverConfig.getD3DIsAllowed())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("UseMirrorDriver"), m_serverConfig.getMirrorIsAllowed())) {
    saveResult = false;
  }
  StringStorage webCertificate;
  m_serverConfig.getWebCertificateThumbprint(&webCertificate);
  if (!sm->setString(_T("WebCertificateThumbprint"), webCertificate.getString())) {
    saveResult = false;
  }
  if (m_serverConfig.hasPrimaryPassword()) {
    UINT8 password[ServerConfig::PASSWORD_RECORD_SIZE];

    m_serverConfig.getPrimaryPassword(password);

    if (!sm->setBinaryData(_T("Password"), password, sizeof(password))) {
      saveResult = false;
    }
  } else {
    sm->deleteKey(_T("Password"));
  }
  if (m_serverConfig.hasReadOnlyPassword()) {
    UINT8 password[ServerConfig::PASSWORD_RECORD_SIZE];

    m_serverConfig.getReadOnlyPassword(password);

    if (!sm->setBinaryData(_T("PasswordViewOnly"), password, sizeof(password))) {
      saveResult = false;
    }
  } else {
    sm->deleteKey(_T("PasswordViewOnly"));
  }
  if (m_serverConfig.hasControlPassword()) {
    UINT8 password[ServerConfig::PASSWORD_RECORD_SIZE];

    m_serverConfig.getControlPassword(password);

    if (!sm->setBinaryData(_T("ControlPassword"), password, sizeof(password))) {
      saveResult = false;
    }
  } else {
    sm->deleteKey(_T("ControlPassword"));
  }
  if (!sm->setBoolean(_T("AlwaysShared"), m_serverConfig.isAlwaysShared())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("NeverShared"), m_serverConfig.isNeverShared())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("DisconnectClients"), m_serverConfig.isDisconnectingExistingClients())) {
    saveResult = false;
  }
  if (!sm->setUINT(_T("PollingInterval"), m_serverConfig.getPollingInterval())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("AllowLoopback"), m_serverConfig.isLoopbackConnectionsAllowed())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("GrabTransparentWindows"), m_serverConfig.getGrabTransparentWindowsFlag())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("SaveLogToAllUsersPath"), m_serverConfig.isSaveLogToAllUsersPathFlagEnabled())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("RunControlInterface"), m_serverConfig.getShowTrayIconFlag())) {
    saveResult = false;
  }
  if (!sm->setBoolean(_T("ConnectToRdp"), m_serverConfig.getConnectToRdpFlag())) {
    saveResult = false;
  }
  if (!sm->setUINT(_T("IdleTimeout"), (UINT)m_serverConfig.getIdleTimeout())) {
    saveResult = false;
  }
  return saveResult;
}

bool Configurator::loadServerConfig(SettingsManager *sm, ServerConfig *config)
{
  bool loadResult = true;

  //
  // Temporary variables
  //

  bool boolVal;
  UINT uintVal;

  if (!sm->getUINT(_T("RfbPort"), &uintVal)) {
    loadResult = false;
  } else {
    m_serverConfig.setRfbPort(uintVal);
  }
  if (!sm->getUINT(_T("HttpPort"), &uintVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setHttpPort(uintVal);
  }
  if (!sm->getUINT(_T("DisconnectAction"), &uintVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setDisconnectAction((ServerConfig::DisconnectAction)uintVal);
  }
  if (!sm->getBoolean(_T("AcceptRfbConnections"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.acceptRfbConnections(boolVal);
  }
  if (!sm->getBoolean(_T("UseVncAuthentication"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.useAuthentication(boolVal);
  }
  // The Windows authentication values are newer than most installations,
  // so a missing value just keeps the default instead of failing the load.
  if (sm->getBoolean(_T("UseWindowsAuthentication"), &boolVal)) {
    m_serverConfig.useWindowsAuthentication(boolVal);
  }
  // Missing in settings saved by older versions: keep the defaults.
  if (sm->getBoolean(_T("ForceViewOnly"), &boolVal)) {
    m_serverConfig.forceViewOnly(boolVal);
  }
  if (sm->getBoolean(_T("BlockCtrlAltDel"), &boolVal)) {
    m_serverConfig.blockCtrlAltDel(boolVal);
  }
  if (sm->getBoolean(_T("NoClipboard"), &boolVal)) {
    m_serverConfig.disableClipboard(boolVal);
  }
  if (sm->getBoolean(_T("AllowSessionSharing"), &boolVal)) {
    m_serverConfig.allowSessionSharing(boolVal);
  }
  if (sm->getBoolean(_T("WebAccessAllowTls12"), &boolVal)) {
    m_serverConfig.allowWebTls12(boolVal);
  }
  if (sm->getBoolean(_T("WebAccessWindowsAccountsOnly"), &boolVal)) {
    m_serverConfig.setWebWindowsAccountsOnly(boolVal);
  }
  if (sm->getBoolean(_T("WebAccessRequireTotp"), &boolVal)) {
    m_serverConfig.requireWebTotp(boolVal);
  }
  if (sm->getBoolean(_T("ShareLinkEndsWithSession"), &boolVal)) {
    m_serverConfig.setShareLinkEndsWithSession(boolVal);
  }
  {
    UINT value;
    if (sm->getUINT(_T("ShareLinkExpiryMinutes"), &value)) {
      m_serverConfig.setShareLinkExpiryMinutes(value);
    }
    if (sm->getUINT(_T("ShareMaxViewers"), &value)) {
      m_serverConfig.setShareMaxViewers(value);
    }
    if (sm->getUINT(_T("GroupMembershipCheckHours"), &value)) {
      m_serverConfig.setGroupMembershipCheckHours(value);
    }
  }
  {
    ServerConfig::ShareProxySettings sp;
    m_serverConfig.getShareProxySettings(&sp);
    StringStorage text;
    UINT value;
    if (sm->getBoolean(_T("ShareProxyEnabled"), &boolVal)) sp.enabled = boolVal;
    if (sm->getString(_T("ShareProxyHosts"), &text)) sp.hosts = text;
    if (sm->getBoolean(_T("ShareProxyMultiControl"), &boolVal)) sp.multiControl = boolVal;
    if (sm->getUINT(_T("ShareProxyControlRequestSec"), &value)) sp.controlRequestSec = value < 5 ? 5 : value;
    if (sm->getUINT(_T("ShareProxyMaxSessions"), &value)) sp.maxSessions = value < 1 ? 1 : value;
    if (sm->getUINT(_T("ShareProxyMaxFileMB"), &value)) sp.maxFileMB = value;
    if (sm->getUINT(_T("ShareSessionUrlGraceMin"), &value)) sp.shareUrlGraceMin = value;
    if (sm->getString(_T("FileTransferAllowedExtensions"), &text)) sp.allowedExtensions = text;
    if (sm->getUINT(_T("FileTransfersMaxSizeGB"), &value)) {
      sp.maxSizeGB = value;
    } else if (sm->getUINT(_T("FileTransfersRetentionMB"), &value)) {
      // Before 1.2.2 the size was in MB: round up to whole GB (0 stays 0).
      sp.maxSizeGB = (value + 1023) / 1024;
    }
    if (sm->getUINT(_T("FileTransfersRetentionDays"), &value)) sp.retentionDays = value;
    if (sm->getBoolean(_T("ShareProxyAllowRecordings"), &boolVal)) sp.allowRecordings = boolVal;
    if (sm->getString(_T("ShareProxyRecordingsGroup"), &text)) sp.recordingsGroup = text;
    m_serverConfig.setShareProxySettings(&sp);
  }
  if (sm->getBoolean(_T("SessionRecording"), &boolVal)) {
    m_serverConfig.enableRecording(boolVal);
  }
  if (sm->getBoolean(_T("EnableAudio"), &boolVal)) {
    m_serverConfig.enableAudio(boolVal);
  }
  UINT sessionMode;
  if (sm->getUINT(_T("SessionMode"), &sessionMode)) {
    m_serverConfig.setSessionMode((int)sessionMode);
  }
  if (sm->getBoolean(_T("SessionSwitchingDisabled"), &boolVal)) {
    m_serverConfig.setSessionSwitchingDisabled(boolVal);
  }
  StringStorage switchingGroup;
  if (sm->getString(_T("SessionSwitchingGroup"), &switchingGroup)) {
    m_serverConfig.setSessionSwitchingGroup(switchingGroup.getString());
  }
  StringStorage recordingPath;
  if (sm->getString(_T("RecordingPath"), &recordingPath)) {
    m_serverConfig.setRecordingPath(recordingPath.getString());
  }
  UINT recordingValue;
  if (sm->getUINT(_T("RecordingMaxSizeGB"), &recordingValue)) {
    m_serverConfig.setRecordingMaxSizeGB(recordingValue);
  }
  if (sm->getUINT(_T("RecordingRetentionDays"), &recordingValue)) {
    m_serverConfig.setRecordingRetentionDays(recordingValue);
  }
  // Before 1.4 the groups defaulted to empty (local Administrators, and no
  // view-only group) and the service used Remote Desktop Users instead:
  // settings saved by those versions move to the SecureVNC groups once.
  UINT groupsVersion = 0;
  bool oldGroups = !sm->getUINT(_T("AccessGroupsVersion"), &groupsVersion) ||
                   groupsVersion < ACCESS_GROUPS_VERSION;
  StringStorage winAuthGroup;
  if (sm->getString(_T("WindowsAuthFullAccessGroup"), &winAuthGroup) &&
      !(oldGroups && winAuthGroup.isEmpty())) {
    m_serverConfig.setWindowsAuthFullAccessGroup(winAuthGroup.getString());
  }
  if (sm->getString(_T("WindowsAuthViewOnlyGroup"), &winAuthGroup) &&
      !(oldGroups && winAuthGroup.isEmpty())) {
    m_serverConfig.setWindowsAuthViewOnlyGroup(winAuthGroup.getString());
  }
  if (!sm->getBoolean(_T("UseControlAuthentication"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.useControlAuth(boolVal);
  }
  if (!sm->getBoolean(_T("RepeatControlAuthentication"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setControlAuthAlwaysChecking(boolVal);
  }
  if (!sm->getBoolean(_T("LoopbackOnly"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.acceptOnlyLoopbackConnections(boolVal);
  }
  if (!sm->getBoolean(_T("AcceptHttpConnections"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.acceptHttpConnections(boolVal);
  }
  StringStorage syslogServer;
  if (sm->getString(_T("SyslogServer"), &syslogServer)) {
    m_serverConfig.setSyslogServer(syslogServer.getString());
  }
  if (!sm->getUINT(_T("LogLevel"), &uintVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setLogLevel(uintVal);
  }
  if (!sm->getBoolean(_T("EnableFileTransfers"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.enableFileTransfers(boolVal);
  }
  if (!sm->getBoolean(_T("RemoveWallpaper"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.enableRemovingDesktopWallpaper(boolVal);
  }
  if (!sm->getBoolean(_T("UseD3D"), &boolVal)) {
    loadResult = false;
  }
  else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setD3DAllowing(boolVal);
  }
  if (!sm->getBoolean(_T("UseMirrorDriver"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setMirrorAllowing(boolVal);
  }
  // Missing in settings saved before web access used HTTPS: keep the
  // self-signed certificate.
  StringStorage webCertificate;
  if (sm->getString(_T("WebCertificateThumbprint"), &webCertificate)) {
    m_serverConfig.setWebCertificateThumbprint(webCertificate.getString());
  }

  UINT8 passwordRecord[ServerConfig::PASSWORD_RECORD_SIZE] = {0};

  if (!loadPasswordRecord(sm, _T("Password"), passwordRecord)) {
    loadResult = false;
    //m_serverConfig.deletePrimaryPassword();
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setPrimaryPassword(passwordRecord);
  }
  if (!loadPasswordRecord(sm, _T("PasswordViewOnly"), passwordRecord)) {
    loadResult = false;
    m_serverConfig.deleteReadOnlyPassword();
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setReadOnlyPassword(passwordRecord);
  }
  if (!loadPasswordRecord(sm, _T("ControlPassword"), passwordRecord)) {
    loadResult = false;
    m_serverConfig.deleteControlPassword();
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setControlPassword(passwordRecord);
  }
  SecureZeroMemory(passwordRecord, sizeof(passwordRecord));

  if (!sm->getBoolean(_T("AlwaysShared"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setAlwaysShared(boolVal);
  }
  if (!sm->getBoolean(_T("NeverShared"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setNeverShared(boolVal);
  }
  if (!sm->getBoolean(_T("DisconnectClients"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.disconnectExistingClients(boolVal);
  }
  if (!sm->getUINT(_T("PollingInterval"), &uintVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setPollingInterval(uintVal);
  }
  if (!sm->getBoolean(_T("AllowLoopback"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.allowLoopbackConnections(boolVal);
  }
  if (!sm->getUINT(_T("IdleTimeout"), &uintVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setIdleTimeout((int)uintVal);
  }
  if (!sm->getBoolean(_T("GrabTransparentWindows"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setGrabTransparentWindowsFlag(boolVal);
  }
  if (!sm->getBoolean(_T("SaveLogToAllUsersPath"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.saveLogToAllUsersPath(boolVal);
  }
  if (!sm->getBoolean(_T("RunControlInterface"), &boolVal)) {
    loadResult = false;
  } else {
    m_isConfigLoadedPartly = true;
    m_serverConfig.setShowTrayIconFlag(boolVal);
  }
  
    if (!sm->getBoolean(_T("ConnectToRdp"), &boolVal)) {
      loadResult = false;
    }
    else {
      m_isConfigLoadedPartly = true;
      m_serverConfig.setConnectToRdpFlag(boolVal);
    }

  updateLogDirPath();
  return loadResult;
}

void Configurator::updateLogDirPath()
{
  StringStorage pathToLogDirectory;
  TvnLogFilename::queryLogFileDirectory(m_isConfiguringService,
    m_serverConfig.isSaveLogToAllUsersPathFlagEnabled(),
    &pathToLogDirectory);
  m_serverConfig.setLogFileDir(pathToLogDirectory.getString());
}
