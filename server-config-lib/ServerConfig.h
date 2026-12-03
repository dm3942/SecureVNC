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

#ifndef _SERVER_CONFIG_H_
#define _SERVER_CONFIG_H_

#include "util/StringVector.h"
#include "util/Exception.h"
#include "PortMappingContainer.h"
#include "IpAccessControl.h"
#include "thread/AutoLock.h"
#include "thread/LocalMutex.h"
#include "IpAccessRule.h"
#include "io-lib/DataInputStream.h"
#include "io-lib/DataOutputStream.h"
#include "io-lib/IOException.h"
#include "region/RectSerializer.h"
#include "util/PasswordRecord.h"

#include <shlobj.h>

class ServerConfig : public Lockable
{
public:
  static const unsigned int MINIMAL_POLLING_INTERVAL = 30;
  // Local groups the server installer creates: full control and view-only.
  static const TCHAR DEFAULT_FULL_ACCESS_GROUP[];
  static const TCHAR DEFAULT_VIEW_ONLY_GROUP[];
  static const unsigned int MINIMAL_LOCAL_INPUT_PRIORITY_TIMEOUT = 1;
  static const unsigned int MINIMAL_QUERY_TIMEOUT = 1;

  // Passwords are kept as PasswordRecord blobs (salted hash of up to
  // PasswordRecord::MAX_PASSWORD_LENGTH characters).
  static const size_t PASSWORD_RECORD_SIZE = PasswordRecord::SIZE;
  static const size_t MAX_PASSWORD_LENGTH = PasswordRecord::MAX_PASSWORD_LENGTH;

  //
  // Enum defines server action when last client disconnects
  // from the SecureVNC server.
  //

  enum DisconnectAction {
    DA_DO_NOTHING = 0,
    DA_LOCK_WORKSTATION = 1,
    DA_LOGOUT_WORKSTATION = 2
  };

public:
  ServerConfig();
  virtual ~ServerConfig();

  /**
   * Serializes server config to output stream as byte stream.
   * Thread-safe method.
   * @throws Exception on io error.
   * @fixme stub.
   */
  // withPasswords false: the password records are replaced by a "withheld"
  // marker (the control pipe never sends them). deserialize() keeps the
  // records it has for withheld ones, and serialize() sends the marker back
  // for records it only knows as withheld, so a round trip through the
  // control interface keeps the stored passwords.
  void serialize(DataOutputStream *output, bool withPasswords = true) throw(Exception);

  /**
   * Deserializes server config from input stream.
   * Thread-safe method.
   * @throws Exception on io error.
   * @fixme stub.
   */
  void deserialize(DataInputStream *input) throw(Exception);

  //
  // Inherited from Lockable abstract class.
  //

  virtual void lock() {
    m_objectCS.lock();
  }

  virtual void unlock() {
    m_objectCS.unlock();
  }

  //
  // Display (or port numbers) group.
  //

  bool isControlAuthEnabled();
  void useControlAuth(bool useAuth);

  bool getControlAuthAlwaysChecking();
  void setControlAuthAlwaysChecking(bool value);

  void setRfbPort(int port);
  int getRfbPort();

  void setHttpPort(int port);
  int getHttpPort();

  //
  // Other server options access methods
  //

  void enableFileTransfers(bool enabled);
  bool isFileTransfersEnabled();

  // Audio of the shown session for viewers that turn it on (off by default).
  void enableAudio(bool enabled);
  bool isAudioEnabled();

  // Which Windows session the service shows: SessionSelector::Mode values
  // (0 active session, 1 follow the active session, 2 console only, 3 the
  // session of the user who logs on, like Remote Desktop Connection).
  void setSessionMode(int mode);
  int getSessionMode();

  // Viewers may not switch Windows sessions at all (off by default).
  void setSessionSwitchingDisabled(bool disabled);
  bool isSessionSwitchingDisabled();
  // Only members of this group may switch sessions (empty: anyone with
  // full control).
  void setSessionSwitchingGroup(const TCHAR *group);
  void getSessionSwitchingGroup(StringStorage *group);

  void enableRemovingDesktopWallpaper(bool enabled);
  bool isRemovingDesktopWallpaperEnabled();

  void setDisconnectAction(DisconnectAction action);
  DisconnectAction getDisconnectAction();

  bool getD3DIsAllowed();
  void setD3DAllowing(bool value);

  bool getMirrorIsAllowed();
  void setMirrorAllowing(bool value);

  //
  // Incoming connections options group
  //

  bool isAcceptingRfbConnections();
  void acceptRfbConnections(bool accept);

  void getPrimaryPassword(UINT8 (&record)[PASSWORD_RECORD_SIZE]);
  void setPrimaryPassword(const UINT8 (&record)[PASSWORD_RECORD_SIZE]);

  void getReadOnlyPassword(UINT8 (&record)[PASSWORD_RECORD_SIZE]);
  void setReadOnlyPassword(const UINT8 (&record)[PASSWORD_RECORD_SIZE]);

  void getControlPassword(UINT8 (&record)[PASSWORD_RECORD_SIZE]);
  void setControlPassword(const UINT8 (&record)[PASSWORD_RECORD_SIZE]);

  bool hasPrimaryPassword();
  bool hasReadOnlyPassword();
  bool hasControlPassword();

  void deletePrimaryPassword();
  void deleteReadOnlyPassword();
  void deleteControlPassword();

  //
  // Configurator from Administration tab
  //

  bool isUsingAuthentication();

  void useAuthentication(bool enabled);

  //
  // Windows (SSPI) authentication of viewers.
  //

  bool isUsingWindowsAuthentication();
  void useWindowsAuthentication(bool enabled);

  // Account or group names (e.g. "DOMAIN\VNC Admins") whose members get
  // full control or view-only access. An empty full-access name means the
  // local Administrators group; an empty view-only name grants nobody.
  void getWindowsAuthFullAccessGroup(StringStorage *name);
  void setWindowsAuthFullAccessGroup(const TCHAR *name);
  void getWindowsAuthViewOnlyGroup(StringStorage *name);

  // All viewers are view-only, whatever they ask for or log on with.
  bool isViewOnlyForced();
  void forceViewOnly(bool forced);

  // Viewers may share their session as a view-only web link (no logon)
  // that works until the session ends.
  bool isSessionSharingAllowed();
  void allowSessionSharing(bool allowed);

  // Web access also accepts TLS 1.2 from browsers that lack TLS 1.3 (off by
  // default: TLS 1.3 only). The administrator accepts the risks of the older
  // protocol when turning it on.
  bool isWebTls12Allowed();
  void allowWebTls12(bool allowed);

  // Web Access accepts Windows accounts only, not the shared VNC password
  // (on by default): every web logon then names the person who logged on.
  bool isWebWindowsAccountsOnly();
  void setWebWindowsAccountsOnly(bool only);

  // Web Access also asks for a code from an authenticator app (TOTP, off by
  // default). Accounts are set up with WebTotp; when this is on, an account
  // without an authenticator cannot log on to Web Access.
  bool isWebTotpRequired();
  void requireWebTotp(bool required);

  // "Share session" links. Each link is single-use: the first browser that
  // opens it watches, and it then stops working; a session can hand out
  // several links, one per person. A link that nobody has used expires
  // after ShareLinkExpiryMinutes (0 = when the session ends); with
  // ShareLinkEndsWithSession (default) links and their viewers end when the
  // shared session ends. At most ShareMaxViewers browsers watch one session
  // through links at a time (default 1).
  bool isShareLinkEndingWithSession();
  void setShareLinkEndsWithSession(bool ends);
  UINT32 getShareLinkExpiryMinutes();
  void setShareLinkExpiryMinutes(UINT32 minutes);
  UINT32 getShareMaxViewers();
  void setShareMaxViewers(UINT32 viewers);

  // How often connected viewers' Windows accounts are checked again against
  // the access groups (hours; 0 = only at logon; default 4). Removed,
  // disabled or deleted accounts are disconnected; accounts moved to the
  // view-only group become view-only.
  UINT32 getGroupMembershipCheckHours();
  void setGroupMembershipCheckHours(UINT32 hours);

  static const UINT32 DEFAULT_SHARE_LINK_EXPIRY_MINUTES = 10;
  static const UINT32 MAX_SHARE_VIEWERS = 20;
  static const UINT32 DEFAULT_GROUP_CHECK_HOURS = 4;

  // Share Proxy (outbound connection to SecureVNC Share Proxy servers). Off by
  // default. Link and status are reported by the connector at run time and
  // are not saved.
  struct ShareProxySettings {
    ShareProxySettings();
    bool enabled;
    // "host:port=SHA256;host2:port=SHA256": every proxy the server keeps a
    // channel to, each with the pinned SHA-256 thumbprint of its certificate.
    StringStorage hosts;
    bool multiControl;            // several proxied viewers may control at once
    UINT32 controlRequestSec;     // control passes after this long unanswered
    UINT32 maxSessions;           // proxied viewers, across all proxies
    UINT32 maxFileMB;             // single-file transfer limit
    UINT32 shareUrlGraceMin;      // share session URL grace after idle
    StringStorage allowedExtensions;  // ".7z .zip ...", all file transfers
    UINT32 maxSizeGB;             // FileTransfers folder size limit
    UINT32 retentionDays;         // FileTransfers age limit: 1, 7, 30, or 0 = size only
    bool allowRecordings;         // serve session recordings to the proxy's Recordings Viewer
    StringStorage recordingsGroup;  // local group allowed to view them ("" = Administrators)
    StringStorage link;           // run time: share link(s) from the proxy
    StringStorage status;         // run time: connection status
  };
  void getShareProxySettings(ShareProxySettings *settings);
  void setShareProxySettings(const ShareProxySettings *settings);
  void setShareProxyRuntime(const TCHAR *link, const TCHAR *status);

  // Session recording: screenshots of viewer sessions (see SessionRecorder).
  // An empty path means %ProgramData%\vncrecordings. A size or age of 0
  // means no limit.
  bool isRecordingEnabled();
  void enableRecording(bool enabled);
  void getRecordingPath(StringStorage *path);
  void setRecordingPath(const TCHAR *path);
  UINT32 getRecordingMaxSizeGB();
  void setRecordingMaxSizeGB(UINT32 gigabytes);
  UINT32 getRecordingRetentionDays();
  void setRecordingRetentionDays(UINT32 days);

  // Ctrl+Alt+Del from viewers is not passed on.
  bool isCtrlAltDelBlocked();
  void blockCtrlAltDel(bool blocked);

  // No clipboard text is exchanged with viewers in either direction.
  bool isClipboardDisabled();
  void disableClipboard(bool disabled);
  void setWindowsAuthViewOnlyGroup(const TCHAR *name);

  bool isOnlyLoopbackConnectionsAllowed();

  void acceptOnlyLoopbackConnections(bool enabled);

  bool isAcceptingHttpConnections();

  void acceptHttpConnections(bool accept);

  // Certificate for web access (HTTPS): the SHA-1 thumbprint of a
  // certificate in the Personal store of the computer (service) or of the
  // user (application). Empty means the computer's self-signed SecureVNC
  // certificate.
  void getWebCertificateThumbprint(StringStorage *thumbprint);
  void setWebCertificateThumbprint(const TCHAR *thumbprint);

  // Syslog server for the server log ("host", "host:port" or "[v6]:port";
  // UDP, port 514 by default). Empty: off.
  void getSyslogServer(StringStorage *server);
  void setSyslogServer(const TCHAR *server);
  // Splits a syslog server value; false if it is not valid.
  static bool parseSyslogServer(const TCHAR *value, StringStorage *host, unsigned short *port);

  // Errors, warnings and normal messages (logons, sessions): the level used
  // while no LogLevel is set. 0 turns the text log off.
  static const int DEFAULT_LOG_LEVEL = 3;

  int getLogLevel();

  void setLogLevel(int logLevel);

  //
  // Sharing configuration
  //

  bool isAlwaysShared();

  bool isNeverShared();

  bool isDisconnectingExistingClients();

  void setAlwaysShared(bool enabled);

  void setNeverShared(bool enabled);

  void disconnectExistingClients(bool disconnectExisting);

  void setPollingInterval(unsigned int interval);

  unsigned int getPollingInterval();

  //
  // Input handling config
  //

  void blockRemoteInput(bool blockEnabled);

  bool isBlockingRemoteInput();

  void setLocalInputPriority(bool localPriority);

  bool isLocalInputPriorityEnabled();

  unsigned int getLocalInputPriorityTimeout();

  void setLocalInputPriorityTimeout(unsigned int value);

  void blockLocalInput(bool enabled);

  bool isBlockingLocalInput();

  //
  // Query config
  //

  unsigned int getQueryTimeout();

  void setQueryTimeout(unsigned int timeout);

  bool isDefaultActionAccept();
  void setDefaultActionToAccept(bool accept);

  //
  // Port mapping config
  //

  // Remark: not-thread safe method, use lock / unlock methods of this class
  // to lock and unlock server configuration.
  PortMappingContainer *getPortMappingContainer();

  //
  // Ip access control config
  //

  // Remark: not-thread safe method, use lock / unlock methods of this class
  // to lock and unlock server configuration.
  IpAccessControl *getAccessControl();

  IpAccessRule::ActionType getActionByAddress(unsigned long ip);

  void allowLoopbackConnections(bool allow);

  bool isLoopbackConnectionsAllowed();

  //
  // Other
  //

int  getIdleTimeout();
  void setIdleTimeout(int timeout);

  void saveLogToAllUsersPath(bool enabled);
  bool isSaveLogToAllUsersPathFlagEnabled();

  void setGrabTransparentWindowsFlag(bool grab);
  bool getGrabTransparentWindowsFlag();

  bool getShowTrayIconFlag();
  void setShowTrayIconFlag(bool val);

  bool getConnectToRdpFlag();
  void setConnectToRdpFlag(bool val);

  void getLogFileDir(StringStorage *logFileDir);
  void setLogFileDir(const TCHAR *logFileDir);

protected:

  //
  // Server port numbers
  //

  int m_rfbPort;
  int m_httpPort;

  //
  // Other server options members group
  //

  bool m_enableFileTransfers;
  bool m_audioEnabled;
  int m_sessionMode;
  bool m_sessionSwitchingDisabled;
  StringStorage m_sessionSwitchingGroup;
  bool m_removeWallpaper;
  bool m_D3DAllowed;
  bool m_mirrorDriverAllowed;
  //
  // Server action when last client disconnects from server
  //

  DisconnectAction m_disconnectAction;

  //
  // Incoming connections options group
  //

  bool m_acceptRfbConnections;
  bool m_acceptHttpConnections;

  // Default primary password: a random one of 48 characters, made per
  // instance and saved with the settings, so no two servers share it and
  // nobody knows it until an administrator sets their own.
  UINT8 m_primaryPassword[PASSWORD_RECORD_SIZE];
  UINT8 m_readonlyPassword[PASSWORD_RECORD_SIZE];
  UINT8 m_controlPassword[PASSWORD_RECORD_SIZE];

  //
  // Configurator from Administration tab
  //

  bool m_useAuthentication;
  bool m_useWindowsAuthentication;
  StringStorage m_windowsAuthFullAccessGroup;
  StringStorage m_windowsAuthViewOnlyGroup;
  bool m_forceViewOnly;
  bool m_blockCtrlAltDel;
  bool m_noClipboard;
  bool m_allowSessionSharing;
  bool m_webAllowTls12;
  bool m_webWindowsAccountsOnly;
  bool m_webRequireTotp;
  bool m_shareLinkEndsWithSession;
  UINT32 m_shareLinkExpiryMinutes;
  UINT32 m_shareMaxViewers;
  UINT32 m_groupMembershipCheckHours;
  ShareProxySettings m_shareProxy;
  bool m_recordingEnabled;
  StringStorage m_recordingPath;
  UINT32 m_recordingMaxSizeGB;
  UINT32 m_recordingRetentionDays;
  bool m_onlyLoopbackConnections;
  StringStorage m_webCertificateThumbprint;
  int m_logLevel;
  StringStorage m_syslogServer;
  bool m_useControlAuth;
  bool m_controlAuthAlwaysChecking;

  //
  // Sharing configuration
  //

  bool m_alwaysShared;
  bool m_neverShared;
  bool m_disconnectClients;

  //
  // Polling configuration
  //

  unsigned int m_pollingInterval;

  //
  // When flag is set server always blocks remote input.
  //

  bool m_blockRemoteInput;
  //
  // When flag is set server always blocks local input.
  //

  bool m_blockLocalInput;

  //
  // When flag is set server blocks remote input
  // on local input activity.
  //

  bool m_localInputPriority;

  //
  // Local input invactivity timeout during that
  // we still blocking remote input(when m_localInputPriority
  // is enabled).
  //

  unsigned int m_localInputPriorityTimeout;

  bool m_defaultActionAccept;

  //
  // Timeout for Query IpAccessControl record
  //

  unsigned int m_queryTimeout;

  //
  // Port mapping config
  //

  PortMappingContainer m_portMappings;

  //
  // Ip access control config
  //

  IpAccessControl m_accessControlContainer;
  bool m_allowLoopbackConnections;

  //
  // Other
  //

bool m_grabTransparentWindows;

  // Socket timeout to disconnect inactive clients, in seconds
  int m_idleTimeout;

  // Flag that determiates where log file directory will be.
  bool m_saveLogToAllUsersPath;
  // Run control interface with SecureVNC server or not.
  bool m_showTrayIcon;
  // Connect to existing RDP session or drop it.
  bool m_connectToRdp;

  StringStorage m_logFilePath;
private:

  //
  // Helper methods
  //

  bool m_hasPrimaryPassword;
  // The stored record is the empty password, or one of 8 characters or
  // less from an older version: treated as no password.
  bool m_primaryPasswordEmpty;
  bool m_readOnlyPasswordEmpty;
  // The record was received as withheld (see serialize()).
  bool m_primaryPasswordWithheld;
  bool m_readOnlyPasswordWithheld;
  bool m_controlPasswordWithheld;
  bool m_hasReadOnlyPassword;
  bool m_hasControlPassword;

  //
  // Critical section
  //

  LocalMutex m_objectCS;
};

#endif
