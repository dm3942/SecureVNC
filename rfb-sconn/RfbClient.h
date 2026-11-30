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

#ifndef __RFBCLIENT_H__
#define __RFBCLIENT_H__

#include <list>
#include "network/socket/SocketIPv4.h"
#include "io-lib/Channel.h"
#include "thread/LocalMutex.h"
#include "SessionRecorder.h"
#include "AudioSender.h"

class RfbInitializer;
#include "win-system/WindowsEvent.h"
#include "thread/Thread.h"
#include "network/RfbOutputGate.h"
#include "desktop/Desktop.h"
#include "fb-update-sender/UpdateSender.h"
#include "log-writer/LogWriter.h"

#include "RfbDispatcher.h"
#include "ClipboardExchange.h"
#include "ClientInputHandler.h"
#include "ClientTerminationListener.h"
#include "ClientInputEventListener.h"
#include "tvnserver-app/NewConnectionEvents.h"
#include "util/DemandTimer.h"

class ClientAuthListener;

// FIXME: Document it.
enum ClientState
{
  IN_NONAUTH,
  IN_AUTH,
  IN_NORMAL_PHASE,
  IN_PENDING_TO_REMOVE,
  IN_READY_TO_REMOVE
};

// A session brokered by a SecureVNC Share Proxy: the proxy has already
// checked the user's grant; these are the permissions it allows, which this
// server enforces as well (spec section 8, "Enforcement points").
struct ProxySessionPolicy
{
  ProxySessionPolicy() : fileTransfer(false), clipboardToServer(false), clipboardToClient(false),
    sessionSwitch(false), audio(false) {}
  bool fileTransfer;
  bool clipboardToServer;
  bool clipboardToClient;
  bool sessionSwitch;        // may list and switch Windows sessions (grant option)
  bool audio;                // may hear the session's audio (grant option)
  StringStorage sessionId;   // the proxy's session ID
  StringStorage label;       // "user/ShareProxy", for the accept prompt
  // The Windows account the server logged on for this session (prompted or
  // saved logon); empty for shared views. In the "Connect like Remote
  // Desktop Connection" mode the viewer sees this account's own session.
  std::vector<BYTE> userSid;
};

// FIXME: Document it, i understand nothing from such kind of description.
class RfbClient: public Thread, ClientInputEventListener, private SenderControlInformationInterface,
                 private RfbDispatcherListener
{
public:
  RfbClient(NewConnectionEvents *newConnectionEvents, SocketIPv4 *socket,
            ClientTerminationListener *extTermListener,
            ClientAuthListener *extAuthListener, bool viewOnly,
            bool isOutgoing, unsigned int id,
            const ViewPortState *constViewPort,
            const ViewPortState *dynViewPort,
            int idleTimeout,
            LogWriter *log,
            Channel *webTransport = 0,
            const TCHAR *webUserName = 0,
            int sharedSessionId = -1,
            const ProxySessionPolicy *proxyPolicy = 0);
  virtual ~RfbClient();

  void disconnect();

  ClientState getClientState();

  unsigned int getId() const;
  void getPeerHost(StringStorage *address);
  void getLocalIpAddress(StringStorage *address);
  void getSocketAddr(SocketAddressIPv4 *addr) const;

  // Return true if connection has been initialised from the server to a client
  // else return false.
  bool isOutgoing() const;

  bool getSharedFlag() const { return m_shared; }
  bool getViewOnlyAuth() const { return m_viewOnlyAuth; }

  // Who is connected, for logs and the tray icon; valid once the viewer
  // has logged on.
  void getUserName(StringStorage *name);
  void getComputerName(StringStorage *name);
  void getSessionId(StringStorage *id);
  void getStartTime(StringStorage *time);
  bool isViewOnly() const { return m_viewOnly; }

  // A browser that opened the "Share session" link of another session: the
  // ID of that session, else -1.
  int getSharedSessionId() const { return m_sharedSessionId; }

  // The SID of the Windows account this viewer logged on with (empty for
  // other logons). Valid once the viewer has logged on.
  const std::vector<BYTE> &getUserSid() const { return m_userSid; }
  // True for viewers that see the session of their own account in the
  // user-session mode, Share Proxy viewers with a Windows logon included:
  // not shared views or outgoing connections, which see whatever is shown.
  bool needsOwnSession() const;

  // Sessions brokered by a Share Proxy.
  bool isProxied() const { return m_isProxied; }
  const ProxySessionPolicy *getProxyPolicy() const { return &m_proxyPolicy; }

  void setViewOnlyFlag(bool value);

  // Changes current dynViewPort value by new.
  void changeDynViewPort(const ViewPortState *dynViewPort);

  bool clientIsReady() const { return m_updateSender->clientIsReady(); }
  void sendUpdate(const UpdateContainer *updateContainer,
                  const CursorShape *cursorShape);
  void sendClipboard(const StringStorage *newClipboard);

protected:
  virtual void execute();
  virtual void onTerminate();

private:
  // Calling this function makes the client manager enter (and leave) the
  // mutex associated with the client list, so it will have to wait until
  // other threads stop working with our object (such operations should be
  // protected with the same mutex as well). If we call this function to
  // change the state to IN_PENDING_TO_REMOVE or IN_READY_TO_REMOVE, we can
  // guarantee that our object will not be used by the client manager after
  // this call.
  void notifyAbStateChanging(ClientState state);

  // This class is layer between WinDesktop and ClientInputHandler.
  virtual void onKeyboardEvent(UINT32 keySym, bool down);
  virtual void onMouseEvent(UINT16 x, UINT16 y, UINT8 buttonMask);

  void setClientState(ClientState newState);

  // Answers SHARE_SESSION_REQUEST, LIST_SESSIONS_REQUEST,
  // SWITCH_SESSION_REQUEST, SAVE_CREDENTIALS_REQUEST and AUDIO_REQUEST.
  virtual void onRequest(UINT32 reqCode, RfbInputGate *input);
  void onShareRequest(RfbInputGate *input);
  void onSwitchSessionRequest(RfbInputGate *input);
  void onSaveCredentialsRequest(RfbInputGate *input);
  void sendSavedCredentials(UINT8 status, const UINT8 *data, size_t length);
  // Only full-control viewers of the service may switch sessions.
  bool maySwitchSessions(StringStorage *reason);
  void sendSessionList(UINT8 flags, const StringStorage *note);
  // MONITOR_LIST: the monitors, in framebuffer coordinates.
  void sendMonitorList();

  Rect getViewPortRect(const Dimension *fbDimension);
  virtual void onGetViewPort(Rect *viewRect, bool *shareApp, Region *shareAppRegion);
  void getViewPortInfo(const Dimension *fbDimension, Rect *resultRect,
                       bool *shareApp, Region *shareAppRegion);

  ClientState m_clientState;
  bool m_isMarkedOk;
  LocalMutex m_clientStateMut;
  ClientTerminationListener *m_extTermListener;
  WindowsEvent m_connClosingEvent;

  SocketIPv4 *m_socket;
  // For web sessions: the WebSocket over HTTPS on m_socket, owned. The user
  // has already logged on through the web page.
  Channel *m_webTransport;
  int m_sharedSessionId;
  bool m_isProxied;
  ProxySessionPolicy m_proxyPolicy;
  // Valid in the normal phase, for replies to requests.
  RfbOutputGate *m_output;

  // Session details (see getUserName()).
  void recordSessionStart(const StringStorage *userName, const StringStorage *peerHost,
                          const StringStorage *remoteUser, const StringStorage *remoteComputer);
  LocalMutex m_detailsMutex;
  StringStorage m_userName;
  StringStorage m_remoteUser;
  StringStorage m_computerName;
  StringStorage m_sessionId;
  StringStorage m_startTime;
  DWORD m_startTicks;

  // The Windows account that logged on: its token (for the session
  // switching group) and SID. Null and empty for other logons.
  HANDLE m_userToken;
  std::vector<BYTE> m_userSid;

  // Screenshots of this session when session recording is on.
  void startRecording(const RfbInitializer *initializer);
  SessionRecorder *m_recorder;

  // The session's audio, when the server (and the grant) allow it.
  AudioSender *m_audioSender;

  ClientAuthListener *m_extAuthListener;

  ViewPort m_constViewPort;
  ViewPort m_dynamicViewPort;
  LocalMutex m_viewPortMutex;

  UpdateSender *m_updateSender;
  ClipboardExchange *m_clipboardExchange;
  ClientInputHandler *m_clientInputHandler;
  Desktop *m_desktop;

  bool m_viewOnly;
  bool m_isOutgoing;
  bool m_viewOnlyAuth;
  bool m_shared;

  LogWriter *m_log;

  // Information
  unsigned int m_id;

  NewConnectionEvents *m_newConnectionEvents;
  // This timer sets by IdleTimeout value from server config 
  // and resets on mouse or keyboard event
  DemandTimer m_idleTimer;
  int m_idleTimeout;
};

#endif // __RFBCLIENT_H__
