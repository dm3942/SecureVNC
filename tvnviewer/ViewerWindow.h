// Copyright (C) 2011,2012 GlavSoft LLC.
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

#ifndef _VIEWER_WINDOW_H_
#define _VIEWER_WINDOW_H_

#include "ConnectionData.h"
#include "DesktopWindow.h"
#include "FileTransferMainDialog.h"
#include "NamingDefs.h"
#include "OptionsDialog.h"
#include "ScaleManager.h"
#include "ViewerMenu.h"
#include "AudioPlayer.h"
#include "gui/ToolBar.h"
#include "log-writer/LogWriter.h"
#include "viewer-core/FileTransferCapability.h"
#include "viewer-core/RemoteViewerCore.h"
#include "viewer-core/CoreEventsAdapter.h"
#include "viewer-core/VncAuthentication.h"
#include "win-system/SystemInformation.h"
#include "win-system/WindowsApplication.h"
#include "win-system/WinHooks.h"
#include "thread/LocalMutex.h"
#include "config-lib/SettingsManager.h"

class ViewerSspiAuthHandler;

class ViewerWindow : public BaseWindow,
                     public CoreEventsAdapter,
                     private HookEventListener
{
public:
  ViewerWindow(WindowsApplication *application,
               ConnectionData *conData, ConnectionConfig *conConf,
               Logger *logger = 0);
  virtual ~ViewerWindow();

  void setFileTransfer(FileTransferCapability *ft);
  void setRemoteViewerCore(RemoteViewerCore *pCore);
  // Its Windows logon prompt, whose typed credentials a Remote Desktop
  // sign-in reuses.
  void setSspiAuthHandler(ViewerSspiAuthHandler *handler) { m_sspiAuthHandler = handler; }

  //
  // This function return value of flag m_requiresReconnect.
  //
  bool requiresReconnect() const;

  //
  // This function return value of flag m_stopped.
  //
  bool isStopped() const;

  static const int WM_USER_ERROR = WM_USER + 1;
  static const int WM_USER_STOP = WM_USER + 2;
  static const int WM_USER_DISCONNECT = WM_USER + 3;
  static const int WM_USER_AUTH_ERROR = WM_USER + 4;
  static const int WM_USER_FS_WARNING = WM_USER + 5;
  static const int WM_USER_SHARE_SESSION = WM_USER + 6;
  static const int WM_USER_SESSION_LIST = WM_USER + 7;
  static const int WM_USER_AUDIO_STOPPED = WM_USER + 8;

protected:
  static const int TIMER_DESKTOP_STATE = 1;
  static const int TIMER_DESKTOP_STATE_DELAY = 50;

  bool onMessage(UINT message, WPARAM wParam, LPARAM lParam);
  bool onEraseBackground(HDC hdc);
  
  bool onDisconnect();
  bool onAuthError(WPARAM wParam);
  bool onError();

  bool onFsWarning();
  bool onSize(WPARAM wParam, LPARAM lParam);
  bool onCreate(LPCREATESTRUCT lps);
  bool onCommand(WPARAM wParam, LPARAM lParam);
  bool onNotify(int idCtrl, LPNMHDR pnmh);
  bool onSysCommand(WPARAM wParam, LPARAM lParam);
  bool onClose();
  bool onDestroy();
  bool onFocus(WPARAM wParam);
  bool onKillFocus(WPARAM wParam);
  bool onTimer(WPARAM idTimer);

  void desktopStateUpdate();
  void commandCtrlAltDel();
  void commandCtrlEsc();
  void commandCtrl();
  void commandAlt();
  void commandToolBar();
  void commandPause();
  void onAbout();
  void commandNewConnection();
  void commandSaveSession(bool withCredentials = false);
  void commandScaleIn();
  void commandScaleOut();
  void commandScale100();
  void commandScaleAuto();

  //
  // It is implementation of CoreEventsAdapter functions.
  //
  void onBell();
  void onConnected(RfbOutputGate *output);
  void onDisconnect(const StringStorage *message);
  void onAuthError(const AuthException *exception);
  void onError(const Exception *exception);
  void onFrameBufferUpdate(const FrameBuffer *fb, const Rect *rect);
  void onFrameBufferPropChange(const FrameBuffer *fb);
  void onCutText(const StringStorage *cutText);
  void onShareSession(UINT8 status, UINT16 webPort, const StringStorage *text);
  void onSessionList(UINT8 flags, UINT32 shownSession,
                     const std::vector<RemoteSession> *sessions, const StringStorage *note);
  void onSavedCredentials(UINT8 status, const std::vector<UINT8> *data);
  void onAudioStarted(unsigned int channels, unsigned int rate);
  void onAudioData(const INT16 *samples, size_t frames);
  void onAudioStopped(const StringStorage *reason);

  int translateAccelToTB(int val);
  void applyScreenChanges(bool isFullScreen);
  
  // function return default rect of viewer window:
  // if size of remote screen is more local desktop, then return rect of desktop
  // else return rect of remote screen + border
  Rect calculateDefaultSize();

  LogWriter m_logWriter;

  Control m_control;

  ConnectionConfigSM m_ccsm;
  ConnectionConfig *m_conConf;
  WindowsApplication *m_application;
  RemoteViewerCore *m_viewerCore;
  ViewerSspiAuthHandler *m_sspiAuthHandler;
  FileTransferCapability *m_fileTransfer;
  FileTransferMainDialog *m_ftDialog;
  DesktopWindow m_dsktWnd;
  StringStorage m_strToolTip;
  ToolBar m_toolbar;
  ViewerMenu m_menu;
  ConnectionData *m_conData;
  SystemInformation m_sysinf;

  // This variable save Exception after call onError().
  Exception m_error;
  // This variable save disconnect-message after call onDisconnect().
  StringStorage m_disconnectMessage;

  // Flag is set, if now viewer is in full screen mode
  bool m_isFullScr;
  // It's size of work-area in windowed mode. It is necessary for restore size of window.
  WINDOWPLACEMENT m_workArea;
  // It's size of optimal size of work-area in windowed mode.
  Rect m_rcNormal;


  // Flag is set after recv first message WM_SIZING.
  bool m_sizeIsChanged;
  // Flag is set, if toolbar is visible.
  bool m_bToolBar;
  // It is scale of viewer window in percent.
  int m_scale;

  // Flag is set after onConnected().
  bool m_isConnected;

  // Flag is set, if instance is requires to reconnect.
  bool m_requiresReconnect;

  // Flag is set, if viewer instance is stopped.
  // Destructor of ViewerWindow may be called, if this flag is true.
  bool m_stopped;
private:
  vector<int> m_standardScale;
  void changeCursor(int type);
  void applySettings();
  void setSizeFullScreenWindow();
  void doFullScr();
  void doUnFullScr();
  void doSize();
  void doCommand(int iCommand);
  void showFileTransferDialog();
  void commandShareSession();
  bool onShareSessionReply();
  void commandSessions();
  // Audio of the remote computer: off at each connection, on from the menu.
  void commandAudio();
  // Starts or stops the audio to match the "Play remote audio" option.
  void applyAudioSetting();
  bool onAudioStoppedReply();
  // Asks for the logon and gets it from the server encrypted for this
  // computer and address (hex in *credentials); false if canceled or failed.
  bool requestSavedCredentials(const StringStorage *host, StringStorage *credentials);
  bool onSessionListReply();
  void showWindow();
  void enableUserElements();
  bool viewerCoreSettings();
  void dialogConnectionOptions();
  void dialogConnectionInfo();
  void switchFullScreenMode();
  void dialogConfiguration();
  void adjustWindowSize();
  StringStorage formatWindowName() const;
  void updateKeyState();

  // onHookProc function implementation of HookEventListener base abstract class.
  virtual LRESULT onHookProc(int code, WPARAM wParam, LPARAM lParam);
  WinHooks m_winHooks;
  bool m_hooksEnabledFirstTime;

  // The last "Share session" reply, from the core's thread to the window's.
  LocalMutex m_shareMutex;
  UINT8 m_shareStatus;
  UINT16 m_shareWebPort;
  StringStorage m_shareText;

  // The last session list, from the core's thread to the window's.
  AudioPlayer m_audioPlayer;
  bool m_audioOn;
  // The server stopped the audio: not restarted until the user asks.
  bool m_audioRefused;
  LocalMutex m_audioMutex;
  StringStorage m_audioStopReason;

  LocalMutex m_sessionsMutex;
  UINT8 m_sessionFlags;
  UINT32 m_shownSession;
  std::vector<RemoteSession> m_sessions;
  StringStorage m_sessionNote;
  // The "connect to console" request sent on connecting: its answer is
  // only logged.
  bool m_consoleRequestPending;

  // The server's answer to a save-credentials request (core thread to the
  // window's, which waits for m_savedCredentialsEvent).
  LocalMutex m_savedCredentialsMutex;
  HANDLE m_savedCredentialsEvent;
  UINT8 m_savedCredentialsStatus;
  std::vector<UINT8> m_savedCredentialsData;
};

#endif
