// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef __AUDIOSENDER_H__
#define __AUDIOSENDER_H__

#include "util/CommonHeader.h"
#include "thread/Thread.h"
#include "thread/LocalMutex.h"
#include "win-system/WindowsEvent.h"
#include "network/RfbOutputGate.h"
#include "network/RfbInputGate.h"
#include "desktop/Desktop.h"
#include "log-writer/LogWriter.h"
#include "rfb/AudioCodec.h"

//
// Sends one viewer the audio of the shown session (AUDIO messages, see
// AudioDefs) while the viewer has it on. Created only when the server
// allows audio (and, for Share Proxy sessions, the grant does). Its own
// thread: reading, converting and sending audio never holds up screen
// updates, and an audio failure only stops the audio.
//
class AudioSender : private Thread
{
public:
  AudioSender(Desktop *desktop, RfbOutputGate *output, LogWriter *log,
              unsigned int clientId, const TCHAR *userName);
  virtual ~AudioSender();

  // AUDIO_REQUEST: reads the message body and starts or stops.
  void onRequest(RfbInputGate *input);

protected:
  virtual void execute();
  virtual void onTerminate();

private:
  void sendStarted(UINT8 codec, UINT8 channels, UINT32 rate);
  void sendStopped(const TCHAR *reason);
  void sendBlock(const std::vector<UINT8> *block);

  // About 40 ms of audio a message.
  static const DWORD INTERVAL_MS = 40;

  Desktop *m_desktop;
  RfbOutputGate *m_output;
  LogWriter *m_log;
  unsigned int m_clientId;
  StringStorage m_userName;

  LocalMutex m_mutex;
  bool m_on;
  bool m_restart;
  UINT8 m_codec;
  UINT8 m_channels;
  bool m_halfRate;
  WindowsEvent m_wake;
};

#endif // __AUDIOSENDER_H__
