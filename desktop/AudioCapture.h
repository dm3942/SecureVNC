// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef __AUDIOCAPTURE_H__
#define __AUDIOCAPTURE_H__

#include "util/CommonHeader.h"
#include "thread/Thread.h"
#include "thread/LocalMutex.h"
#include "win-system/WindowsEvent.h"
#include <vector>

//
// What this Windows session plays, captured from its default playback
// device (WASAPI loopback) as 24 kHz stereo 16-bit PCM. It runs in the
// process that shows the session (the desktop server of the service, or the
// application server), starts when a viewer first reads and lets the device
// go 10 seconds after the last read. Nothing is captured while nobody asks:
// audio is off unless the server allows it and a viewer turns it on.
//
// Failures (no playback device, a device that went away) are retried every
// few seconds and never affect the screen session.
//
class AudioCapture : private Thread
{
public:
  static const unsigned int RATE = 24000;
  static const unsigned int CHANNELS = 2;

  static AudioCapture *getInstance();

  // Appends the frames captured after *position (interleaved stereo) and
  // moves *position on. A position of 0, or one too old (more than two
  // seconds behind), starts from now. Returns false, with the reason, while
  // no device can be captured.
  bool read(UINT64 *position, std::vector<INT16> *frames, StringStorage *error);

protected:
  virtual void execute();
  virtual void onTerminate();

private:
  AudioCapture();
  virtual ~AudioCapture();

  bool isWanted();
  // Captures until nobody reads or the device fails; the reason in error.
  void captureDevice(StringStorage *error);
  // Adds input frames (interleaved stereo) to the ring at 24 kHz.
  void append(const float *stereo, size_t frames, unsigned int inputRate);

  static const size_t RING_FRAMES = RATE * 2;
  static const DWORD IDLE_MS = 10000;

  LocalMutex m_mutex;
  std::vector<INT16> m_ring;
  UINT64 m_written;
  DWORD m_lastRead;
  bool m_wanted;
  StringStorage m_error;
  WindowsEvent m_wake;

  // Rate conversion: each output frame is the average of the input frames
  // that fall in it (repeated when the input rate is lower).
  double m_accLeft, m_accRight;
  unsigned int m_accCount;
  UINT64 m_phase;
};

#endif // __AUDIOCAPTURE_H__
