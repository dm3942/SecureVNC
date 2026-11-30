// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef __AUDIOPLAYER_H__
#define __AUDIOPLAYER_H__

#include "util/CommonHeader.h"
#include "thread/LocalMutex.h"
#include <mmsystem.h>
#include <list>
#include <vector>

//
// Plays the server's audio (16-bit PCM) on this computer's default output
// device. It keeps about a tenth of a second in hand against network
// jitter and drops audio that would put it more than half a second behind,
// so sound stays close to the picture. Safe to call from any thread.
//
class AudioPlayer
{
public:
  AudioPlayer();
  virtual ~AudioPlayer();

  // Opens the output for this format (closing the previous one); false if
  // this computer cannot play it.
  bool open(unsigned int channels, unsigned int rate);
  void play(const INT16 *samples, size_t frames);
  void close();

private:
  struct Block
  {
    WAVEHDR header;
    std::vector<INT16> samples;
  };

  void write(const INT16 *samples, size_t frames);
  // Frees the blocks the device has finished.
  void reclaim();
  void closeLocked();

  LocalMutex m_mutex;
  HWAVEOUT m_out;
  unsigned int m_channels;
  unsigned int m_rate;
  std::list<Block *> m_queued;
  size_t m_queuedFrames;
};

#endif // __AUDIOPLAYER_H__
