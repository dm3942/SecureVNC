// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "AudioPlayer.h"
#include "thread/AutoLock.h"

#pragma comment(lib, "winmm.lib")

AudioPlayer::AudioPlayer()
: m_out(0),
  m_channels(0),
  m_rate(0),
  m_queuedFrames(0)
{
}

AudioPlayer::~AudioPlayer()
{
  close();
}

bool AudioPlayer::open(unsigned int channels, unsigned int rate)
{
  AutoLock al(&m_mutex);
  closeLocked();
  if ((channels != 1 && channels != 2) || rate < 8000 || rate > 48000) {
    return false;
  }
  WAVEFORMATEX format;
  ZeroMemory(&format, sizeof(format));
  format.wFormatTag = WAVE_FORMAT_PCM;
  format.nChannels = (WORD)channels;
  format.nSamplesPerSec = rate;
  format.wBitsPerSample = 16;
  format.nBlockAlign = (WORD)(channels * 2);
  format.nAvgBytesPerSec = rate * format.nBlockAlign;
  if (waveOutOpen(&m_out, WAVE_MAPPER, &format, 0, 0, CALLBACK_NULL) != MMSYSERR_NOERROR) {
    m_out = 0;
    return false;
  }
  m_channels = channels;
  m_rate = rate;
  return true;
}

void AudioPlayer::close()
{
  AutoLock al(&m_mutex);
  closeLocked();
}

void AudioPlayer::closeLocked()
{
  if (m_out == 0) {
    return;
  }
  waveOutReset(m_out);
  for (std::list<Block *>::iterator i = m_queued.begin(); i != m_queued.end(); i++) {
    waveOutUnprepareHeader(m_out, &(*i)->header, sizeof(WAVEHDR));
    delete *i;
  }
  m_queued.clear();
  m_queuedFrames = 0;
  waveOutClose(m_out);
  m_out = 0;
}

void AudioPlayer::reclaim()
{
  while (!m_queued.empty() && (m_queued.front()->header.dwFlags & WHDR_DONE) != 0) {
    Block *block = m_queued.front();
    m_queued.pop_front();
    waveOutUnprepareHeader(m_out, &block->header, sizeof(WAVEHDR));
    m_queuedFrames -= block->samples.size() / m_channels;
    delete block;
  }
}

void AudioPlayer::write(const INT16 *samples, size_t frames)
{
  Block *block = new Block;
  if (samples != 0) {
    block->samples.assign(samples, samples + frames * m_channels);
  } else {
    block->samples.assign(frames * m_channels, 0);
  }
  ZeroMemory(&block->header, sizeof(WAVEHDR));
  block->header.lpData = (LPSTR)&block->samples.front();
  block->header.dwBufferLength = (DWORD)(block->samples.size() * sizeof(INT16));
  if (waveOutPrepareHeader(m_out, &block->header, sizeof(WAVEHDR)) != MMSYSERR_NOERROR) {
    delete block;
    return;
  }
  if (waveOutWrite(m_out, &block->header, sizeof(WAVEHDR)) != MMSYSERR_NOERROR) {
    waveOutUnprepareHeader(m_out, &block->header, sizeof(WAVEHDR));
    delete block;
    return;
  }
  m_queued.push_back(block);
  m_queuedFrames += frames;
}

void AudioPlayer::play(const INT16 *samples, size_t frames)
{
  AutoLock al(&m_mutex);
  if (m_out == 0 || frames == 0) {
    return;
  }
  reclaim();
  if (m_queuedFrames > m_rate / 2) {
    // Too far behind: skip this block to catch up.
    return;
  }
  if (m_queued.empty()) {
    // Starting, or the network fell behind: a little silence first.
    write(0, m_rate / 10);
  }
  write(samples, frames);
}
