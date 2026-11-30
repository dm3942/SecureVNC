// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "AudioSender.h"
#include "thread/AutoLock.h"
#include "rfb/MsgDefs.h"
#include "util/Utf8StringStorage.h"

AudioSender::AudioSender(Desktop *desktop, RfbOutputGate *output, LogWriter *log,
                         unsigned int clientId, const TCHAR *userName)
: m_desktop(desktop),
  m_output(output),
  m_log(log),
  m_clientId(clientId),
  m_userName(userName),
  m_on(false),
  m_restart(false),
  m_codec(AudioDefs::IMA_ADPCM),
  m_channels(2),
  m_halfRate(false)
{
  resume();
}

AudioSender::~AudioSender()
{
  terminate();
  wait();
}

void AudioSender::onTerminate()
{
  m_wake.notify();
}

void AudioSender::onRequest(RfbInputGate *input)
{
  UINT8 action = input->readUInt8();
  UINT8 codec = input->readUInt8();
  UINT8 channels = input->readUInt8();
  UINT32 rate = input->readUInt32();

  // Formats the server does not have become the nearest one it has.
  if (codec != AudioDefs::PCM16) {
    codec = AudioDefs::IMA_ADPCM;
  }
  channels = channels >= 2 ? 2 : 1;
  bool halfRate = rate <= AudioDefs::RATE_HALF;

  AutoLock al(&m_mutex);
  if (action == AudioDefs::START) {
    if (!m_on) {
      m_log->message(_T("%s (session #%u) turned on audio from this computer"),
                     m_userName.getString(), m_clientId);
    }
    m_on = true;
    m_restart = true;
    m_codec = codec;
    m_channels = channels;
    m_halfRate = halfRate;
  } else if (m_on) {
    m_on = false;
    m_log->message(_T("%s (session #%u) turned off audio from this computer"),
                   m_userName.getString(), m_clientId);
  }
  m_wake.notify();
}

void AudioSender::sendStarted(UINT8 codec, UINT8 channels, UINT32 rate)
{
  AutoLock al(m_output);
  m_output->writeUInt32(ServerMsgDefs::AUDIO);
  m_output->writeUInt8(AudioDefs::STARTED);
  m_output->writeUInt8(codec);
  m_output->writeUInt8(channels);
  m_output->writeUInt32(rate);
  m_output->flush();
}

void AudioSender::sendStopped(const TCHAR *reason)
{
  StringStorage text(reason);
  Utf8StringStorage utf8(&text);
  UINT32 length = (UINT32)utf8.getLength();
  if (length > AudioDefs::MAX_TEXT_LENGTH) {
    length = AudioDefs::MAX_TEXT_LENGTH;
  }
  AutoLock al(m_output);
  m_output->writeUInt32(ServerMsgDefs::AUDIO);
  m_output->writeUInt8(AudioDefs::STOPPED);
  m_output->writeUInt32(length);
  if (length > 0) {
    m_output->writeFully(utf8.getString(), length);
  }
  m_output->flush();
}

void AudioSender::sendBlock(const std::vector<UINT8> *block)
{
  AutoLock al(m_output);
  m_output->writeUInt32(ServerMsgDefs::AUDIO);
  m_output->writeUInt8(AudioDefs::DATA);
  m_output->writeUInt32((UINT32)block->size());
  m_output->writeFully(&block->front(), block->size());
  m_output->flush();
}

void AudioSender::execute()
{
  AudioCodec codec;
  UINT64 position = 0;
  bool sending = false;
  UINT8 format = AudioDefs::IMA_ADPCM;
  UINT8 channels = 2;
  bool halfRate = false;
  std::vector<INT16> captured;
  std::vector<INT16> converted;
  std::vector<UINT8> block;

  try {
    while (!isTerminating()) {
      bool on, restart;
      {
        AutoLock al(&m_mutex);
        on = m_on;
        restart = m_restart;
        m_restart = false;
        format = m_codec;
        channels = m_channels;
        halfRate = m_halfRate;
      }
      if (!on) {
        if (sending) {
          sending = false;
          sendStopped(_T(""));
        }
        m_wake.waitForEvent(1000);
        continue;
      }
      if (restart || !sending) {
        // A new stream: from now, in the format asked for.
        position = 0;
        captured.clear();
        codec.reset();
        sending = true;
        sendStarted(format, channels, halfRate ? AudioDefs::RATE_HALF : AudioDefs::RATE_FULL);
      }

      m_wake.waitForEvent(INTERVAL_MS);
      if (isTerminating()) {
        break;
      }
      StringStorage error;
      if (!m_desktop->readAudio(&position, &captured, &error)) {
        m_log->message(_T("Audio for session #%u stopped: %s"), m_clientId, error.getString());
        {
          AutoLock al(&m_mutex);
          m_on = false;
        }
        sending = false;
        sendStopped(error.getString());
        continue;
      }
      size_t frames = captured.size() / 2;
      // At half rate frames go in pairs: an odd last one waits for the next.
      size_t used = halfRate ? frames - frames % 2 : frames;
      if (used == 0) {
        continue;
      }
      converted.clear();
      AudioCodec::convert(&captured.front(), used, channels, halfRate, &converted);
      captured.erase(captured.begin(), captured.begin() + used * 2);
      // Blocks of at most a quarter second.
      size_t outFrames = converted.size() / channels;
      size_t maxFrames = (halfRate ? AudioDefs::RATE_HALF : AudioDefs::RATE_FULL) / 4;
      for (size_t start = 0; start < outFrames; start += maxFrames) {
        size_t count = outFrames - start < maxFrames ? outFrames - start : maxFrames;
        codec.encode(format, channels, &converted[start * channels], count, &block);
        sendBlock(&block);
      }
    }
  } catch (Exception &e) {
    // The connection is closing; the session itself reports why.
    m_log->debug(_T("Audio sender of session #%u ended: %s"), m_clientId, e.getMessage());
  }
}
