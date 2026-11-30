// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "AudioCapture.h"
#include "thread/AutoLock.h"

#include <mmdeviceapi.h>
#include <audioclient.h>
#include <mmreg.h>
#include <ks.h>
#include <ksmedia.h>

template <class T> static void releaseCom(T **p)
{
  if (*p != 0) {
    (*p)->Release();
    *p = 0;
  }
}

static bool isElapsed(DWORD since, DWORD ms)
{
  return (DWORD)(GetTickCount() - since) >= ms;
}

AudioCapture *AudioCapture::getInstance()
{
  // Kept for the life of the process (the thread waits while nobody reads).
  static LocalMutex creation;
  static AudioCapture *instance = 0;
  AutoLock al(&creation);
  if (instance == 0) {
    instance = new AudioCapture();
    instance->resume();
  }
  return instance;
}

AudioCapture::AudioCapture()
: m_ring(RING_FRAMES * CHANNELS, 0),
  m_written(0),
  m_lastRead(0),
  m_wanted(false),
  m_accLeft(0), m_accRight(0), m_accCount(0), m_phase(0)
{
}

AudioCapture::~AudioCapture()
{
}

void AudioCapture::onTerminate()
{
  m_wake.notify();
}

bool AudioCapture::read(UINT64 *position, std::vector<INT16> *frames, StringStorage *error)
{
  AutoLock al(&m_mutex);
  m_lastRead = GetTickCount();
  if (!m_wanted) {
    m_wanted = true;
    m_wake.notify();
  }
  if (!m_error.isEmpty()) {
    *error = m_error;
    *position = m_written;
    return false;
  }
  if (*position == 0 || *position > m_written || m_written - *position > RING_FRAMES) {
    *position = m_written;
  }
  for (UINT64 i = *position; i < m_written; i++) {
    size_t slot = (size_t)(i % RING_FRAMES) * CHANNELS;
    frames->push_back(m_ring[slot]);
    frames->push_back(m_ring[slot + 1]);
  }
  *position = m_written;
  return true;
}

bool AudioCapture::isWanted()
{
  AutoLock al(&m_mutex);
  if (m_wanted && isElapsed(m_lastRead, IDLE_MS)) {
    m_wanted = false;
  }
  return m_wanted;
}

void AudioCapture::execute()
{
  CoInitializeEx(NULL, COINIT_MULTITHREADED);
  while (!isTerminating()) {
    if (!isWanted()) {
      m_wake.waitForEvent(1000);
      continue;
    }
    StringStorage error;
    captureDevice(&error);
    if (!error.isEmpty() && !isTerminating()) {
      // Readers see the reason until the next attempt.
      {
        AutoLock al(&m_mutex);
        m_error = error;
      }
      m_wake.waitForEvent(3000);
      AutoLock al(&m_mutex);
      m_error.setString(_T(""));
    }
  }
  CoUninitialize();
}

// One input frame as left and right in -1..1.
static void readFrame(const BYTE *data, const WAVEFORMATEX *format, bool isFloat,
                      float *left, float *right)
{
  unsigned int bytes = format->wBitsPerSample / 8;
  float v[2] = { 0, 0 };
  unsigned int channels = format->nChannels < 2 ? format->nChannels : 2;
  for (unsigned int c = 0; c < channels; c++) {
    const BYTE *p = data + c * bytes;
    if (isFloat && bytes == 4) {
      v[c] = *(const float *)p;
    } else if (bytes == 2) {
      v[c] = *(const INT16 *)p / 32768.0f;
    } else if (bytes == 3) {
      INT32 s = (INT32)((UINT32)p[0] << 8 | (UINT32)p[1] << 16 | (UINT32)p[2] << 24);
      v[c] = (float)(s / 2147483648.0);
    } else if (bytes == 4) {
      v[c] = (float)(*(const INT32 *)p / 2147483648.0);
    }
  }
  *left = v[0];
  *right = channels == 2 ? v[1] : v[0];
}

static INT16 toSample(double v)
{
  v = v > 1 ? 1 : (v < -1 ? -1 : v);
  return (INT16)(v * 32767);
}

void AudioCapture::append(const float *stereo, size_t frames, unsigned int inputRate)
{
  AutoLock al(&m_mutex);
  for (size_t i = 0; i < frames; i++) {
    m_accLeft += stereo[i * 2];
    m_accRight += stereo[i * 2 + 1];
    m_accCount++;
    m_phase += RATE;
    if (m_phase >= inputRate) {
      INT16 left = toSample(m_accLeft / m_accCount);
      INT16 right = toSample(m_accRight / m_accCount);
      while (m_phase >= inputRate) {
        m_phase -= inputRate;
        size_t slot = (size_t)(m_written % RING_FRAMES) * CHANNELS;
        m_ring[slot] = left;
        m_ring[slot + 1] = right;
        m_written++;
      }
      m_accLeft = m_accRight = 0;
      m_accCount = 0;
    }
  }
}

void AudioCapture::captureDevice(StringStorage *error)
{
  IMMDeviceEnumerator *enumerator = 0;
  IMMDevice *device = 0;
  IAudioClient *client = 0;
  IAudioCaptureClient *capture = 0;
  WAVEFORMATEX *format = 0;
  HRESULT hr = CoCreateInstance(__uuidof(MMDeviceEnumerator), NULL, CLSCTX_ALL,
                                __uuidof(IMMDeviceEnumerator), (void **)&enumerator);
  if (SUCCEEDED(hr)) {
    hr = enumerator->GetDefaultAudioEndpoint(eRender, eConsole, &device);
    if (FAILED(hr)) {
      error->format(_T("This Windows session has no playback device (0x%08X)."), (unsigned int)hr);
    }
  } else {
    error->format(_T("Windows audio is not available (0x%08X)."), (unsigned int)hr);
  }
  if (SUCCEEDED(hr)) {
    hr = device->Activate(__uuidof(IAudioClient), CLSCTX_ALL, NULL, (void **)&client);
  }
  if (SUCCEEDED(hr)) {
    hr = client->GetMixFormat(&format);
  }
  bool isFloat = false;
  if (SUCCEEDED(hr)) {
    isFloat = format->wFormatTag == WAVE_FORMAT_IEEE_FLOAT;
    if (format->wFormatTag == WAVE_FORMAT_EXTENSIBLE) {
      const WAVEFORMATEXTENSIBLE *ext = (const WAVEFORMATEXTENSIBLE *)format;
      isFloat = IsEqualGUID(ext->SubFormat, KSDATAFORMAT_SUBTYPE_IEEE_FLOAT) != FALSE;
    }
    if (format->nChannels == 0 || format->nSamplesPerSec == 0 ||
        (format->wBitsPerSample != 16 && format->wBitsPerSample != 24 && format->wBitsPerSample != 32)) {
      error->format(_T("The playback device's format is not supported (%u bits)."),
                    (unsigned int)format->wBitsPerSample);
      hr = E_FAIL;
    }
  }
  if (SUCCEEDED(hr)) {
    // 200 ms of buffer; it is read every 10 ms.
    hr = client->Initialize(AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK,
                            2000000, 0, format, NULL);
  }
  if (SUCCEEDED(hr)) {
    hr = client->GetService(__uuidof(IAudioCaptureClient), (void **)&capture);
  }
  if (SUCCEEDED(hr)) {
    hr = client->Start();
  }
  if (FAILED(hr) && error->isEmpty()) {
    error->format(_T("Could not capture the playback device (0x%08X)."), (unsigned int)hr);
  }

  if (SUCCEEDED(hr)) {
    std::vector<float> stereo;
    unsigned int inputRate = format->nSamplesPerSec;
    unsigned int frameBytes = format->nBlockAlign;
    {
      AutoLock al(&m_mutex);
      m_accLeft = m_accRight = 0;
      m_accCount = 0;
      m_phase = 0;
    }
    while (!isTerminating() && isWanted()) {
      m_wake.waitForEvent(10);
      UINT32 packet = 0;
      hr = capture->GetNextPacketSize(&packet);
      while (SUCCEEDED(hr) && packet != 0) {
        BYTE *data = 0;
        UINT32 frames = 0;
        DWORD flags = 0;
        hr = capture->GetBuffer(&data, &frames, &flags, NULL, NULL);
        if (FAILED(hr)) {
          break;
        }
        stereo.assign((size_t)frames * 2, 0.0f);
        if ((flags & AUDCLNT_BUFFERFLAGS_SILENT) == 0) {
          for (UINT32 i = 0; i < frames; i++) {
            readFrame(data + (size_t)i * frameBytes, format, isFloat, &stereo[i * 2], &stereo[i * 2 + 1]);
          }
        }
        capture->ReleaseBuffer(frames);
        if (frames > 0) {
          append(&stereo.front(), frames, inputRate);
        }
        hr = capture->GetNextPacketSize(&packet);
      }
      if (FAILED(hr)) {
        error->format(_T("The playback device stopped (0x%08X); trying again."), (unsigned int)hr);
        break;
      }
    }
    client->Stop();
  }

  if (format != 0) {
    CoTaskMemFree(format);
  }
  releaseCom(&capture);
  releaseCom(&client);
  releaseCom(&device);
  releaseCom(&enumerator);
}
