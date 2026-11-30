// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#include "AudioCodec.h"
#include "MsgDefs.h"

static const int STEP_TABLE[89] = {
  7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
  50, 55, 60, 66, 73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230,
  253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658, 724, 796, 876, 963,
  1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327,
  3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493, 10442,
  11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794,
  32767
};

static const int INDEX_TABLE[16] = {
  -1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8
};

static inline int clampSample(int v)
{
  return v > 32767 ? 32767 : (v < -32768 ? -32768 : v);
}

static inline int clampIndex(int v)
{
  return v > 88 ? 88 : (v < 0 ? 0 : v);
}

// One ADPCM step: the code for sample, updating predictor and index the
// way the decoder will.
static UINT8 encodeSample(int sample, int *predictor, int *index)
{
  int step = STEP_TABLE[*index];
  int diff = sample - *predictor;
  UINT8 code = 0;
  if (diff < 0) {
    code = 8;
    diff = -diff;
  }
  int diffq = step >> 3;
  if (diff >= step) { code |= 4; diff -= step; diffq += step; }
  step >>= 1;
  if (diff >= step) { code |= 2; diff -= step; diffq += step; }
  step >>= 1;
  if (diff >= step) { code |= 1; diffq += step; }
  *predictor = clampSample((code & 8) ? *predictor - diffq : *predictor + diffq);
  *index = clampIndex(*index + INDEX_TABLE[code]);
  return code;
}

static int decodeSample(UINT8 code, int *predictor, int *index)
{
  int step = STEP_TABLE[*index];
  int diffq = step >> 3;
  if (code & 4) diffq += step;
  if (code & 2) diffq += step >> 1;
  if (code & 1) diffq += step >> 2;
  *predictor = clampSample((code & 8) ? *predictor - diffq : *predictor + diffq);
  *index = clampIndex(*index + INDEX_TABLE[code & 15]);
  return *predictor;
}

AudioCodec::AudioCodec()
{
  reset();
}

void AudioCodec::reset()
{
  m_stepIndex[0] = m_stepIndex[1] = 0;
}

void AudioCodec::convert(const INT16 *stereo, size_t frames, unsigned int channels,
                         bool halfRate, std::vector<INT16> *out)
{
  size_t step = halfRate ? 2 : 1;
  for (size_t i = 0; i + step <= frames; i += step) {
    int left = stereo[i * 2];
    int right = stereo[i * 2 + 1];
    if (halfRate) {
      left = (left + stereo[i * 2 + 2]) / 2;
      right = (right + stereo[i * 2 + 3]) / 2;
    }
    if (channels == 1) {
      out->push_back((INT16)((left + right) / 2));
    } else {
      out->push_back((INT16)left);
      out->push_back((INT16)right);
    }
  }
}

size_t AudioCodec::blockSize(UINT8 codec, unsigned int channels, size_t frames)
{
  if (frames == 0) {
    return 2;
  }
  if (codec == AudioDefs::PCM16) {
    return 2 + frames * channels * 2;
  }
  return 2 + 4 * channels + ((frames - 1) * channels + 1) / 2;
}

void AudioCodec::encode(UINT8 codec, unsigned int channels, const INT16 *samples, size_t frames,
                        std::vector<UINT8> *block)
{
  if (frames > 0xFFFF) {
    frames = 0xFFFF;
  }
  block->clear();
  block->reserve(blockSize(codec, channels, frames));
  block->push_back((UINT8)(frames >> 8));
  block->push_back((UINT8)frames);
  if (frames == 0) {
    return;
  }
  if (codec == AudioDefs::PCM16) {
    for (size_t i = 0; i < frames * channels; i++) {
      UINT16 v = (UINT16)samples[i];
      block->push_back((UINT8)v);
      block->push_back((UINT8)(v >> 8));
    }
    return;
  }
  int predictor[2];
  for (unsigned int c = 0; c < channels; c++) {
    predictor[c] = samples[c];
    UINT16 v = (UINT16)samples[c];
    block->push_back((UINT8)v);
    block->push_back((UINT8)(v >> 8));
    block->push_back((UINT8)m_stepIndex[c]);
    block->push_back(0);
  }
  bool low = true;
  for (size_t i = 1; i < frames; i++) {
    for (unsigned int c = 0; c < channels; c++) {
      UINT8 code = encodeSample(samples[i * channels + c], &predictor[c], &m_stepIndex[c]);
      if (low) {
        block->push_back(code);
      } else {
        block->back() |= (UINT8)(code << 4);
      }
      low = !low;
    }
  }
}

bool AudioCodec::decode(UINT8 codec, unsigned int channels, const UINT8 *block, size_t length,
                        std::vector<INT16> *samples)
{
  if ((channels != 1 && channels != 2) || length < 2) {
    return false;
  }
  size_t frames = ((size_t)block[0] << 8) | block[1];
  if (length != blockSize(codec, channels, frames)) {
    return false;
  }
  if (frames == 0) {
    return true;
  }
  if (codec == AudioDefs::PCM16) {
    for (size_t i = 0; i < frames * channels; i++) {
      samples->push_back((INT16)(UINT16)(block[2 + i * 2] | (block[3 + i * 2] << 8)));
    }
    return true;
  }
  if (codec != AudioDefs::IMA_ADPCM) {
    return false;
  }
  int predictor[2], index[2];
  const UINT8 *p = block + 2;
  for (unsigned int c = 0; c < channels; c++) {
    predictor[c] = (INT16)(UINT16)(p[0] | (p[1] << 8));
    index[c] = clampIndex(p[2]);
    samples->push_back((INT16)predictor[c]);
    p += 4;
  }
  size_t nibble = 0;
  for (size_t i = 1; i < frames; i++) {
    for (unsigned int c = 0; c < channels; c++) {
      UINT8 byte = p[nibble / 2];
      UINT8 code = (nibble % 2 == 0) ? (byte & 15) : (byte >> 4);
      nibble++;
      samples->push_back((INT16)decodeSample(code, &predictor[c], &index[c]));
    }
  }
  return true;
}
