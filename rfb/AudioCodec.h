// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef __AUDIOCODEC_H__
#define __AUDIOCODEC_H__

#include "util/inttypes.h"
#include <vector>

//
// The audio blocks of the AUDIO message (see AudioDefs in MsgDefs.h): 16-bit
// PCM, or IMA ADPCM at a quarter of its size. Both are simple, need no
// library and lose nothing when a block is dropped: each block starts again
// from its own first sample.
//
class AudioCodec
{
public:
  AudioCodec();

  // The server captures 24 kHz stereo; this converts it to the format a
  // viewer asked for (mono averages the channels, half rate averages each
  // pair of frames). Appends to out.
  static void convert(const INT16 *stereo, size_t frames, unsigned int channels,
                      bool halfRate, std::vector<INT16> *out);

  // Encodes interleaved frames into one block. The ADPCM step size carries
  // over between blocks for quality; call reset() when a stream starts.
  void encode(UINT8 codec, unsigned int channels, const INT16 *samples, size_t frames,
              std::vector<UINT8> *block);
  void reset();

  // Decodes a block into interleaved frames (appended). False when it is
  // not a valid block for this format.
  static bool decode(UINT8 codec, unsigned int channels, const UINT8 *block, size_t length,
                     std::vector<INT16> *samples);

  // Bytes of a block of this many frames.
  static size_t blockSize(UINT8 codec, unsigned int channels, size_t frames);

private:
  int m_stepIndex[2];
};

#endif // __AUDIOCODEC_H__
