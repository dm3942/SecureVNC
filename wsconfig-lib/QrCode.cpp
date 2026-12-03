// Copyright (C) 2026 SecureVNC project contributors (github.com/dm3942/SecureVNC).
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
//

#include "QrCode.h"
#include "util/Exception.h"

static const int MAX_VERSION = 20;

// Error correction level M, by version (index 0 unused).
static const int ECC_PER_BLOCK[MAX_VERSION + 1] = {
  -1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26
};
static const int NUM_BLOCKS[MAX_VERSION + 1] = {
  -1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16
};

// Modules that carry data and error correction, after the function patterns.
static int rawDataModules(int version)
{
  int result = (16 * version + 128) * version + 64;
  if (version >= 2) {
    int numAlign = version / 7 + 2;
    result -= (25 * numAlign - 10) * numAlign - 55;
    if (version >= 7) {
      result -= 36;
    }
  }
  return result;
}

static int dataCodewords(int version)
{
  return rawDataModules(version) / 8 - ECC_PER_BLOCK[version] * NUM_BLOCKS[version];
}

// GF(2^8) with the polynomial 0x11D.
static unsigned char gfMultiply(unsigned char x, unsigned char y)
{
  int z = 0;
  for (int i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >> 7) * 0x11D);
    z ^= ((y >> i) & 1) * x;
  }
  return (unsigned char)z;
}

static std::vector<unsigned char> rsDivisor(int degree)
{
  std::vector<unsigned char> result(degree, 0);
  result[degree - 1] = 1;
  unsigned char root = 1;
  for (int i = 0; i < degree; i++) {
    for (int j = 0; j < degree; j++) {
      result[j] = gfMultiply(result[j], root);
      if (j + 1 < degree) {
        result[j] ^= result[j + 1];
      }
    }
    root = gfMultiply(root, 0x02);
  }
  return result;
}

static std::vector<unsigned char> rsRemainder(const std::vector<unsigned char> &data,
                                              const std::vector<unsigned char> &divisor)
{
  std::vector<unsigned char> result(divisor.size(), 0);
  for (size_t i = 0; i < data.size(); i++) {
    unsigned char factor = data[i] ^ result[0];
    result.erase(result.begin());
    result.push_back(0);
    for (size_t j = 0; j < result.size(); j++) {
      result[j] ^= gfMultiply(divisor[j], factor);
    }
  }
  return result;
}

static void appendBits(std::vector<bool> *bits, unsigned int value, int count)
{
  for (int i = count - 1; i >= 0; i--) {
    bits->push_back(((value >> i) & 1) != 0);
  }
}

QrCode::QrCode(const std::string &text)
: m_version(0), m_size(0)
{
  // The smallest version that holds the text.
  for (int version = 1; version <= MAX_VERSION; version++) {
    int countBits = version <= 9 ? 8 : 16;
    if (4 + countBits + 8 * (int)text.size() <= dataCodewords(version) * 8) {
      m_version = version;
      break;
    }
  }
  if (m_version == 0) {
    throw Exception(_T("The text is too long for a QR code"));
  }
  m_size = m_version * 4 + 17;
  m_modules.assign(m_size * m_size, 0);
  m_isFunction.assign(m_size * m_size, 0);

  // Data: byte mode, character count, the bytes, terminator, padding.
  int capacityBits = dataCodewords(m_version) * 8;
  std::vector<bool> bits;
  appendBits(&bits, 0x4, 4);
  appendBits(&bits, (unsigned int)text.size(), m_version <= 9 ? 8 : 16);
  for (size_t i = 0; i < text.size(); i++) {
    appendBits(&bits, (unsigned char)text[i], 8);
  }
  appendBits(&bits, 0, min(4, capacityBits - (int)bits.size()));
  appendBits(&bits, 0, (8 - (int)bits.size() % 8) % 8);
  for (unsigned int pad = 0xEC; (int)bits.size() < capacityBits; pad ^= 0xEC ^ 0x11) {
    appendBits(&bits, pad, 8);
  }
  std::vector<unsigned char> data(bits.size() / 8, 0);
  for (size_t i = 0; i < bits.size(); i++) {
    if (bits[i]) {
      data[i >> 3] |= (unsigned char)(1 << (7 - (i & 7)));
    }
  }

  // Split into blocks, add error correction to each, then interleave.
  int numBlocks = NUM_BLOCKS[m_version];
  int eccLen = ECC_PER_BLOCK[m_version];
  int rawCodewords = rawDataModules(m_version) / 8;
  int numShortBlocks = numBlocks - rawCodewords % numBlocks;
  int shortBlockLen = rawCodewords / numBlocks;
  std::vector<unsigned char> divisor = rsDivisor(eccLen);
  std::vector<std::vector<unsigned char> > blocks;
  size_t pos = 0;
  for (int i = 0; i < numBlocks; i++) {
    int dataLen = shortBlockLen - eccLen + (i < numShortBlocks ? 0 : 1);
    std::vector<unsigned char> block(data.begin() + pos, data.begin() + pos + dataLen);
    pos += dataLen;
    std::vector<unsigned char> ecc = rsRemainder(block, divisor);
    if (i < numShortBlocks) {
      block.push_back(0);  // placeholder, skipped below
    }
    block.insert(block.end(), ecc.begin(), ecc.end());
    blocks.push_back(block);
  }
  std::vector<unsigned char> codewords;
  for (size_t i = 0; i < blocks[0].size(); i++) {
    for (size_t j = 0; j < blocks.size(); j++) {
      if (i != (size_t)(shortBlockLen - eccLen) || (int)j >= numShortBlocks) {
        codewords.push_back(blocks[j][i]);
      }
    }
  }

  drawFunctionPatterns();
  drawCodewords(codewords);

  // The mask with the lowest penalty.
  int bestMask = 0;
  long bestPenalty = -1;
  for (int mask = 0; mask < 8; mask++) {
    applyMask(mask);
    drawFormatBits(mask);
    long p = penalty();
    if (bestPenalty < 0 || p < bestPenalty) {
      bestPenalty = p;
      bestMask = mask;
    }
    applyMask(mask);  // undoes it
  }
  applyMask(bestMask);
  drawFormatBits(bestMask);
}

void QrCode::setFunction(int x, int y, bool dark)
{
  m_modules[y * m_size + x] = dark ? 1 : 0;
  m_isFunction[y * m_size + x] = 1;
}

void QrCode::drawFunctionPatterns()
{
  for (int i = 0; i < m_size; i++) {
    setFunction(6, i, i % 2 == 0);
    setFunction(i, 6, i % 2 == 0);
  }
  drawFinder(3, 3);
  drawFinder(m_size - 4, 3);
  drawFinder(3, m_size - 4);

  if (m_version > 1) {
    int numAlign = m_version / 7 + 2;
    int step = (m_version * 4 + numAlign * 2 + 1) / (numAlign * 2 - 2) * 2;
    std::vector<int> positions(numAlign);
    positions[0] = 6;
    for (int i = numAlign - 1, p = m_size - 7; i >= 1; i--, p -= step) {
      positions[i] = p;
    }
    for (int i = 0; i < numAlign; i++) {
      for (int j = 0; j < numAlign; j++) {
        bool corner = (i == 0 && j == 0) || (i == 0 && j == numAlign - 1) ||
                      (i == numAlign - 1 && j == 0);
        if (!corner) {
          drawAlignment(positions[i], positions[j]);
        }
      }
    }
  }
  drawFormatBits(0);  // reserves the area; drawn for real after masking
  drawVersion();
}

void QrCode::drawFinder(int cx, int cy)
{
  for (int dy = -4; dy <= 4; dy++) {
    for (int dx = -4; dx <= 4; dx++) {
      int x = cx + dx;
      int y = cy + dy;
      if (x >= 0 && x < m_size && y >= 0 && y < m_size) {
        int dist = max(abs(dx), abs(dy));
        setFunction(x, y, dist != 2 && dist != 4);
      }
    }
  }
}

void QrCode::drawAlignment(int cx, int cy)
{
  for (int dy = -2; dy <= 2; dy++) {
    for (int dx = -2; dx <= 2; dx++) {
      setFunction(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1);
    }
  }
}

void QrCode::drawFormatBits(int mask)
{
  // Level M is 00.
  int data = (0 << 3) | mask;
  int rem = data;
  for (int i = 0; i < 10; i++) {
    rem = (rem << 1) ^ ((rem >> 9) * 0x537);
  }
  int bits = ((data << 10) | rem) ^ 0x5412;

  for (int i = 0; i <= 5; i++) {
    setFunction(8, i, ((bits >> i) & 1) != 0);
  }
  setFunction(8, 7, ((bits >> 6) & 1) != 0);
  setFunction(8, 8, ((bits >> 7) & 1) != 0);
  setFunction(7, 8, ((bits >> 8) & 1) != 0);
  for (int i = 9; i < 15; i++) {
    setFunction(14 - i, 8, ((bits >> i) & 1) != 0);
  }
  for (int i = 0; i < 8; i++) {
    setFunction(m_size - 1 - i, 8, ((bits >> i) & 1) != 0);
  }
  for (int i = 8; i < 15; i++) {
    setFunction(8, m_size - 15 + i, ((bits >> i) & 1) != 0);
  }
  setFunction(8, m_size - 8, true);  // always dark
}

void QrCode::drawVersion()
{
  if (m_version < 7) {
    return;
  }
  int rem = m_version;
  for (int i = 0; i < 12; i++) {
    rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
  }
  long bits = ((long)m_version << 12) | rem;
  for (int i = 0; i < 18; i++) {
    bool dark = ((bits >> i) & 1) != 0;
    int a = m_size - 11 + i % 3;
    int b = i / 3;
    setFunction(a, b, dark);
    setFunction(b, a, dark);
  }
}

void QrCode::drawCodewords(const std::vector<unsigned char> &codewords)
{
  size_t i = 0;
  size_t totalBits = codewords.size() * 8;
  for (int right = m_size - 1; right >= 1; right -= 2) {
    if (right == 6) {
      right = 5;  // skips the vertical timing pattern
    }
    for (int vert = 0; vert < m_size; vert++) {
      for (int j = 0; j < 2; j++) {
        int x = right - j;
        bool upward = ((right + 1) & 2) == 0;
        int y = upward ? m_size - 1 - vert : vert;
        if (!m_isFunction[y * m_size + x] && i < totalBits) {
          m_modules[y * m_size + x] = (codewords[i >> 3] >> (7 - (i & 7))) & 1;
          i++;
        }
        // Remainder bits stay light.
      }
    }
  }
}

void QrCode::applyMask(int mask)
{
  for (int y = 0; y < m_size; y++) {
    for (int x = 0; x < m_size; x++) {
      bool invert;
      switch (mask) {
      case 0: invert = (x + y) % 2 == 0; break;
      case 1: invert = y % 2 == 0; break;
      case 2: invert = x % 3 == 0; break;
      case 3: invert = (x + y) % 3 == 0; break;
      case 4: invert = (x / 3 + y / 2) % 2 == 0; break;
      case 5: invert = x * y % 2 + x * y % 3 == 0; break;
      case 6: invert = (x * y % 2 + x * y % 3) % 2 == 0; break;
      default: invert = ((x + y) % 2 + x * y % 3) % 2 == 0; break;
      }
      if (invert && !m_isFunction[y * m_size + x]) {
        m_modules[y * m_size + x] ^= 1;
      }
    }
  }
}

// Rules 1 (runs), 2 (2x2 blocks) and 4 (balance) of the standard's mask
// evaluation; any mask decodes, this only picks an easier one to scan.
long QrCode::penalty() const
{
  long result = 0;
  for (int pass = 0; pass < 2; pass++) {
    for (int a = 0; a < m_size; a++) {
      int run = 0;
      int previous = -1;
      for (int b = 0; b < m_size; b++) {
        int module = pass == 0 ? m_modules[a * m_size + b] : m_modules[b * m_size + a];
        if (module == previous) {
          run++;
          if (run == 5) {
            result += 3;
          } else if (run > 5) {
            result++;
          }
        } else {
          previous = module;
          run = 1;
        }
      }
    }
  }
  for (int y = 0; y + 1 < m_size; y++) {
    for (int x = 0; x + 1 < m_size; x++) {
      int c = m_modules[y * m_size + x];
      if (c == m_modules[y * m_size + x + 1] && c == m_modules[(y + 1) * m_size + x] &&
          c == m_modules[(y + 1) * m_size + x + 1]) {
        result += 3;
      }
    }
  }
  long dark = 0;
  for (size_t i = 0; i < m_modules.size(); i++) {
    dark += m_modules[i];
  }
  long total = (long)m_modules.size();
  long k = (labs(dark * 20 - total * 10) + total - 1) / total - 1;
  result += max(k, 0L) * 10;
  return result;
}

HBITMAP QrCode::createBitmap(int maxPixels) const
{
  int modules = m_size + 8;
  int scale = max(1, maxPixels / modules);
  int pixels = modules * scale;

  BITMAPINFO info;
  ZeroMemory(&info, sizeof(info));
  info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  info.bmiHeader.biWidth = pixels;
  info.bmiHeader.biHeight = -pixels;  // top-down
  info.bmiHeader.biPlanes = 1;
  info.bmiHeader.biBitCount = 32;
  info.bmiHeader.biCompression = BI_RGB;
  void *bits = 0;
  HBITMAP bitmap = CreateDIBSection(NULL, &info, DIB_RGB_COLORS, &bits, NULL, 0);
  if (bitmap == NULL) {
    return NULL;
  }
  UINT32 *pixel = (UINT32 *)bits;
  for (int py = 0; py < pixels; py++) {
    for (int px = 0; px < pixels; px++) {
      int x = px / scale - 4;
      int y = py / scale - 4;
      bool dark = x >= 0 && y >= 0 && x < m_size && y < m_size && isDark(x, y);
      pixel[py * pixels + px] = dark ? 0x00000000 : 0x00FFFFFF;
    }
  }
  return bitmap;
}
