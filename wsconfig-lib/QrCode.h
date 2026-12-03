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

#ifndef __QRCODE_H__
#define __QRCODE_H__

#include "util/CommonHeader.h"

#include <string>
#include <vector>

//
// A QR code (ISO/IEC 18004) of a short text: byte mode, error correction
// level M, versions 1 to 20 (up to 666 bytes). Enough for the otpauth://
// address an authenticator app scans.
//
class QrCode
{
public:
  // Throws Exception if the text is too long.
  explicit QrCode(const std::string &text);

  // Modules per side, without the quiet zone.
  int getSize() const { return m_size; }
  bool isDark(int x, int y) const { return m_modules[y * m_size + x] != 0; }

  // A black-on-white bitmap with a 4-module quiet zone, as large as fits
  // in maxPixels (the caller deletes it).
  HBITMAP createBitmap(int maxPixels) const;

private:
  void setFunction(int x, int y, bool dark);
  void drawFunctionPatterns();
  void drawFinder(int cx, int cy);
  void drawAlignment(int cx, int cy);
  void drawFormatBits(int mask);
  void drawVersion();
  void drawCodewords(const std::vector<unsigned char> &codewords);
  void applyMask(int mask);
  long penalty() const;

  int m_version;
  int m_size;
  std::vector<unsigned char> m_modules;
  std::vector<unsigned char> m_isFunction;
};

#endif // __QRCODE_H__
