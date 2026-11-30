// Copyright (C) 2026 SecureVNC.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.

#ifndef __MINIJSON_H__
#define __MINIJSON_H__

#include <string>
#include <vector>
#include <map>
#include <stdexcept>
#include <cstdio>
#include <cstdlib>

//
// Minimal JSON (UTF-8 text in and out): the Share Proxy control channel and filesignatures.json.
// Objects, arrays, strings, numbers, true/false/null; depth and size limited.
//
class JsonValue
{
public:
  enum Type { NUL, BOOL, NUMBER, STRING, ARRAY, OBJECT };

  JsonValue() : m_type(NUL), m_bool(false), m_number(0) {}

  Type type() const { return m_type; }
  bool isObject() const { return m_type == OBJECT; }

  // Member access; a missing member reads as null.
  const JsonValue &operator[](const std::string &name) const
  {
    static const JsonValue nul;
    if (m_type != OBJECT) return nul;
    std::map<std::string, JsonValue>::const_iterator it = m_object.find(name);
    return it == m_object.end() ? nul : it->second;
  }
  const std::vector<JsonValue> &items() const { return m_array; }

  std::string str(const std::string &fallback = "") const { return m_type == STRING ? m_string : fallback; }
  bool boolean(bool fallback = false) const { return m_type == BOOL ? m_bool : fallback; }
  double number(double fallback = 0) const { return m_type == NUMBER ? m_number : fallback; }

  static JsonValue parse(const std::string &text)
  {
    size_t pos = 0;
    JsonValue v = parseValue(text, pos, 0);
    skipSpace(text, pos);
    if (pos != text.size()) throw std::runtime_error("trailing characters in JSON");
    return v;
  }

  // Writing: a JSON string literal for UTF-8 text.
  static std::string quote(const std::string &s)
  {
    std::string out = "\"";
    for (size_t i = 0; i < s.size(); i++) {
      unsigned char c = (unsigned char)s[i];
      switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          sprintf_s(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out += (char)c;
        }
      }
    }
    return out + "\"";
  }

private:
  static void skipSpace(const std::string &t, size_t &p)
  {
    while (p < t.size() && (t[p] == ' ' || t[p] == '\t' || t[p] == '\n' || t[p] == '\r')) p++;
  }

  static JsonValue parseValue(const std::string &t, size_t &p, int depth)
  {
    if (depth > 32) throw std::runtime_error("JSON nested too deeply");
    skipSpace(t, p);
    if (p >= t.size()) throw std::runtime_error("unexpected end of JSON");
    JsonValue v;
    char c = t[p];
    if (c == '{') {
      v.m_type = OBJECT;
      p++;
      skipSpace(t, p);
      if (p < t.size() && t[p] == '}') { p++; return v; }
      for (;;) {
        skipSpace(t, p);
        if (p >= t.size() || t[p] != '"') throw std::runtime_error("JSON object key expected");
        std::string key = parseString(t, p);
        skipSpace(t, p);
        if (p >= t.size() || t[p] != ':') throw std::runtime_error("':' expected in JSON");
        p++;
        v.m_object[key] = parseValue(t, p, depth + 1);
        skipSpace(t, p);
        if (p < t.size() && t[p] == ',') { p++; continue; }
        if (p < t.size() && t[p] == '}') { p++; return v; }
        throw std::runtime_error("',' or '}' expected in JSON");
      }
    }
    if (c == '[') {
      v.m_type = ARRAY;
      p++;
      skipSpace(t, p);
      if (p < t.size() && t[p] == ']') { p++; return v; }
      for (;;) {
        v.m_array.push_back(parseValue(t, p, depth + 1));
        skipSpace(t, p);
        if (p < t.size() && t[p] == ',') { p++; continue; }
        if (p < t.size() && t[p] == ']') { p++; return v; }
        throw std::runtime_error("',' or ']' expected in JSON");
      }
    }
    if (c == '"') {
      v.m_type = STRING;
      v.m_string = parseString(t, p);
      return v;
    }
    if (t.compare(p, 4, "true") == 0) { v.m_type = BOOL; v.m_bool = true; p += 4; return v; }
    if (t.compare(p, 5, "false") == 0) { v.m_type = BOOL; v.m_bool = false; p += 5; return v; }
    if (t.compare(p, 4, "null") == 0) { p += 4; return v; }
    size_t start = p;
    while (p < t.size() && (isdigit((unsigned char)t[p]) || t[p] == '-' || t[p] == '+' || t[p] == '.' || t[p] == 'e' || t[p] == 'E')) p++;
    if (p == start) throw std::runtime_error("invalid JSON value");
    v.m_type = NUMBER;
    v.m_number = strtod(t.substr(start, p - start).c_str(), 0);
    return v;
  }

  static void appendUtf8(std::string &out, unsigned int cp)
  {
    if (cp < 0x80) out += (char)cp;
    else if (cp < 0x800) { out += (char)(0xC0 | (cp >> 6)); out += (char)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) { out += (char)(0xE0 | (cp >> 12)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F)); }
    else { out += (char)(0xF0 | (cp >> 18)); out += (char)(0x80 | ((cp >> 12) & 0x3F)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F)); }
  }

  static std::string parseString(const std::string &t, size_t &p)
  {
    std::string out;
    p++; // opening quote
    while (p < t.size()) {
      char c = t[p++];
      if (c == '"') return out;
      if (c != '\\') { out += c; continue; }
      if (p >= t.size()) break;
      char e = t[p++];
      switch (e) {
      case '"': out += '"'; break;
      case '\\': out += '\\'; break;
      case '/': out += '/'; break;
      case 'b': out += '\b'; break;
      case 'f': out += '\f'; break;
      case 'n': out += '\n'; break;
      case 'r': out += '\r'; break;
      case 't': out += '\t'; break;
      case 'u': {
        if (p + 4 > t.size()) throw std::runtime_error("bad \\u escape");
        unsigned int cp = (unsigned int)strtoul(t.substr(p, 4).c_str(), 0, 16);
        p += 4;
        if (cp >= 0xD800 && cp <= 0xDBFF && p + 6 <= t.size() && t[p] == '\\' && t[p + 1] == 'u') {
          unsigned int lo = (unsigned int)strtoul(t.substr(p + 2, 4).c_str(), 0, 16);
          if (lo >= 0xDC00 && lo <= 0xDFFF) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            p += 6;
          }
        }
        appendUtf8(out, cp);
        break;
      }
      default:
        throw std::runtime_error("bad escape in JSON string");
      }
    }
    throw std::runtime_error("unterminated JSON string");
  }

  Type m_type;
  bool m_bool;
  double m_number;
  std::string m_string;
  std::vector<JsonValue> m_array;
  std::map<std::string, JsonValue> m_object;
};

#endif // __MINIJSON_H__
