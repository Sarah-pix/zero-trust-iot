#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include <mbedtls/md.h>
#include <algorithm>
#include <vector>

// Match Python json.dumps(payload, sort_keys=True,
// separators=(",", ":"), allow_nan=False).
inline bool canonicalJson(JsonVariantConst payload, String &output) {
  if (!payload.is<JsonObjectConst>()) {
    return false;
  }

  JsonObjectConst object = payload.as<JsonObjectConst>();
  std::vector<String> keys;

  for (JsonPairConst pair : object) {
    keys.push_back(pair.key().c_str());
  }

  std::sort(keys.begin(), keys.end(),
    [](const String &a, const String &b) {
      return a < b;
    });

  JsonDocument canonical;
  JsonObject sorted = canonical.to<JsonObject>();

  for (const String &key : keys) {
    JsonVariantConst value = object[key];
    if (value.is<float>() && !isfinite(value.as<float>())) {
      return false;
    }
    sorted[key] = value;
  }

  output = "";
  return serializeJson(sorted, output) > 0;
}

inline bool sha256Hex(const uint8_t *data, size_t length, String &hex) {
  uint8_t digest[32];

  if (mbedtls_md(
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
        data, length, digest) != 0) {
    return false;
  }

  static const char digits[] = "0123456789abcdef";
  hex = "";
  for (uint8_t byte : digest) {
    hex += digits[byte >> 4];
    hex += digits[byte & 0x0F];
  }
  return true;
}

inline bool signTelemetry(
    const String &deviceId,
    const String &challenge,
    const String &canonicalPayload,
    const uint8_t *key,
    size_t keyLength,
    String &signature) {
  if (deviceId.isEmpty() || challenge.isEmpty() ||
      key == nullptr || keyLength < 32) {
    return false;
  }

  String payloadDigest;
  if (!sha256Hex(
        reinterpret_cast<const uint8_t *>(canonicalPayload.c_str()),
        canonicalPayload.length(), payloadDigest)) {
    return false;
  }

  String message = deviceId + ":" + challenge + ":" + payloadDigest;
  uint8_t digest[32];

  if (mbedtls_md_hmac(
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
        key, keyLength,
        reinterpret_cast<const uint8_t *>(message.c_str()),
        message.length(), digest) != 0) {
    return false;
  }

  static const char digits[] = "0123456789abcdef";
  signature = "";
  for (uint8_t byte : digest) {
    signature += digits[byte >> 4];
    signature += digits[byte & 0x0F];
  }

  return true;
}
