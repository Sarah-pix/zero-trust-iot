#include <Arduino.h>
#include <ArduinoJson.h>
#include "telemetry_signing.h"

void setup() {
  Serial.begin(115200);
  JsonDocument doc;
  doc["device_id"] = "esp32-sensor-001";
  doc["timestamp"] = "2026-10-16T00:00:00Z";
  doc["temperature_c"] = 25.0;
  doc["humidity_percent"] = 50.0;
  doc["battery_percent"] = 90.0;
  String canonical;
  if (!canonicalJson(doc.as<JsonVariantConst>(), canonical)) {
    Serial.println("CANONICAL_JSON_FAILED"); return;
  }
  const uint8_t dummyKey[32] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31};
  String signature;
  String challenge = "abababababababababababababababababababababababababababababababab";
  if (!signTelemetry("esp32-sensor-001", challenge, canonical, dummyKey, sizeof(dummyKey), signature)) {
    Serial.println("SIGNATURE_FAILED"); return;
  }
  Serial.print("CANONICAL_JSON="); Serial.println(canonical);
  Serial.print("SIGNATURE="); Serial.println(signature);
}
void loop() {}
