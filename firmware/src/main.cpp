#include <Arduino.h>
#include <DHT.h>
#include "telemetry_signing.h"

// Hardware configuration for ESP32 DevKit + DHT22.
// Change DHT_PIN if your eventual wiring uses another GPIO.
constexpr uint8_t DHT_PIN = 4;
constexpr uint8_t DHT_TYPE = DHT22;

constexpr char DEVICE_ID[] = "esp32-sensor-001";
constexpr unsigned long SERIAL_BAUD = 115200;

DHT dht(DHT_PIN, DHT_TYPE);

void setup() {
  Serial.begin(SERIAL_BAUD);
  delay(500);

  Serial.println();
  Serial.println("Zero Trust IoT sensor starting");
  Serial.print("Device ID: ");
  Serial.println(DEVICE_ID);

  dht.begin();
}

void loop() {
  const float temperatureC = dht.readTemperature();
  const float humidityPercent = dht.readHumidity();

  if (isnan(temperatureC) || isnan(humidityPercent)) {
    Serial.println("DHT22 read failed; no telemetry sent");
  } else {
    Serial.printf(
      "Temperature: %.2f C, Humidity: %.2f %%\n",
      temperatureC,
      humidityPercent
    );
  }

  delay(5000);
}
