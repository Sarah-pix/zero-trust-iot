#pragma once

// Copy to device_config.h for local development.
// Keep device_config.h out of Git.
// Never place private keys or HMAC secrets in this file.

#define WIFI_SSID "YOUR_WIFI_SSID"
#define WIFI_PASSWORD "YOUR_WIFI_PASSWORD"

// Configure this only after the private gateway is established.
// Do not expose the Kubernetes receiver publicly.
#define GATEWAY_HOST "YOUR_PRIVATE_GATEWAY_HOST"
#define GATEWAY_PORT 18443

#define DEVICE_ID "esp32-sensor-001"
#define DHT_PIN 4
