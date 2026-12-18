#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
source .venv/bin/activate

pkill -f "dashboard.server_api" || true
python3 -m dashboard.server_api &
API_PID=$!

trap "kill $API_PID 2>/dev/null || true; exit 0" INT TERM

sleep 2
echo "SOC Dashboard : http://127.0.0.1:8088/"
echo "Metrics Feed  : http://127.0.0.1:8088/metrics"
echo "Streaming live telemetry (Ctrl+C to stop both)..."
python3 iot/live_stream.py
