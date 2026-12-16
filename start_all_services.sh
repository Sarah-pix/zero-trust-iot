#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
export PY=$( [ -x .venv/bin/python3 ] && echo .venv/bin/python3 || ( [ -x venv/bin/python3 ] && echo venv/bin/python3 || echo python3 ) )

echo "[1/5] Starting Main Security Dashboard (http://127.0.0.1:8000/)..."
fuser -k 8000/tcp 2>/dev/null || true
nohup "$PY" monitoring/dashboard/server.py > /tmp/main_dashboard.log 2>&1 &

echo "[2/5] Starting Research Control Plane (http://127.0.0.1:8090/)..."
pkill -f research_dashboard_bridge.py || true
nohup "$PY" security/research_dashboard_bridge.py > /tmp/research_bridge.log 2>&1 &

echo "[3/5] Starting Unified Zero Trust Master Gateway (http://127.0.0.1:8095/ingest)..."
pkill -f zt_master_gateway.py || true
nohup "$PY" security/zt_master_gateway.py > /tmp/zt_master_gateway.log 2>&1 &

echo "[4/5] Restoring clean SAFE baseline on K3s pod quarantine-test..."
"$PY" security/self_healing_orchestrator.py > /dev/null

sleep 1
echo "[5/5] Verifying All Endpoints & Audit Chain..."
curl -s -o /dev/null -w "Main Dashboard (8000): %{http_code}\n" http://127.0.0.1:8000/api/snapshot
curl -s -o /dev/null -w "Research Bridge (8090): %{http_code}\n" http://127.0.0.1:8090/
kubectl get pod quarantine-test -n seg-iot --show-labels
echo "=== ALL ZERO TRUST IOT SERVICES READY ==="
