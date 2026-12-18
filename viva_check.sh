#!/usr/bin/env bash
set -e

echo "=== 1. Active NetworkPolicies ==="
kubectl get networkpolicy -A --no-headers | wc -l

echo "=== 2. seg-iot Pods ==="
kubectl get pods -n seg-iot

echo "=== 3. Receiver Patch Verification ==="
kubectl exec -n seg-iot deploy/zero-trust-event-receiver -- sed -n '52p' /app/event_receiver.py

echo "=== 4. Unit Tests ==="
python3 -m unittest discover -s security -p "test_*.py" -t .

echo "=== 5. Git Status ==="
git status -s
echo "=== VIVA CHECK COMPLETE ==="
