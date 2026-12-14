#!/usr/bin/env bash
# Boots a mock-auth instance on :8090, runs tests/e2e.sh against it, then stops it.
set -u
cd "$(dirname "$0")/.."
pkill -f "[.]venv/bin/python -m uvicorn app.main" 2>/dev/null
sleep 1
rm -rf /tmp/ai-artifacts-test-data
export AUTH_MODE=mock SECRET_KEY=devtest OPENWEBUI_HMAC_SECRET=sup3rsecret DATA_DIR=/tmp/ai-artifacts-test-data
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8090 > /tmp/aiart.log 2>&1 &
SRV=$!
for i in $(seq 1 40); do
  if curl -sf http://127.0.0.1:8090/healthz >/dev/null; then ok=1; break; fi
  if ! kill -0 $SRV 2>/dev/null; then echo "SERVER DIED EARLY:"; cat /tmp/aiart.log; exit 1; fi
  sleep 0.5
done
if [ "${ok:-}" != 1 ]; then echo "SERVER TIMEOUT:"; cat /tmp/aiart.log; kill $SRV 2>/dev/null; exit 1; fi
OWUI_SECRET=sup3rsecret bash tests/e2e.sh
RC=$?
kill $SRV 2>/dev/null
exit $RC
