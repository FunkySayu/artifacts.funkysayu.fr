#!/usr/bin/env bash
# Boots a mock-auth instance on :$PORT (default 8096; override via PORT=...),
# runs the in-process suite plus tests/e2e.sh (curl, live server) against it,
# then stops it.
set -u
cd "$(dirname "$0")/.."
rm -rf /tmp/ai-artifacts-test-data
export AUTH_MODE=mock SECRET_KEY=devtest DATA_DIR=/tmp/ai-artifacts-test-data

PORT=${PORT:-8096}

echo "== in-process suite (ASGI transport, no sockets) =="
.venv/bin/python tests/test_app.py || exit 1

echo
echo "== live-server e2e suite =="
pkill -f "[.]venv/bin/python -m uvicorn app.main" 2>/dev/null
sleep 1
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port $PORT > /tmp/aiart.log 2>&1 &
SRV=$!
# Readiness probe: prefer curl, fall back to python/urllib (some sandboxes
# block loopback for curl but not for the app's own client).
probe() {
  if command -v curl >/dev/null 2>&1; then
    curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && return 0
  fi
  .venv/bin/python - "$PORT" <<'PY' >/dev/null 2>&1
import sys, urllib.request
urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/healthz", timeout=2)
PY
}
ok=
for i in $(seq 1 40); do
  if probe; then ok=1; break; fi
  if ! kill -0 $SRV 2>/dev/null; then echo "SERVER DIED EARLY:"; cat /tmp/aiart.log; exit 1; fi
  sleep 0.5
done
if [ "${ok:-}" != 1 ]; then echo "SERVER TIMEOUT:"; cat /tmp/aiart.log; kill $SRV 2>/dev/null; exit 1; fi
B=http://127.0.0.1:$PORT bash tests/e2e.sh
RC=$?
kill $SRV 2>/dev/null
exit $RC