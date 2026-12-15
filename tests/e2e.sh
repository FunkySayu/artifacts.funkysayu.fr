#!/usr/bin/env bash
# End-to-end test against a mock-auth instance ($B, default 127.0.0.1:8090;
# tests/run.sh passes B=http://127.0.0.1:$PORT).
# The push surface is MCP only (/mcp, Streamable HTTP); bearer tokens cannot be
# minted without a real IdP, so this suite covers the browser gallery + the
# MCP auth gating (401/406/400). Tool-level coverage lives in
# tests/test_app.py (in-process, stubbed bearer auth).
set -u
B=${B:-http://127.0.0.1:8090}
J=/tmp/aiart-cookies.txt
PASS=0; FAIL=0
check() { # name expected actual
  if [[ "$3" == *"$2"* ]]; then PASS=$((PASS+1)); echo "PASS: $1";
  else FAIL=$((FAIL+1)); echo "FAIL: $1 (expected '$2' got '$3')"; fi
}

echo "== unauthenticated browser is redirected to /login =="
R=$(curl -s -o /dev/null -w "%{http_code} %{redirect_url}" $B/)
check "redirect to login" "302" "$R"; check "login target" "/login" "$R"

echo "== mock login =="
curl -s -c $J -o /dev/null "$B/mock/login?username=alice"
R=$(curl -s -b $J -o /dev/null -w "%{http_code}" $B/)
check "index ok" "200" "$R"

echo "== old push surfaces are gone =="
# Checked with a session: anonymous requests are login-gated (302) by the
# middleware before routing, so only a signed-in request proves the routes
# themselves are gone (404).
R=$(curl -s -b $J -o /dev/null -w "%{http_code}" $B/api/artifacts)
check "api list 404" "404" "$R"
R=$(curl -s -b $J -o /dev/null -w "%{http_code}" $B/tokens)
check "tokens page 404" "404" "$R"

echo "== MCP endpoint requires a bearer token =="
R=$(curl -s -o /dev/null -w "%{http_code}" -X POST $B/mcp \
  -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
check "no bearer -> 401" "401" "$R"
R=$(curl -s -D - -o /dev/null -X POST $B/mcp \
  -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
check "401 carries WWW-Authenticate" "WWW-Authenticate: Bearer" "$R"

echo "== MCP transport requirements =="
R=$(curl -s -o /dev/null -w "%{http_code}" -X POST $B/mcp \
  -H "Authorization: Bearer not-a-real-token" \
  -H "Content-Type: application/json" -H "Accept: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
# Wrong Accept (missing text/event-stream) is rejected before auth runs.
check "wrong Accept -> 406" "406" "$R"

echo "== browser gallery still works =="
printf '<!doctype html><html><head><title>R</title></head><body><h1>Hello</h1></body></html>' > /tmp/report.html
R=$(curl -s -b $J -X POST $B/upload -F "file=@/tmp/report.html;type=text/html" -F "title=UI upload" -o /dev/null -w "%{http_code} %{redirect_url}")
check "upload redirects to view" "302 /a/" "$R"
UID_URL=$(echo "$R" | sed 's/.*302 //')
R=$(curl -s -b $J "$UID_URL")
check "view shows artifact" "UI upload" "$R"
R=$(curl -s -b $J "$UID_URL/raw")
check "raw serves html" "<h1>Hello</h1>" "$R"
R=$(curl -s -b $J -D - -o /dev/null "$UID_URL/raw")
check "raw sandbox CSP" "sandbox" "$R"
R=$(curl -s -b $J "$UID_URL/iframe")
check "iframe served" "<h1>Hello</h1>" "$R"

echo "== healthz =="
R=$(curl -s $B/healthz)
check "healthz ok" '"status"' "$R"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]