#!/usr/bin/env bash
# End-to-end test against a mock-auth instance on 127.0.0.1:8090
set -u
B=http://127.0.0.1:8090
J=/tmp/aiart-cookies.txt
PASS=0; FAIL=0
check() { # name expected actual
  if [[ "$3" == *"$2"* ]]; then PASS=$((PASS+1)); echo "PASS: $1";
  else FAIL=$((FAIL+1)); echo "FAIL: $1 (expected '$2' got '$3')"; fi
}

echo "== unauthenticated browser is redirected to /login =="
R=$(curl -s -o /dev/null -w "%{http_code} %{redirect_url}" $B/)
check "redirect to login" "302" "$R"; check "login target" "/login" "$R"

echo "== unauthenticated API is 401 JSON =="
R=$(curl -s $B/api/artifacts)
check "api 401" "Not authenticated" "$R"

echo "== mock login =="
curl -s -c $J -o /dev/null "$B/mock/login?username=alice"
R=$(curl -s -b $J $B/api/whoami)
check "whoami alice" '"alice"' "$R"

echo "== create API token via UI form =="
TOKEN=$(curl -s -b $J -X POST $B/tokens/create -d "name=test" -o /dev/null -w "%{redirect_url}" | sed 's/.*new_token=//')
check "token issued" "art_" "$TOKEN"

echo "== push HTML (raw body) =="
printf '<!doctype html><html><head><title>R</title></head><body><h1>Hello</h1></body></html>' > /tmp/report.html
R=$(curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: text/html" --data-binary @/tmp/report.html "$B/api/artifacts?title=Test report")
check "upload ok" '"ok": true' "$R"
check "upload 201 html" "text/html" "$R"
AID=$(echo "$R" | python3 -c 'import sys,json;print(json.load(sys.stdin)["artifact"]["uid"])')
echo "uid=$AID"

echo "== push markdown with short name + tags =="
printf '# Notes\n\n```py\nprint("hi")\n```\n\n- a\n- b\n' > /tmp/notes.md
R=$(curl -s -H "Authorization: Bearer $TOKEN" -F "file=@/tmp/notes.md;type=text/markdown" -F "title=Notes" -F "short_name=q3-notes" -F "tags=reports, q3" "$B/api/artifacts")
check "markdown ok" '"ok": true' "$R"
check "short_name kept" '"short_name": "q3-notes"' "$R"

echo "== duplicate short name rejected =="
R=$(curl -s -H "Authorization: Bearer $TOKEN" -F "file=@/tmp/notes.md;type=text/markdown" -F "short_name=q3-notes" "$B/api/artifacts")
check "dup 400" "already taken" "$R"

echo "== invalid short name rejected =="
R=$(curl -s -H "Authorization: Bearer $TOKEN" -F "file=@/tmp/notes.md;type=text/markdown" -F "short_name=ab" "$B/api/artifacts")
check "short<3 rejected" "at least 3 characters" "$R"

echo "== truncated HTML rejected (422) =="
printf '<html><body><div><p>oops' > /tmp/broken.html
R=$(curl -s -w "\n%{http_code}" -H "Authorization: Bearer $TOKEN" -H "Content-Type: text/html" --data-binary @/tmp/broken.html "$B/api/artifacts")
check "truncated html 422" "422" "$R"
check "truncated html msg" "truncated" "$R"

echo "== unbalanced markdown rejected =="
printf '# T\n```py\ncode\n' > /tmp/bad.md
R=$(curl -s -w "\n%{http_code}" -H "Authorization: Bearer $TOKEN" -H "Content-Type: text/markdown" --data-binary @/tmp/bad.md "$B/api/artifacts")
check "bad md 422" "422" "$R"

echo "== empty file rejected =="
: > /tmp/empty.txt
R=$(curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: text/plain" --data-binary @/tmp/empty.txt "$B/api/artifacts")
check "empty rejected" "Empty artifact" "$R"

echo "== fake png rejected (magic byte check) =="
printf 'this is not a png' > /tmp/fake.png
R=$(curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: image/png" --data-binary @/tmp/fake.png "$B/api/artifacts")
check "fake png rejected" "magic bytes" "$R"

echo "== real png accepted =="
python3 - <<'EOF'
from PIL import Image
Image.new("RGB",(40,30),(30,60,90)).save("/tmp/img.png")
EOF
R=$(curl -s -H "Authorization: Bearer $TOKEN" -F "file=@/tmp/img.png" -F "title=Chart" "$B/api/artifacts")
check "png ok" '"mime_type": "image/png"' "$R"

echo "== JSON push =="
R=$(curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"content":"# hi","mime_type":"text/markdown","title":"json push","tags":["a"]}' "$B/api/artifacts")
check "json push ok" '"mime_type": "text/markdown"' "$R"

echo "== bad JSON content rejected =="
R=$(curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"content":"{oops","mime_type":"application/json"}' "$B/api/artifacts")
check "bad json rejected" "Invalid JSON" "$R"

echo "== views =="
R=$(curl -s -b $J -o /dev/null -w "%{http_code}" "$B/a/$AID")
check "view by uid" "200" "$R"
R=$(curl -s -b $J -o /dev/null -w "%{http_code}" "$B/q3-notes")
check "view by short name" "200" "$R"
R=$(curl -s -b $J "$B/q3-notes")
check "view content" "q3-notes" "$R"
R=$(curl -s -b $J "$B/a/$AID/raw")
check "raw html" "<h1>Hello</h1>" "$R"
R=$(curl -s -b $J -D - -o /dev/null "$B/a/$AID/raw")
check "raw sandbox CSP" "sandbox" "$R"
R=$(curl -s -b $J "$B/a/$AID/iframe")
check "iframe served" "<h1>Hello</h1>" "$R"

echo "== short name collision with reserved =="
R=$(curl -s "$B/tokens" -b $J -o /dev/null -w "%{http_code}")
check "tokens page not shadowed by short route" "200" "$R"

echo "== scope list =="
R=$(curl -s -H "Authorization: Bearer $TOKEN" "$B/api/artifacts?scope=mine")
check "list ok" '"artifacts"' "$R"
R=$(curl -s -H "Authorization: Bearer $TOKEN" "$B/api/artifacts?q=q3")
check "search ok" "Notes" "$R"

echo "== second user isolation =="
J2=/tmp/aiart-cookies2.txt
curl -s -c $J2 -o /dev/null "$B/mock/login?username=bob"
R=$(curl -s -b $J2 "$B/api/artifacts?scope=mine")
check "bob sees none of own" '"artifacts": []' "$R"
R=$(curl -s -b $J2 "$B/api/artifacts?scope=all")
check "bob sees public" "Test report" "$R"

# private artifact by alice, bob cannot view
R=$(curl -s -H "Authorization: Bearer $TOKEN" -F "file=@/tmp/notes.md;type=text/markdown" -F "visibility=private" -F "title=Secret" "$B/api/artifacts")
PUID=$(echo "$R" | python3 -c 'import sys,json;print(json.load(sys.stdin)["artifact"]["uid"])')
R=$(curl -s -b $J2 -o /dev/null -w "%{http_code}" "$B/a/$PUID")
check "private hidden from bob (403)" "403" "$R"
R=$(curl -s -b $J2 "$B/api/artifacts?scope=all")
if [[ "$R" != *"Secret"* ]]; then PASS=$((PASS+1)); echo "PASS: private absent from all-list"; else FAIL=$((FAIL+1)); echo "FAIL: private leaked"; fi

echo "== bob cannot delete alice artifact =="
R=$(curl -s -X DELETE -b $J2 "$B/api/artifacts/$AID")
check "delete forbidden" "Only the owner" "$R"

echo "== update metadata =="
R=$(curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"short_name":"hello-report","tags":["x"]}' "$B/api/artifacts/$AID/update")
check "update ok" '"hello-report"' "$R"
R=$(curl -s -b $J -o /dev/null -w "%{http_code}" "$B/hello-report")
check "new short works" "200" "$R"

echo "== check-short endpoint =="
R=$(curl -s -H "Authorization: Bearer $TOKEN" "$B/api/check-short?name=hello-report")
check "check-short taken" '"available": false' "$R"
R=$(curl -s -H "Authorization: Bearer $TOKEN" "$B/api/check-short?name=fresh-name")
check "check-short free" '"available": true' "$R"

echo "== OWUI HMAC header auth =="
R=$(curl -s -H "Authorization: Bearer $TOKEN" "$B/api/artifacts" -o /dev/null -w "%{http_code}")
check "bearer still works" "200" "$R"
# bad signature must be rejected
R=$(curl -s "$B/api/whoami" -H "X-Owui-User: mallory" -H "X-Owui-Timestamp: $(date +%s)" -H "X-Owui-Signature: deadbeef")
check "bad signature rejected" "Not authenticated" "$R"
# valid signature authenticates as that user (secret from env OPENWEBUI_HMAC_SECRET)
if [[ -n "${OWUI_SECRET:-}" ]]; then
  TS=$(date +%s)
  SIG=$(python3 -c "import hmac,hashlib;print(hmac.new('$OWUI_SECRET'.encode(),b'carol\n$TS',hashlib.sha256).hexdigest())")
  R=$(curl -s "$B/api/whoami" -H "X-Owui-User: carol" -H "X-Owui-Timestamp: $TS" -H "X-Owui-Signature: $SIG")
  check "valid hmac header auth" '"carol"' "$R"
  # and carol can push as herself
  R=$(curl -s "$B/api/artifacts" -H "X-Owui-User: carol" -H "X-Owui-Timestamp: $TS" -H "X-Owui-Signature: $SIG" -o /dev/null -w "%{http_code}")
  check "carol can list" "200" "$R"
fi

echo "== delete (owner) =="
R=$(curl -s -X DELETE -H "Authorization: Bearer $TOKEN" "$B/api/artifacts/$AID")
check "delete ok" '"ok": true' "$R"
R=$(curl -s -o /dev/null -w "%{http_code}" -b $J "$B/a/$AID")
check "gone after delete" "404" "$R"

echo
echo "RESULT: $PASS passed, $FAIL failed"
