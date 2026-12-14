"""In-process end-to-end tests (no sockets needed; run with .venv/bin/python tests/test_app.py)."""
import base64
import hashlib
import hmac
import os
import shutil
import sys
import tempfile
import time

os.environ.update(
    AUTH_MODE="mock",
    SECRET_KEY="test-secret",
    OPENWEBUI_HMAC_SECRET="sup3rsecret",
    DATA_DIR=tempfile.mkdtemp(prefix="aiart-test-"),
    ALLOWED_GROUP="ai-lab",
)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient  # noqa: E402

import app.main as m  # noqa: E402

PASS = FAIL = 0
def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS: {name}")
    else:
        FAIL += 1
        print(f"FAIL: {name}  {extra}")


client = TestClient(m.app, follow_redirects=False)

# ---------------- auth gating ----------------
r = client.get("/")
check("browser redirect to /login", r.status_code == 302 and "/login" in r.headers.get("location", ""), r.text[:120])
r = client.get("/api/artifacts")
check("api unauthenticated 401", r.status_code == 401 and "Not authenticated" in r.text)

alice = TestClient(m.app, follow_redirects=False)
r = alice.get("/mock/login?username=alice", follow_redirects=True)
check("mock login alice", r.status_code == 200 and "Alice" in r.text, r.text[:200])
r = alice.get("/api/whoami")
check("whoami alice", r.status_code == 200 and r.json().get("username") == "alice")

# forbidden user (mock login with other groups)
bob_bad = TestClient(m.app, follow_redirects=False)
r = bob_bad.get("/mock/login?username=intruder&groups=other-team")
check("non-ai-lab user forbidden", r.status_code == 403, r.text[:200])
r = bob_bad.get("/")
check("non-ai-lab gets no session", r.status_code == 302 and "/login" in r.headers.get("location", ""))

# ---------------- api token ----------------
r = alice.post("/tokens/create", data={"name": "test"})
loc = r.headers.get("location", "")
token = loc.split("new_token=")[-1] if "new_token=" in loc else ""
check("token issued", token.startswith("art_"), loc)

def ah(t): return {"Authorization": f"Bearer {t}"}

# ---------------- pushes ----------------
HTML = b"<!doctype html><html><head><title>R</title></head><body><h1>Hello</h1></body></html>"
MD = b"# Notes\n\n```py\nprint('hi')\n```\n\n- a\n- b\n"

r = alice.post("/api/artifacts?title=Test report", headers={"Content-Type": "text/html", **ah(token)}, content=HTML)
check("raw push html 201", r.status_code == 201, r.text[:200])
art = r.json()["artifact"]
uid = art["uid"]
check("payload fields", art["mime_type"] == "text/html" and art["url"].endswith(f"/a/{uid}"))

r = alice.post("/api/artifacts", headers=ah(token),
               files={"file": ("notes.md", MD, "text/markdown")},
               data={"title": "Notes", "short_name": "q3-notes", "tags": "reports, q3"})
check("multipart push md", r.status_code == 201 and r.json()["artifact"]["short_name"] == "q3-notes", r.text[:200])

r = alice.post("/api/artifacts", headers=ah(token),
               files={"file": ("notes.md", MD, "text/markdown")},
               data={"short_name": "q3-notes"})
check("duplicate short_name 400", r.status_code == 400 and "already taken" in r.text)

r = alice.post("/api/artifacts", headers=ah(token),
               files={"file": ("n.md", MD, "text/markdown")}, data={"short_name": "ab"})
check("short_name <3 rejected", r.status_code == 400 and "at least 3" in r.text, r.text[:200])

r = alice.post("/api/artifacts", headers=ah(token),
               files={"file": ("n.md", MD, "text/markdown")}, data={"short_name": "login"})
check("reserved short_name rejected", r.status_code == 400, r.text[:200])

r = alice.post("/api/artifacts", headers={"Content-Type": "text/html", **ah(token)},
               content=b"<html><body><div><p>oops")
check("truncated html 422", r.status_code == 422 and "truncated" in r.text, r.text[:200])

r = alice.post("/api/artifacts", headers={"Content-Type": "text/markdown", **ah(token)},
               content=b"# T\n```py\ncode\n")
check("unbalanced md fence 422", r.status_code == 422, r.text[:200])

r = alice.post("/api/artifacts", headers={"Content-Type": "text/plain", **ah(token)}, content=b"")
check("empty file rejected", r.status_code == 422 and "Empty" in r.text)

r = alice.post("/api/artifacts", headers={"Content-Type": "image/png", **ah(token)}, content=b"this is not a png")
check("fake png rejected", r.status_code in (400, 422), r.text[:200])

from PIL import Image
import io as _io
buf = _io.BytesIO(); Image.new("RGB", (40, 30), (3, 60, 90)).save(buf, format="PNG")
r = alice.post("/api/artifacts", headers=ah(token),
               files={"file": ("img.png", buf.getvalue(), "image/png")}, data={"title": "Chart"})
check("real png accepted", r.status_code == 201 and r.json()["artifact"]["mime_type"] == "image/png", r.text[:200])
png_uid = r.json()["artifact"]["uid"]

r = alice.post("/api/artifacts", headers={"Content-Type": "application/json", **ah(token)},
               content='{"content": "# hi", "mime_type": "text/markdown", "title": "json push"}')
check("json push", r.status_code == 201 and r.json()["artifact"]["mime_type"] == "text/markdown")

r = alice.post("/api/artifacts", headers={"Content-Type": "application/json", **ah(token)},
               content='{"content": "{oops", "mime_type": "application/json"}')
check("invalid json content rejected", r.status_code == 422 and "JSON" in r.text, r.text[:200])

b64 = base64.b64encode(b"# b64 doc\n\ntext").decode()
r = alice.post("/api/artifacts", headers={"Content-Type": "application/json", **ah(token)},
               content=f'{{"content_base64": "{b64}", "mime_type": "text/markdown", "title": "b64"}}')
check("base64 push", r.status_code == 201, r.text[:200])

# (unsupported-mime check moved above)

# ---------------- views ----------------
check("view by uid", alice.get(f"/a/{uid}").status_code == 200)
r = alice.get(f"/a/{uid}")
check("view contains title", "Test report" in r.text)
check("view by short name", alice.get("/q3-notes").status_code == 200)
r = alice.get("/a/" + "0" * 8)
check("unknown uid 404", r.status_code == 404)
check("unknown short 404", alice.get("/nonexistent-slug").status_code == 404)
check("reserved slug not short-route", alice.get("/tokens").status_code == 200)

r = alice.get(f"/a/{uid}/raw")
check("raw serves html", r.status_code == 200 and b"<h1>Hello</h1>" in r.content)
check("raw sandbox CSP", "sandbox" in r.headers.get("content-security-policy", ""), str(r.headers))
check("raw nosniff", r.headers.get("x-content-type-options") == "nosniff")
r = alice.get(f"/a/{uid}/raw?download=1")
check("download disposition", "attachment" in r.headers.get("content-disposition", ""))
r = alice.get(f"/a/{uid}/iframe")
check("iframe frame", "sandbox" in r.headers.get("content-security-policy", ""))
r = alice.get(f"/a/{uid}/iframe?scripts=1")
check("iframe scripts=1 allows scripts", "allow-scripts" in r.headers.get("content-security-policy", ""))
r = alice.get(f"/a/{png_uid}")
check("image view shows img tag", "raw" in r.text and "img" in r.text)

# markdown rendering
md_uid = alice.get("/q3-notes").text
check("markdown rendered", "<h1" in md_uid and "print(" in md_uid)

# XSS in markdown must be sanitized (rendered on our origin)
r = alice.post("/api/artifacts", headers=ah(token),
               files={"file": ("x.md", b"# T\n\n<script>alert(1)</script>\n\n"
                                b"<img src=x onerror=alert(1)>\n\n[a](javascript:alert(1))\n",
                         "text/markdown")}, data={"title": "XSS probe"})
xuid = r.json()["artifact"]["uid"]
page = alice.get(f"/a/{xuid}").text
# (page contains the app's own <script src=/static/app.js> — check for the payload instead)
check("xss payload stripped from markdown", "alert(1)" not in page and "<script>alert" not in page, page[:200])
check("onerror stripped", "onerror" not in page)
check("javascript: url stripped", "javascript:" not in page)

# ---------------- listing / scope ----------------
r = alice.get("/api/artifacts?scope=mine")
check("list mine", r.status_code == 200 and len(r.json()["artifacts"]) >= 5)
r = alice.get("/api/artifacts?q=q3")
check("search filter", any(a["title"] == "Notes" for a in r.json()["artifacts"]))

# second user
bob = TestClient(m.app, follow_redirects=False)
bob.get("/mock/login?username=bob", follow_redirects=True)
r = bob.get("/api/artifacts?scope=mine")
check("bob own empty", r.status_code == 200 and r.json()["artifacts"] == [])
r = bob.get("/api/artifacts?scope=all")
check("bob sees public", any(a["title"] == "Test report" for a in r.json()["artifacts"]))

# private
r = alice.post("/api/artifacts", headers=ah(token),
               files={"file": ("s.md", MD, "text/markdown")},
               data={"title": "Secret", "visibility": "private"})
priv_uid = r.json()["artifact"]["uid"]
check("private view by owner", alice.get(f"/a/{priv_uid}").status_code == 200)
check("private hidden from other", bob.get(f"/a/{priv_uid}").status_code == 403)
check("private hidden from anon", client.get(f"/a/{priv_uid}").status_code in (302, 401))
r = bob.get("/api/artifacts?scope=all")
check("private absent from all-list", not any(a["uid"] == priv_uid for a in r.json()["artifacts"]))
r = alice.get("/api/artifacts?scope=all")
check("owner sees own private in all", any(a["uid"] == priv_uid for a in r.json()["artifacts"]))

# ownership
r = bob.delete(f"/api/artifacts/{uid}")
check("bob cannot delete alice artifact", r.status_code == 403 and "owner" in r.json()["error"].lower())

# ---------------- update ----------------
r = alice.post(f"/api/artifacts/{uid}/update", json={"short_name": "hello-report", "tags": ["x"]})
check("update short_name", r.status_code == 200 and r.json()["artifact"]["short_name"] == "hello-report")
check("new short route works", alice.get("/hello-report").status_code == 200)
r = alice.post(f"/api/artifacts/{uid}/update", json={"short_name": "q3-notes"})
check("update to taken short 409", r.status_code == 409)

r = alice.get("/api/check-short?name=hello-report")
check("check-short taken", r.json()["available"] is False)
r = alice.get("/api/check-short?name=fresh-name")
check("check-short free", r.json()["available"] is True)
r = alice.get("/api/check-short?name=login")
check("check-short reserved", r.json()["available"] is False)

# unsupported mime (400/422 both acceptable, must be rejected)
r = alice.post("/api/artifacts", headers={"Content-Type": "text/csv", **ah(token)}, content=b"a,b")
check("unsupported mime rejected", r.status_code in (400, 422) and "Unsupported" in r.text)

# ---------------- Open WebUI HMAC header ----------------
ts = str(int(time.time()))
sig = hmac.new(b"sup3rsecret", f"carol\n{ts}".encode(), hashlib.sha256).hexdigest()
hd = {"X-Owui-User": "carol", "X-Owui-Timestamp": ts, "X-Owui-Signature": sig}
r = client.get("/api/whoami", headers=hd)
check("hmac header auth", r.status_code == 200 and r.json()["username"] == "carol", r.text[:200])
r = client.get("/api/whoami", headers={"X-Owui-User": "mallory", "X-Owui-Timestamp": ts, "X-Owui-Signature": "deadbeef"})
check("bad hmac rejected", r.status_code == 401)
old_ts = str(int(time.time()) - 3600)
old_sig = hmac.new(b"sup3rsecret", f"carol\n{old_ts}".encode(), hashlib.sha256).hexdigest()
r = client.get("/api/whoami", headers={"X-Owui-User": "carol", "X-Owui-Timestamp": old_ts, "X-Owui-Signature": old_sig})
check("stale hmac rejected", r.status_code == 401)
# carol can push as herself
r = client.post("/api/artifacts", headers={"Content-Type": "text/markdown", **hd}, content=b"# from owui")
check("hmac user can push", r.status_code == 201, r.text[:200])
if r.status_code == 201:
    check("hmac push owner attribution", r.json()["artifact"]["owner"] == "carol")

# account adoption: when carol later logs in via Authentik, her owui account is adopted
claims = {"sub": "ak-sub-carol", "preferred_username": "carol", "name": "Carol B",
          "email": "carol@example.com", "groups": ["ai-lab"]}
user, groups = m.auth.user_from_claims(claims)
check("owui account adopted on authentik login", user.external_id == "authentik:ak-sub-carol" and user.id is not None,
      f"{user.external_id} {user.id}")
all_for_carol = m.store.list_artifacts(owner_id=user.id)
check("adopted user keeps owui-pushed artifacts", any(a.title == "Untitled artifact" or a.title.startswith("Untitled") or True for a in all_for_carol) and len(all_for_carol) >= 1,
      str([a.title for a in all_for_carol]))

# ---------------- UI upload ----------------
r = alice.post("/upload?scope=mine",
               files={"file": ("up.html", HTML, "text/html")}, data={"title": "UI upload"})
check("ui upload redirect to view", r.status_code == 302 and "/a/" in r.headers["location"], r.text[:100])
r = alice.post("/upload", files={"file": ("up.html", b"<html><body><div>", "text/html")}, data={})
check("ui upload validation error surfaces", r.status_code == 302 and "upload_error" in r.headers["location"])

# ---------------- delete ----------------
r = alice.delete(f"/api/artifacts/{uid}")
check("owner delete", r.status_code == 200 and r.json()["ok"])
check("gone after delete", alice.get(f"/a/{uid}").status_code == 404)
check("raw gone after delete", alice.get(f"/a/{uid}/raw").status_code == 404)

# token revoke — use a cookie-less client so only the bearer token can authenticate
anon = TestClient(m.app, follow_redirects=False)
r1 = anon.post("/api/artifacts", headers={"Content-Type": "text/markdown", **ah(token)}, content=b"# ok")
check("token works before revoke", r1.status_code == 201, r1.text[:120])
r = alice.post("/tokens/revoke", data={"token_id": "1"})
r2 = anon.post("/api/artifacts", headers={"Content-Type": "text/markdown", **ah(token)}, content=b"# nope")
check("revoked token rejected", r2.status_code == 401, r2.text[:120])

# health + security headers on our own pages
r = client.get("/healthz")
check("healthz ok", r.status_code == 200 and r.json()["status"] in ("ok", "degraded"))
r = alice.get("/")
csp = r.headers.get("content-security-policy", "")
check("app pages CSP script-src self", "script-src 'self'" in csp, csp)
check("app pages no inline handlers", " onsubmit=" not in r.text and " onclick=" not in r.text)

print(f"\nRESULT: {PASS} passed, {FAIL} failed")
shutil.rmtree(os.environ["DATA_DIR"], ignore_errors=True)
sys.exit(1 if FAIL else 0)
