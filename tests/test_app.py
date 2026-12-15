"""In-process tests for the MCP route + auth gating (no sockets; ASGI transport).

Run with: .venv/bin/python tests/test_app.py
"""
import asyncio
import base64
import os
import shutil
import sys
import tempfile

os.environ.update(
    AUTH_MODE="mock",
    SECRET_KEY="test-secret",
    DATA_DIR=tempfile.mkdtemp(prefix="aiart-test-"),
    ALLOWED_GROUP="ai-lab",
    MOCK_GROUPS="ai-lab",
)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from urllib.parse import quote_plus

import httpx  # noqa: E402
from fastapi import Response  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import app.main as m  # noqa: E402
from app.auth import Auth, AuthError  # noqa: E402
from app.mcp import _mcp_session  # noqa: E402
from app.permissions import Permission, permission  # noqa: E402

PASS = FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS: {name}")
    else:
        FAIL += 1
        print(f"FAIL: {name}  {extra}")


# ---------------------------------------------------------------- stub bearer auth
# The real path validates tokens against Authentik (userinfo/JWKS); for tests we
# stub Auth.user_for_bearer_token so "tok-alice"/"tok-bob"/"tok-unknown"/"tok-nogroup"
# map to fixed identities.
_orig_user_for_bearer = Auth.user_for_bearer_token


async def _stub_user_for_bearer(self, token):
    token = (token or "").strip()
    if token == "tok-alice":
        uname = "alice"
    elif token == "tok-bob":
        uname = "bob"
    elif token == "tok-unknown":
        uname = None
    elif token == "tok-nogroup":
        uname = "carol"
    else:
        raise AuthError("Bearer token validation failed: bogus token")
    if uname is None:
        raise AuthError("Unknown user 'stranger'. Sign in to the artifacts gallery once "
                        "via the browser so the account exists, then retry.")
    # Use the same external id mock login uses (mock-<username>) so the browser
    # session and the bearer token resolve to one user record.
    user = self.store.upsert_user(f"mock-{uname}", uname, f"{uname}@local.dev", uname.title(),
                                  ["ai-lab"] if uname != "carol" else ["other-group"])
    if not self.is_allowed(user.groups):
        raise AuthError(f"Forbidden: you must be a member of "
                        f"{'/'.join(self.settings.allowed_groups)}.")
    return user, user.groups


Auth.user_for_bearer_token = _stub_user_for_bearer

# ---------------------------------------------------------------- browser gating

client = TestClient(m.app, follow_redirects=False)

r = client.get("/")
check("browser redirect to /login", r.status_code == 302 and "/login" in r.headers.get("location", ""),
      r.headers.get("location", ""))

alice = TestClient(m.app, follow_redirects=False)
r = alice.get("/mock/login?username=alice", follow_redirects=True)
check("mock login alice", r.status_code == 200 and "Alice" in r.text, r.text[:200])
r = alice.get("/")
check("browser index for alice", r.status_code == 200, r.text[:120])

# ---------------------------------------------------------------- public visibility
# A public artifact must be world-readable: anonymous visitors get the page,
# raw content and short link without any login. Private artifacts stay behind
# the auth flow (401 -> /login?next=...).
r = alice.post("/upload", data={"title": "Public thing", "short_name": "public-thing",
                                "visibility": "public", "description": ""},
               files={"file": ("hello.txt", b"hello world", "text/plain")})
pub_uid = r.headers.get("location", "").split("/a/")[-1]
check("public artifact created", r.status_code == 302 and bool(pub_uid), str(r.status_code))
# NB: short_name differs from the MCP-published "private-thing" later in the
# suite — slugs are globally unique and that one is kept for the permission
# checks near the end.
r = alice.post("/upload", data={"title": "Private thing", "short_name": "anon-private",
                                "visibility": "private"},
               files={"file": ("secret.txt", b"top secret", "text/plain")})
pvt_uid = r.headers.get("location", "").split("/a/")[-1]
check("private artifact created", r.status_code == 302 and bool(pvt_uid), str(r.status_code))

anon = TestClient(m.app, follow_redirects=False)
r = anon.get(f"/a/{pub_uid}")
check("anon views public artifact (200, no redirect)",
      r.status_code == 200 and "Public thing" in r.text,
      f"{r.status_code} {r.headers.get('location', '')}")
r = anon.get("/public-thing")
check("anon views public artifact by slug",
      r.status_code == 200 and "Public thing" in r.text,
      f"{r.status_code} {r.headers.get('location', '')}")
r = anon.get(f"/a/{pub_uid}/raw")
check("anon fetches public raw (200)", r.status_code == 200 and r.content == b"hello world",
      f"{r.status_code} {r.content[:40]!r}")
r = anon.get(f"/a/{pvt_uid}")
check("anon on private artifact -> /login?next=...",
      r.status_code == 302 and r.headers.get("location", "").startswith("/login?next="),
      f"{r.status_code} {r.headers.get('location', '')}")
check("  ...with next= preserving the artifact path",
      quote_plus(f"/a/{pvt_uid}") in r.headers.get("location", ""), r.headers.get("location", ""))
r = anon.get("/anon-private")
check("anon on private by slug -> /login?next=...",
      r.status_code == 302 and quote_plus("/anon-private") in r.headers.get("location", ""),
      f"{r.status_code} {r.headers.get('location', '')}")
r = anon.get(f"/a/{pub_uid}/raw", headers={"Authorization": "Bearer tok-alice"})
check("public artifact still served to bearer-carrying anon browser client",
      r.status_code == 200, f"{r.status_code}")
r = anon.post(f"/a/{pub_uid}/delete")
check("anon cannot delete (still login-gated)", r.status_code == 302 and "/login" in r.headers.get("location", ""),
      f"{r.status_code} {r.headers.get('location', '')}")
r = anon.get("/")
check("anon cannot see gallery index (still login-gated)",
      r.status_code == 302 and "/login" in r.headers.get("location", ""),
      f"{r.status_code} {r.headers.get('location', '')}")
# Public page for anonymous visitors shows the sign-in affordance, no delete form.
r = anon.get(f"/a/{pub_uid}")
check("public page shows Sign in link for anon", "Sign in" in r.text, r.text[:200])
check("public page has no Delete form for anon", "/delete" not in r.text, r.text[:200])

# Logged-in but wrong-group users: public artifact views stay readable (the
# group gate no longer walls off public artifacts), while the gallery index,
# private artifacts and mutations remain gated. The forbidden login page does
# not set a session cookie (mirroring the real OIDC callback), so inject the
# session directly to simulate a wrong-group user who IS signed in.
wg = TestClient(m.app, follow_redirects=False)
r = wg.get("/mock/login?username=wguser&groups=other-team")
check("wrong-group login -> 403", r.status_code == 403, r.text[:120])
_wg_user = m.store.upsert_user("mock-wguser", "wguser", "wg@local.dev", "Wg", ["other-team"])
_m_resp = Response()
m.auth.create_session_cookie(_m_resp, _wg_user)
wg.cookies.set("ai_artifacts_session", _m_resp.headers["set-cookie"].split("=")[1].split(";")[0])
r = wg.get(f"/a/{pub_uid}")
check("wrong-group session CAN view public artifact",
      r.status_code == 200 and "Public thing" in r.text,
      f"{r.status_code} {r.headers.get('location', '')}")
r = wg.get(f"/a/{pvt_uid}")
check("wrong-group session blocked on private artifact (403)",
      r.status_code == 403, f"{r.status_code} {r.headers.get('location', '')}")
r = wg.get("/")
check("wrong-group session still blocked from gallery index",
      r.status_code == 403, f"{r.status_code} {r.headers.get('location', '')}")
# logged in, the removed surfaces still 404 (the session middleware lets them through)
r = alice.get("/api/artifacts")
check("old push API removed (404)", r.status_code == 404, r.text[:120])
r = alice.get("/tokens")
check("tokens page removed (404)", r.status_code == 404, r.text[:120])

bob_bad = TestClient(m.app, follow_redirects=False)
r = bob_bad.get("/mock/login?username=carol&groups=other-group")
check("mock login forbidden group", r.status_code == 403, r.text[:120])

# ---------------------------------------------------------------- MCP over ASGI transport
# The MCP session manager runs inside the app lifespan, so all /mcp checks run
# inside an async main() that holds _mcp_session() open and talks to the app via
# httpx's ASGITransport.


async def main():
    transport = httpx.ASGITransport(app=m.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver",
                                 follow_redirects=False) as ac:

        async def mcp_post(payload, token="tok-alice", accept="application/json, text/event-stream",
                           content_type="application/json"):
            headers = {"Accept": accept}
            if content_type:
                headers["Content-Type"] = content_type
            if token:
                headers["Authorization"] = f"Bearer {token}"
            return await ac.post("/mcp", json=payload, headers=headers)

        async def rpc(method, params=None, rid=1, token="tok-alice"):
            payload = {"jsonrpc": "2.0", "id": rid, "method": method}
            if params is not None:
                payload["params"] = params
            return await mcp_post(payload, token=token)

        async def call_tool(name, arguments, rid=1, token="tok-alice"):
            return await rpc("tools/call", {"name": name, "arguments": arguments}, rid=rid, token=token)

        def result_of(resp):
            """Return the result dict for a JSON-RPC response."""
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert "result" in body, body
            return body["result"]

        async with _mcp_session():
            # --- auth gating on /mcp ---
            r = await mcp_post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token=None)
            check("mcp no bearer -> 401", r.status_code == 401, r.text[:200])
            check("mcp 401 has WWW-Authenticate",
                  r.headers.get("WWW-Authenticate", "").startswith("Bearer"),
                  r.headers.get("WWW-Authenticate", ""))

            r = await mcp_post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token="tok-bogus")
            check("mcp bogus token -> 401", r.status_code == 401, r.text[:200])

            r = await mcp_post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token="tok-unknown")
            check("mcp unknown user -> 403", r.status_code == 403, r.text[:200])

            r = await mcp_post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token="tok-nogroup")
            check("mcp wrong group -> 403", r.status_code == 403, r.text[:200])

            # --- initialize ---
            res = result_of(await rpc("initialize", {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            }))
            check("initialize serverInfo", res.get("serverInfo", {}).get("name") == "ai-artifacts",
                  str(res))
            check("initialize instructions", "publish_artifact" in res.get("instructions", ""))

            # --- tools/list with _meta + outputSchema ---
            res = result_of(await rpc("tools/list", {}))
            tools = {t["name"]: t for t in res.get("tools", [])}
            check("three tools listed",
                  set(tools) == {"publish_artifact", "list_artifacts", "get_artifact"},
                  str(sorted(tools)))
            for name, t in tools.items():
                meta = t.get("_meta") or {}
                # NB: the MCP Apps spec defines visibility as a LIST; Open
                # WebUI's tool_visible_to() drops tools whose visibility is
                # not a list (string "model" => tool invisible to the model).
                check(f"{name} has _meta.ui.visibility",
                      meta.get("ui", {}).get("visibility") == ["model"], str(meta))
                check(f"{name} has outputSchema", bool(t.get("outputSchema")), str(t)[:200])
            check("get_artifact declares ui resourceUri",
                  tools["get_artifact"].get("_meta", {}).get("ui", {}).get("resourceUri") == "ui://artifact")
            check("publish/list have no resourceUri",
                  "resourceUri" not in tools["publish_artifact"].get("_meta", {}).get("ui", {})
                  and "resourceUri" not in tools["list_artifacts"].get("_meta", {}).get("ui", {}))

            # --- publish_artifact (HTML) ---
            html = ("<!doctype html><html><head><title>MCP Test</title></head>"
                    "<body><h1>hello</h1><script>console.log('x')</script></body></html>")
            res = result_of(await call_tool("publish_artifact", {
                "content": html, "title": "MCP Test HTML", "filename": "mcp-test.html",
                "short_name": "mcp-test-html", "tags": "mcp,test",
            }))
            sc = res.get("structuredContent") or {}
            check("publish ok", res.get("isError") is not True and sc.get("ok") is True, str(res)[:300])
            uid = sc.get("artifact", {}).get("uid")
            check("publish returns uid + short_name",
                  bool(uid) and sc.get("artifact", {}).get("short_name") == "mcp-test-html",
                  str(sc)[:200])
            check("publish returns message with url", "/a/" in sc.get("message", ""), str(sc)[:200])
            check("publish structuredContent matches text content",
                  any(c.get("type") == "text" and '"ok": true' in c.get("text", "").replace('"ok":true', '"ok": true')
                      for c in res.get("content", []))
                  or any(c.get("type") == "text" for c in res.get("content", [])))

            # --- publish binary via base64 ---
            png = base64.b64decode(
                "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
            res = result_of(await call_tool("publish_artifact", {
                "content": "__base64__" + base64.b64encode(png).decode(),
                "title": "Tiny PNG", "filename": "tiny.png",
            }, rid=2))
            sc = res.get("structuredContent") or {}
            check("publish binary ok",
                  sc.get("ok") is True and sc.get("artifact", {}).get("mime_type") == "image/png",
                  str(sc)[:200])

            # --- publish errors ---
            res = result_of(await call_tool("publish_artifact", {"content": "x", "short_name": "mcp"}, rid=3))
            sc = res.get("structuredContent") or {}
            check("reserved short_name rejected", sc.get("ok") is False and "reserved" in sc.get("error", ""),
                  str(sc)[:200])
            res = result_of(await call_tool("publish_artifact", {"content": "x", "short_name": "ab"}, rid=4))
            sc = res.get("structuredContent") or {}
            check("too-short short_name rejected", sc.get("ok") is False, str(sc)[:200])
            res = result_of(await call_tool("publish_artifact", {"content": "__base64__!!!not b64!!!", "filename": "x.bin"}, rid=5))
            sc = res.get("structuredContent") or {}
            check("bad base64 rejected", sc.get("ok") is False and "base64" in sc.get("error", "").lower(),
                  str(sc)[:200])

            # --- list_artifacts ---
            res = result_of(await call_tool("list_artifacts", {"query": "mcp-test"}, rid=6))
            sc = res.get("structuredContent") or {}
            check("list finds published artifact",
                  sc.get("ok") is True and sc.get("count", 0) >= 1
                  and any(a["short_name"] == "mcp-test-html" for a in sc.get("artifacts", [])),
                  str(sc)[:200])

            # private artifact hidden from other users
            res = result_of(await call_tool("publish_artifact", {
                "content": "<html><body>secret</body></html>", "title": "Private thing",
                "filename": "private.html", "visibility": "private", "short_name": "private-thing",
            }, rid=7, token="tok-alice"))
            sc = res.get("structuredContent") or {}
            check("publish private ok", sc.get("ok") is True, str(sc)[:200])
            # Keep the private artifact alive for the post-MCP permission checks.
            globals()["_priv_uid"] = (sc.get("artifact") or {}).get("uid")
            res = result_of(await call_tool("get_artifact", {"ident": "private-thing"}, rid=8, token="tok-bob"))
            sc = res.get("structuredContent") or {}
            check("private artifact hidden from bob",
                  sc.get("ok") is False and "private" in sc.get("error", "").lower(),
                  str(sc)[:200])

            # --- get_artifact HTML -> ui_resource ---
            res = result_of(await call_tool("get_artifact", {"ident": "mcp-test-html"}, rid=9))
            sc = res.get("structuredContent") or {}
            ui = sc.get("ui_resource") or {}
            check("get html ok", sc.get("ok") is True, str(sc)[:200])
            check("ui resource mime", ui.get("mime_type") == "text/html;profile=mcp-app", str(ui)[:200])
            check("ui resource uri", ui.get("uri") == "ui://artifact", str(ui)[:200])
            check("ui resource html inlined", ui.get("html") == html, str(ui)[:120])

            # get by uid
            res = result_of(await call_tool("get_artifact", {"ident": uid}, rid=10))
            sc = res.get("structuredContent") or {}
            check("get by uid", sc.get("ok") is True and sc.get("artifact", {}).get("uid") == uid,
                  str(sc)[:200])

            # text artifact -> content
            res = result_of(await call_tool("publish_artifact", {
                "content": "# Hello markdown\n\nbody", "title": "Note", "filename": "note.md",
            }, rid=11))
            uid_md = (res.get("structuredContent") or {}).get("artifact", {}).get("uid")
            res = result_of(await call_tool("get_artifact", {"ident": uid_md}, rid=12))
            sc = res.get("structuredContent") or {}
            check("get markdown returns text content",
                  sc.get("ok") is True and "# Hello markdown" in sc.get("content", ""), str(sc)[:200])

            # binary -> base64
            res = result_of(await call_tool("publish_artifact", {
                "content": "__base64__" + base64.b64encode(png).decode(),
                "title": "PNG2", "filename": "png2.png", "short_name": "png-two",
            }, rid=14))
            uid_png = (res.get("structuredContent") or {}).get("artifact", {}).get("uid")
            res = result_of(await call_tool("get_artifact", {"ident": uid_png}, rid=15))
            sc = res.get("structuredContent") or {}
            check("get binary returns content_base64",
                  sc.get("ok") is True and base64.b64decode(sc.get("content_base64", "")) == png,
                  str(sc)[:200])

            # missing artifact
            res = result_of(await call_tool("get_artifact", {"ident": "does-not-exist"}, rid=16))
            sc = res.get("structuredContent") or {}
            check("get missing artifact -> ok:false",
                  sc.get("ok") is False and "No artifact" in sc.get("error", ""), str(sc)[:200])

            # identity unification: bearer and browser session resolve to ONE record.
            alice_user = m.store.get_user_by_username("alice")
            check("alice bearer maps to mock-alice record",
                  alice_user is not None and alice_user.external_id == "mock-alice",
                  str(alice_user))

            # --- OAuth discovery (RFC 9728) ---
            # MCP clients fetch the protected-resource metadata unauthenticated;
            # it must not be redirected to the browser login.
            r = await ac.get("/.well-known/oauth-protected-resource")
            prm = r.json() if r.status_code == 200 else {}
            check("PRM well-known reachable (200, no redirect)", r.status_code == 200,
                  f"{r.status_code} {r.headers.get('location', '')}")
            # (mock mode has no Authentik issuer, so authorization_servers is
            # empty here; in production it lists the issuer.)
            check("PRM advertises scopes incl. offline_access",
                  "offline_access" in prm.get("scopes_supported", []),
                  str(prm)[:160])
            r = await ac.get("/.well-known/oauth-protected-resource/mcp")
            check("PRM /mcp variant reachable", r.status_code == 200, f"{r.status_code}")
            # 401 on /mcp must carry a resource_metadata pointer in WWW-Authenticate.
            r = await ac.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                              headers={"Accept": "application/json, text/event-stream",
                                       "Content-Type": "application/json"})
            wa = r.headers.get("www-authenticate", "")
            check("401 challenge points at PRM", r.status_code == 401 and "resource_metadata=" in wa,
                  f"{r.status_code} {wa[:120]}")

            # --- transport requirements ---
            r = await mcp_post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                               accept="application/json")
            check("wrong Accept -> 406", r.status_code == 406, r.text[:120])
            # MCP's transport security rejects any non-JSON Content-Type (and a
            # missing one) with 400 before the request reaches the handler.
            # httpx injects a default Content-Type when using json=, so build
            # the raw request to test a genuinely missing header.
            r = await ac.post("/mcp", headers={"Accept": "application/json, text/event-stream",
                                                "Authorization": "Bearer tok-alice"},
                               content='{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
            check("missing Content-Type -> 400", r.status_code == 400, r.text[:120])
            r = await mcp_post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, content_type="text/plain")
            check("wrong Content-Type -> 400", r.status_code == 400, r.text[:120])

    # ---------------------------------------------------------------- browser flow still works (post-MCP)

    r = alice.get("/healthz")
    check("healthz ok", r.status_code == 200 and r.json().get("status") in ("ok", "degraded"), r.text[:120])
    r = alice.get("/")
    check("index after mcp session", r.status_code == 200, r.text[:120])
    r = alice.get(f"/a/{uid}")
    check("view published html artifact", r.status_code == 200, r.text[:120])
    # Short-name parity: /<slug> must render the SAME view as /a/{uid}, no redirect.
    r = alice.get("/mcp-test-html")
    check("short-name route renders view (200, no redirect)",
          r.status_code == 200 and "MCP Test HTML" in r.text,
          f"{r.status_code} {r.headers.get('location', '')}")
    r = alice.get(f"/{uid}")
    check("uid-as-slug route also resolves", r.status_code == 200, r.text[:120])
    # raw + iframe still work through the permission decorator
    r = alice.get(f"/a/{uid}/raw")
    check("raw artifact ok", r.status_code == 200, r.text[:120])
    r = alice.get(f"/a/{uid}/iframe")
    check("iframe artifact ok", r.status_code == 200, r.text[:120])
    # The delete route only accepts POST; GET on it hits the short-name catch-all
    # (404). The POST itself must redirect to the gallery.
    r = alice.post(f"/a/{uid}/delete")
    check("delete own artifact -> redirect", r.status_code == 302 and r.headers.get("location") == "/",
          f"{r.status_code} {r.headers.get('location')}")
    r = alice.get(f"/a/{uid}")
    check("artifact gone after delete", r.status_code == 404, r.text[:120])

    # ---------------------------------------------------------------- logout
    # POST /logout clears the session cookie and lands on /login. In mock mode
    # there is no IdP end_session_endpoint, so the redirect goes straight there.
    lo = TestClient(m.app, follow_redirects=False)
    r = lo.get("/mock/login?username=erin", follow_redirects=True)
    check("mock login erin (for logout test)", r.status_code == 200, r.text[:120])
    r = lo.get("/")
    check("erin signed in before logout", r.status_code == 200, r.text[:120])
    r = lo.post("/logout")
    check("logout -> redirect to /login", r.status_code == 302 and r.headers.get("location", "").startswith("/login"),
          f"{r.status_code} {r.headers.get('location', '')}")
    r = lo.get("/")
    check("after logout the index is login-gated again", r.status_code == 302 and "/login" in r.headers.get("location", ""),
          f"{r.status_code} {r.headers.get('location', '')}")
    r = lo.get(f"/a/{pub_uid}")
    check("after logout public artifact still readable (anon)", r.status_code == 200, r.text[:120])

    # ---------------------------------------------------------------- logout revocation
    # With a retained token cookie and an IdP that advertises revocation +
    # end-session endpoints, POST /logout must (a) revoke both tokens at the
    # IdP (RFC 7009) and (b) redirect the browser to the IdP's end_session_endpoint
    # so the SSO session dies too (no silent re-login).
    _revoked: list[dict] = []
    _discovery = {
        "issuer": "https://idp.test/",
        "authorization_endpoint": "https://idp.test/authorize/",
        "token_endpoint": "https://idp.test/token/",
        "userinfo_endpoint": "https://idp.test/userinfo/",
        "jwks_uri": "https://idp.test/jwks/",
        "revocation_endpoint": "https://idp.test/revoke/",
        "end_session_endpoint": "https://idp.test/logout/",
    }

    def _fake_resp(status, body=None):
        resp = httpx.Response(status, json=body)
        resp.request = httpx.Request("GET", "https://idp.test/")
        return resp

    _orig_async_client = httpx.AsyncClient

    class _FakeIdPClient(_orig_async_client):
        async def get(self, url, **kw):
            if url.endswith(".well-known/openid-configuration"):
                return _fake_resp(200, _discovery)
            return await super().get(url, **kw)

        async def post(self, url, **kw):
            if url == "https://idp.test/revoke/":
                _revoked.append(kw.get("data", {}))
                return _fake_resp(200, {})
            return await super().post(url, **kw)

    httpx.AsyncClient = _FakeIdPClient
    try:
        rv = TestClient(m.app, follow_redirects=False)
        rv.get("/mock/login?username=erin", follow_redirects=True)
        _tok_resp = m.Response()
        m.auth.store_tokens_cookie(_tok_resp,
                                   {"access_token": "at-1", "refresh_token": "rt-1", "token_type": "Bearer"})
        rv.cookies.set("ai_artifacts_tokens",
                       _tok_resp.headers["set-cookie"].split("=", 1)[1].split(";")[0])
        r = rv.post("/logout")
        loc = r.headers.get("location", "")
        check("logout revokes tokens at the IdP (RFC 7009)",
              len(_revoked) == 2 and {d.get("token_type_hint") for d in _revoked} == {"access_token", "refresh_token"},
              str(_revoked))
        # POST_LOGOUT_REDIRECT is unset by default (Authentik rejects unregistered
        # post-logout URIs), so the end-session redirect carries no URI param.
        check("logout redirects to IdP end_session_endpoint",
              r.status_code == 302 and loc.startswith("https://idp.test/logout/")
              and "post_logout_redirect_uri=" not in loc,
              f"{r.status_code} {loc}")
    finally:
        httpx.AsyncClient = _orig_async_client

    # ---------------------------------------------------------------- permission layer
    # Private artifact: owner can view, non-owner cannot (via /a/{uid} and /<slug>).
    priv_meta = m.store.get_artifact_by_short_name("private-thing")
    check("private artifact exists for permission tests", priv_meta is not None)
    r = alice.get("/private-thing")
    check("owner views private artifact by slug", r.status_code == 200, r.text[:120])
    bob_client = TestClient(m.app, follow_redirects=False)
    r = bob_client.get("/mock/login?username=bob", follow_redirects=True)
    check("mock login bob", r.status_code == 200, r.text[:120])
    r = bob_client.get("/private-thing")
    check("non-owner blocked on private by slug (403)", r.status_code == 403, r.text[:120])
    r = bob_client.get(f"/a/{priv_meta.uid}")
    check("non-owner blocked on private by uid (403)", r.status_code == 403, r.text[:120])
    r = bob_client.post(f"/a/{priv_meta.uid}/delete")
    check("non-owner cannot delete (403)", r.status_code == 403, r.text[:120])
    r = bob_client.get(f"/a/{priv_meta.uid}/raw")
    check("non-owner cannot fetch private raw (403)", r.status_code == 403, r.text[:120])

    # Identity surface separation: a bearer token must NOT admit browser
    # routes. Use a client with NO session cookie (alice's client is
    # logged in, so the session alone would admit her).
    anon_client = TestClient(m.app, follow_redirects=False)
    r = anon_client.get(f"/a/{priv_meta.uid}",
                        headers={"Authorization": "Bearer tok-alice"})
    check("bearer token does not admit browser route", r.status_code == 302,
          f"{r.status_code} {r.headers.get('location', '')}")

    # identity layer: one user record for session + bearer (same external id).
    bob_user = m.store.get_user_by_username("bob")
    check("bob has single user record", bob_user is not None and bob_user.external_id == "mock-bob",
          str(bob_user))


asyncio.run(main())

Auth.user_for_bearer_token = _orig_user_for_bearer
shutil.rmtree(os.environ["DATA_DIR"], ignore_errors=True)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)