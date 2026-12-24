import base64
import os
import tempfile
from pathlib import Path

os.environ |= {"AUTH_MODE": "mock", "SECRET_KEY": "test", "DATA_DIR": tempfile.mkdtemp(),
               "BASE_URL": "", "AUTHENTIK_ISSUER": "https://idp.test"}

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import auth, config
from app.artifacts import publish, sniff
from app.main import app

PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
HTML = "<!doctype html><html><body><h1>Hi</h1><script>1</script></body></html>"


def client(username=None):
    c = TestClient(app, follow_redirects=False)
    if username:
        c.get("/_/auth/login", params={"username": username})
    return c


@pytest.fixture(scope="session", autouse=True)
def server():
    with TestClient(app):  # runs the lifespan, hence the MCP session manager
        yield


@pytest.fixture
def alice():
    return client("alice")


def upload(c, content="hello", name="a.txt", mime="text/plain", **fields):
    r = c.post("/_/artifacts", files={"file": (name, content, mime)}, data=fields)
    assert r.status_code == 201, r.text
    return r.json()


# ---- pages

def test_index_requires_auth(alice):
    r = client().get("/")
    assert (r.status_code, r.headers["location"]) == (302, "/_/auth/login")
    assert "index.js" in alice.get("/").text


def test_view_pages(alice):
    a = upload(alice, short_name="view-page")
    by_uid, by_slug = client().get(f"/a/{a['uid']}"), client().get("/View-Page")
    assert f'data-uid="{a["uid"]}"' in by_uid.text
    assert by_slug.text == by_uid.text
    assert client().get("/no-such-slug").status_code == 404
    assert "<script>x" not in client().get("/a/%22%3E%3Cscript%3Ex").text


def test_healthz_and_static():
    assert client().get("/_/healthz").json() == {"status": "ok", "problems": []}
    for name in ("app.css", "common.js", "index.js", "view.js", "favicon.svg"):
        assert client().get(f"/_/static/{name}").status_code == 200


# ---- API

def test_visibility(alice):
    public, private = upload(alice, visibility="public"), upload(alice)
    everyone = {"anon": client(), "alice": alice, "bob": client("bob")}
    for suffix in ("", "/raw"):
        def statuses(a):
            return {who: c.get(f"/_/artifacts/{a['uid']}{suffix}").status_code for who, c in everyone.items()}
        assert statuses(public) == {"anon": 200, "alice": 200, "bob": 200}
        assert statuses(private) == {"anon": 401, "alice": 200, "bob": 403}
    assert {who: c.get("/_/artifacts").status_code for who, c in everyone.items()} == {
        "anon": 401, "alice": 200, "bob": 200}


def test_list(alice):
    secret = upload(alice, title="zebra secret", visibility="private", tags="Ops, #infra")
    shared = upload(alice, title="zebra shared", visibility="public")
    assert secret["tags"] == ["ops", "infra"]

    def uids(c, **params):
        return {a["uid"] for a in c.get("/_/artifacts", params=params).json()}
    assert uids(alice, q="zebra") == {secret["uid"], shared["uid"]}
    assert uids(client("bob"), q="zebra") == {shared["uid"]}
    assert uids(client("bob"), q="zebra", mine=True) == set()


def test_set_visibility(alice):
    uid = upload(alice, visibility="public")["uid"]

    def patch(c, visibility="private"):
        return c.patch(f"/_/artifacts/{uid}", data={"visibility": visibility}).status_code
    assert (patch(client()), patch(client("bob")), patch(alice, "secret")) == (401, 403, 422)
    assert client().get(f"/_/artifacts/{uid}").status_code == 200
    assert patch(alice) == 204
    assert client().get(f"/_/artifacts/{uid}").status_code == 401


def test_delete_keeps_shared_blob(alice):
    a, b = upload(alice, "same bytes"), upload(alice, "same bytes")
    assert client().delete(f"/_/artifacts/{a['uid']}").status_code == 401
    assert client("bob").delete(f"/_/artifacts/{a['uid']}").status_code == 403
    assert alice.delete(f"/_/artifacts/{a['uid']}").status_code == 204
    assert alice.get(f"/_/artifacts/{a['uid']}").status_code == 404
    assert alice.get(f"/_/artifacts/{b['uid']}/raw").text == "same bytes"


def test_raw(alice):
    def raw(a, **params):
        return alice.get(f"/_/artifacts/{a['uid']}/raw", params=params)
    html = upload(alice, HTML, "r.html", "text/html", title="Q3 report")
    csp = raw(html).headers["content-security-policy"]
    assert "sandbox allow-scripts" in csp and "same-origin" not in csp
    # Wide rendering sources (inline + any https CDN); connect-src stays ungranted (falls back to 'none').
    assert "script-src 'self' https: 'unsafe-inline'" in csp and "connect-src" not in csp
    assert raw(html, download=True).headers["content-disposition"] == 'attachment; filename="Q3_report.html"'

    md = upload(alice, "# Title\n\n[x](https://x.test)", "n.md", "application/octet-stream")
    assert raw(md).text.startswith("# Title")
    assert '<h1 id="title">' in raw(md, render=True).text
    assert "sandbox" in raw(md, render=True).headers["content-security-policy"]
    assert raw(upload(alice, '{"a":1}', "d.json", "application/json"), render=True).text == '{\n  "a": 1\n}'


# ---- publishing rules

@pytest.mark.parametrize("content, kwargs, error", [
    (b" ", {}, "Empty"),
    (b"x" * (config.MAX_UPLOAD_MB * 1024 * 1024 + 1), {}, "limit"),
    (b"x", {"visibility": "Secret"}, "visibility"),
    (b"x", {"short_name": "mcp"}, "short_name"),
    (b"x", {"short_name": "-nope"}, "short_name"),
    (b"x", {"mime_type": "video/mp4"}, "Unsupported"),
    (b"x", {"mime_type": "image/png"}, "looks like"),
    (PNG, {"mime_type": "text/plain"}, "looks like"),
    (PNG[:30], {}, "Invalid image/png"),
    (b"\xff\xfe", {"filename": "a.txt"}, "Invalid text/plain"),
    (b"{", {"filename": "a.json"}, "Invalid application/json"),
    (b"<svg><g></svg>", {}, "Invalid image/svg"),
    (b"<html><body><p>cut", {}, "truncated"),
    (b"<p>ok</p><script>cut", {"filename": "a.html"}, "truncated"),
    (b"plain", {"mime_type": "text/html"}, "not look like HTML"),
    (b"```py\ncut", {"filename": "a.md"}, "fence"),
])
def test_rejected(content, kwargs, error):
    with pytest.raises(ValueError, match=error):
        publish(auth.sync_user({"sub": "alice"}), content, **kwargs)


def test_slug_is_unique_and_failure_keeps_blob(alice):
    a = upload(alice, "taken", short_name="taken")
    r = alice.post("/_/artifacts", files={"file": ("a.txt", "taken")}, data={"short_name": "taken"})
    assert r.status_code == 400 and "already taken" in r.json()["detail"]
    assert alice.get(f"/_/artifacts/{a['uid']}/raw").text == "taken"


@pytest.mark.parametrize("content, filename, mime", [
    (PNG, "lies.txt", "image/png"), (b"<svg/>", "", "image/svg+xml"), (b"# x", "x.md", "text/markdown"),
    (HTML.encode(), "", "text/html"), (b"[1]", "", "application/json"), (b"hello", "", "text/plain"),
])
def test_sniff(content, filename, mime):
    assert sniff(content, filename) == mime


# ---- browser auth

def test_me_and_logout(alice):
    assert client().get("/_/auth/me").json() is None
    assert alice.get("/_/auth/me").json()["username"] == "alice"
    assert alice.post("/_/auth/logout").json() == {"redirect": "/_/auth/login"}
    assert alice.get("/_/auth/me").json() is None


@pytest.mark.parametrize("next, location", [
    ("/a/1", "/a/1"), ("https://evil.test", "/"), ("//evil.test", "/"), ("/\\evil.test", "/")])
def test_login_only_redirects_locally(next, location):
    assert client().get("/_/auth/login", params={"next": next}).headers["location"] == location


def test_oidc_flow(monkeypatch):
    calls = []
    responses = {
        config.DISCOVERY_URL: {"authorization_endpoint": "https://idp.test/authorize",
                               "token_endpoint": "https://idp.test/token",
                               "userinfo_endpoint": "https://idp.test/userinfo",
                               "revocation_endpoint": "https://idp.test/revoke",
                               "end_session_endpoint": "https://idp.test/logout"},
        "https://idp.test/token": {"access_token": "at", "refresh_token": "rt", "id_token": "ignored"},
        "https://idp.test/userinfo": {"sub": "42", "preferred_username": "Dana@x.test"},
        "https://idp.test/revoke": {},
    }

    def idp(method, url, **kwargs):
        calls.append((url, kwargs))
        return httpx.Response(200, json=responses[url])
    monkeypatch.setattr(auth, "idp", idp)
    monkeypatch.setattr(auth, "_discovery", {})
    monkeypatch.setattr(config, "AUTH_MODE", "authentik")

    c = client()
    location = httpx.URL(c.get("/_/auth/login?next=/a/1").headers["location"])
    assert location.params["redirect_uri"] == "http://testserver/_/auth/callback"
    callback = {"code": "c", "state": location.params["state"]}
    assert client().get("/_/auth/callback", params=callback).status_code == 400  # another browser's flow
    assert c.get("/_/auth/callback", params=callback | {"state": "forged"}).status_code == 400
    r = c.get("/_/auth/callback", params=callback)
    assert (r.status_code, r.headers["location"]) == (302, "/a/1")
    assert c.get("/_/auth/me").json()["username"] == "dana"
    assert c.get("/_/artifacts").status_code == 200

    assert c.post("/_/auth/logout").json() == {"redirect": "https://idp.test/logout"}
    assert [k["data"]["token"] for url, k in calls if url.endswith("/revoke")] == ["at", "rt"]
    assert c.get("/_/auth/me").json() is None


# ---- MCP

@pytest.fixture
def rpc(monkeypatch):
    def userinfo(token):
        if token == "bad":
            raise HTTPException(401, "Token rejected")
        return {"sub": token}
    monkeypatch.setattr(auth, "userinfo", userinfo)
    client("alice"), client("bob")

    def call(method, params=None, token="alice"):
        return client().post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                             headers={"Accept": "application/json, text/event-stream"}
                             | ({"Authorization": f"Bearer {token}"} if token else {}))
    return call


@pytest.fixture
def tool(rpc):
    def call(name, token="alice", **arguments):
        result = rpc("tools/call", {"name": name, "arguments": arguments}, token).json()["result"]
        return result["content"][0]["text"] if result.get("isError") else result["structuredContent"]
    return call


def test_mcp_auth(rpc, alice):
    r = rpc("tools/list", token=None)
    assert r.status_code == 401
    metadata = "/.well-known/oauth-protected-resource/mcp"
    assert f'resource_metadata="http://testserver{metadata}"' in r.headers["www-authenticate"]
    assert client().get(metadata).json()["authorization_servers"] == ["https://idp.test"]
    assert {t: rpc("tools/list", token=t).status_code for t in ("bad", "stranger", "alice")} == {
        "bad": 401, "stranger": 403, "alice": 200}
    assert alice.post("/mcp").status_code == 401  # sessions don't open /mcp, nor bearers the API
    assert client().get("/_/artifacts", headers={"Authorization": "Bearer alice"}).status_code == 401


def test_mcp_tool_metadata(rpc):
    tools = {t["name"]: t for t in rpc("tools/list").json()["result"]["tools"]}
    assert {name: t["_meta"]["ui"] for name, t in tools.items()} == {
        "publish_artifact": {"visibility": ["model"]},
        "list_artifacts": {"visibility": ["model"]},
        "get_artifact": {"visibility": ["model"], "resourceUri": "ui://artifact"},
        "update_artifact": {"visibility": ["model"]},
        "delete_artifact": {"visibility": ["model"]},
        "create_comment": {"visibility": ["app"]}}
    assert all(t["outputSchema"] for t in tools.values())
    assert "ctx" not in tools["publish_artifact"]["inputSchema"]["properties"]
    # comments are created by the document app, never by the model
    assert tools["create_comment"]["inputSchema"]["required"] == ["reference", "quote", "comment"]


def test_mcp_resource_is_the_document_app(rpc):
    listed = rpc("resources/list").json()["result"]["resources"]
    assert [(r["uri"], r["mimeType"]) for r in listed] == [("ui://artifact", "text/html;profile=mcp-app")]
    assert listed[0]["_meta"] == {"ui": {"csp": {}}}
    read = rpc("resources/read", {"uri": "ui://artifact"}).json()["result"]
    assert read["contents"][0]["uri"] == "ui://artifact"
    assert read["contents"][0]["mimeType"] == "text/html;profile=mcp-app"
    assert read["contents"][0]["_meta"] == {"ui": {"csp": {}}}
    assert read["contents"][0]["text"] == (Path("app/static/app.html")).read_text("utf-8")
    assert len(read["contents"][0]["text"].encode()) < 5 * 1024 * 1024
    assert rpc("resources/read", {"uri": "ui://missing"}).status_code == 200
    assert "error" in rpc("resources/read", {"uri": "ui://missing"}).json()


def test_mcp_publish_list_get(tool):
    a = tool("publish_artifact", content=HTML, short_name="mcp-html", tags=["a"], visibility="public")["artifact"]
    assert a["owner"] == "alice" and a["short_url"] == "http://testserver/mcp-html"
    assert tool("list_artifacts", query="mcp-html")["artifacts"] == [a]
    for reference in (a["uid"], "mcp-html"):
        result = tool("get_artifact", token="bob", reference=reference)
        assert result["artifact"] == a
        assert result["document"] == {"kind": "html", "html": HTML, "size_bytes": len(HTML), "truncated": False}
        assert (result["comments"], result["selectable"]) == ([], True)

    tool("publish_artifact", content="# note", filename="n.md", short_name="mcp-note", visibility="private")
    note = tool("get_artifact", reference="mcp-note")
    assert note["document"]["kind"] == "markdown"
    assert note["document"]["source"] == "# note"
    assert '<h1 id="note">note</h1>' in note["document"]["html"]
    assert note["selectable"] is True
    assert "No artifact matching" in tool("get_artifact", token="bob", reference="mcp-note")
    encoded = base64.b64encode(PNG).decode()
    png = tool("publish_artifact", content="__base64__" + encoded)["artifact"]
    image = tool("get_artifact", reference=png["uid"])
    assert image["document"]["kind"] == "image"
    assert image["document"]["data_url"] == "data:image/png;base64," + encoded
    assert image["selectable"] is False
    plain = tool("publish_artifact", content="plain é", filename="a.txt")["artifact"]
    assert tool("get_artifact", reference=plain["uid"])["document"]["text"] == "plain é"
    data = tool("publish_artifact", content='{"a":1}', filename="a.json")["artifact"]
    assert tool("get_artifact", reference=data["uid"])["document"]["text"] == '{\n  "a": 1\n}'


def test_mcp_errors(tool):
    assert "short_name must be" in tool("publish_artifact", content="x", short_name="abc")
    assert "base64" in tool("publish_artifact", content="__base64__!").lower()


def test_mcp_update_delete(tool):
    # public, so bob's attempts hit the owner check instead of the visibility check
    a = tool("publish_artifact", content="v1", short_name="ver-test", visibility="public")["artifact"]
    uid = a["uid"]
    a = tool("update_artifact", reference="ver-test", content="v2", title="Renamed")["artifact"]
    assert (a["version"], a["versions"], a["title"]) == (2, 1, "Renamed")
    assert tool("get_artifact", reference="ver-test", version=1)["document"]["text"] == "v1"
    assert tool("get_artifact", reference="ver-test")["document"]["text"] == "v2"
    assert "does not exist" in tool("get_artifact", reference="ver-test", version=9)
    assert "Only the owner" in tool("update_artifact", token="bob", reference="ver-test")
    assert "Only the owner" in tool("delete_artifact", token="bob", reference=uid)
    assert tool("update_artifact", reference=uid, short_name="")["artifact"]["short_url"] is None
    assert "No artifact matching" in tool("get_artifact", reference="ver-test")
    assert tool("delete_artifact", reference=uid) == {"deleted": uid}
    assert "No artifact matching" in tool("get_artifact", reference=uid)


def test_oversized_documents_are_truncated(tool, monkeypatch):
    monkeypatch.setattr(config, "MCP_APP_MAX_BYTES", 16)
    a = tool("publish_artifact", content="x" * 17, filename="a.txt")["artifact"]
    result = tool("get_artifact", reference=a["uid"])
    assert result["document"] == {"kind": "text", "size_bytes": 17, "truncated": True}
    assert result["selectable"] is False


def test_comments(tool, alice):
    a = tool("publish_artifact", content="# Report\n\nRevenue grew 12%", filename="r.md",
             short_name="comment-test", visibility="public")["artifact"]
    saved = tool("create_comment", token="bob", reference="comment-test",
                 quote=" Revenue grew 12% ", comment=" Cite the dashboard. ")
    comment = saved["comment"]
    assert {k: comment[k] for k in ("version", "author", "quote", "body")} == {
        "version": 1, "author": "bob", "quote": "Revenue grew 12%", "body": "Cite the dashboard."}
    assert saved["comments"] == [comment]
    assert tool("get_artifact", reference="comment-test")["comments"] == [comment]
    assert client().get(f"/_/artifacts/{a['uid']}/comments").json() == [comment]  # anonymous, public
    assert tool("create_comment", token="alice", reference=a["uid"], quote="Revenue",
                comment="Look again", version=1)["comment"]["version"] == 1
    assert len(tool("get_artifact", reference=a["uid"])["comments"]) == 2

    assert "empty" in tool("create_comment", reference=a["uid"], quote=" ", comment="x")
    assert "empty" in tool("create_comment", reference=a["uid"], quote="x", comment="")
    assert "exceeds" in tool("create_comment", reference=a["uid"], quote="x" * 4001, comment="x")
    assert "exceeds" in tool("create_comment", reference=a["uid"], quote="x", comment="x" * 4001)
    assert "versions 1..1" in tool("create_comment", reference=a["uid"], quote="x", comment="y", version=2)
    assert "No artifact matching" in tool("create_comment", token="bob", reference="hidden", quote="x", comment="y")

    tool("update_artifact", reference=a["uid"], content="# Report\n\nRevenue grew 12%\n\nEdited")
    assert [c["version"] for c in tool("get_artifact", reference=a["uid"])["comments"]] == [1, 1]
    assert tool("create_comment", reference=a["uid"], quote="Edited", comment="seen")["comment"]["version"] == 2
    assert tool("get_artifact", reference=a["uid"], version=1)["comments"]  # history stays on the artifact
    assert len(client("bob").get(f"/_/artifacts/{a['uid']}/comments").json()) == 3

    tool("update_artifact", reference=a["uid"], visibility="private")
    assert client("bob").get(f"/_/artifacts/{a['uid']}/comments").status_code == 403
    assert "No artifact matching" in tool("create_comment", token="bob", reference=a["uid"], quote="x", comment="y")
    assert tool("delete_artifact", reference=a["uid"]) == {"deleted": a["uid"]}
    assert client().get(f"/_/artifacts/{a['uid']}/comments").status_code == 404
