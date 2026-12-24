import asyncio
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from playwright.sync_api import expect


@pytest.fixture
def call(base_url):
    async def run(token, tool, arguments):
        async with (httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http,
                    streamable_http_client(f"{base_url}/mcp", http_client=http) as (read, write, *_),
                    ClientSession(read, write) as session):
            await session.initialize()
            return await session.call_tool(tool, arguments)

    def call(token, tool, **arguments):
        with ThreadPoolExecutor(1) as pool:  # Playwright owns this thread's event loop
            return pool.submit(asyncio.run, run(token, tool, arguments)).result()
    return call


def test_agent_publishes_and_the_user_sees_it(signed_in, idp, call):
    page, token = signed_in("alice"), idp.issue_token("alice")
    result = call(token, "publish_artifact", content="<html><h1>From the agent</h1></html>", title="Agent report",
                  short_name="agent-report", visibility="private")
    url = result.structuredContent["artifact"]["short_url"]
    page.reload()
    page.get_by_role("link", name="Agent report").click()
    expect(page.frame_locator("iframe").locator("h1")).to_have_text("From the agent")
    page.goto(url)
    expect(page.get_by_role("heading", level=1)).to_have_text("Agent report")

    result = call(token, "get_artifact", reference="agent-report")
    assert result.structuredContent["document"]["kind"] == "html"
    assert "From the agent" in result.structuredContent["document"]["html"]
    assert result.structuredContent["selectable"] is True
    signed_in("bob")
    refused = call(idp.issue_token("bob"), "get_artifact", reference="agent-report")
    assert refused.isError and "No artifact matching" in refused.content[0].text


def test_the_document_app_resource_is_served(base_url, idp, signed_in):
    token = idp.issue_token("alice")
    signed_in("alice")

    async def run():
        async with (httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http,
                    streamable_http_client(f"{base_url}/mcp", http_client=http) as (read, write, *_),
                    ClientSession(read, write) as session):
            await session.initialize()
            return await session.list_resources(), await session.read_resource("ui://artifact")

    with ThreadPoolExecutor(1) as pool:
        listed, read = pool.submit(asyncio.run, run()).result()
    assert [(str(r.uri), r.mimeType) for r in listed.resources] == [("ui://artifact", "text/html;profile=mcp-app")]
    content = read.contents[0]
    assert (str(content.uri), content.mimeType) == ("ui://artifact", "text/html;profile=mcp-app")
    assert content.meta == {"ui": {"csp": {}}}
    assert "ui/initialize" in content.text and "create_comment" in content.text
    assert len(content.text.encode()) < 5 * 1024 * 1024


def test_a_comment_reaches_the_gallery_viewer(signed_in, idp, call):
    page, token = signed_in("alice"), idp.issue_token("alice")
    artifact = call(token, "publish_artifact", content="# Quarterly review\n\nRevenue grew 12%", filename="review.md",
                    title="Quarterly review", short_name="review", visibility="public").structuredContent["artifact"]
    saved = call(token, "create_comment", reference="review", quote="Revenue grew 12%",
                 comment="Cite the finance dashboard.").structuredContent
    comment = saved["comment"]
    assert (comment["version"], comment["author"], comment["body"]) == (1, "alice", "Cite the finance dashboard.")
    assert call(token, "get_artifact", reference=artifact["uid"]).structuredContent["comments"] == [comment]
    page.goto(artifact["url"])
    expect(page.locator("#comments-title")).to_have_text("Comments (1)")
    expect(page.locator("#comments-list")).to_contain_text("Cite the finance dashboard.")
    expect(page.locator("#comments-list")).to_contain_text("Revenue grew 12%")
    expect(page.frame_locator("iframe").locator("h1")).to_have_text("Quarterly review")


def test_tokens(base_url, idp, signed_in):
    def status(token):
        return httpx.post(f"{base_url}/mcp", headers={"Authorization": f"Bearer {token}",
                                                     "Accept": "application/json, text/event-stream"},
                          json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code
    token = idp.issue_token("erin")
    assert (status("made-up"), status(token)) == (401, 403)  # erin never opened the gallery
    signed_in("erin")
    assert status(token) == 200
    del idp.tokens[token]
    assert status(token) == 401


def test_client_discovers_the_authorization_server(base_url, idp):
    challenge = httpx.post(f"{base_url}/mcp").headers["www-authenticate"]
    metadata = httpx.get(challenge.split('resource_metadata="')[1].rstrip('"')).json()
    assert metadata["authorization_servers"] == [idp.url]
    assert httpx.get(f"{idp.url}/.well-known/openid-configuration").is_success
