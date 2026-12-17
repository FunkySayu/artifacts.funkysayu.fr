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

    assert "From the agent" in call(token, "get_artifact", reference="agent-report").structuredContent["ui_resource"]["html"]
    signed_in("bob")
    refused = call(idp.issue_token("bob"), "get_artifact", reference="agent-report")
    assert refused.isError and "No artifact matching" in refused.content[0].text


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
