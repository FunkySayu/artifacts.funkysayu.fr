"""The document MCP app, hosted by a stand-in for Open WebUI's MCPApp.svelte."""

import json

import httpx
from playwright.sync_api import expect

# Open WebUI's app_csp({}) for an empty _meta.ui.csp, and its outer iframe sandbox.
APP_CSP = ("default-src 'none'; script-src 'unsafe-inline' blob: ; style-src 'unsafe-inline' ; "
           "img-src data: blob: ; media-src data: blob: ; font-src 'none'; connect-src 'none'; "
           "frame-src 'none'; base-uri 'none'; object-src 'none'; form-action 'none'")

HOST = """<!doctype html>
<html><body style="margin:0">
<iframe id="app" sandbox="allow-scripts allow-downloads allow-popups" style="width:720px;height:300px;border:0"></iframe>
<script>
const APP_HTML = __APP__;
const TOOL_RESULT = __RESULT__;
const TOKEN = __TOKEN__;
const MCP_URL = __MCP_URL__;
const CSP = __CSP__;
const app = document.getElementById('app');
app.srcdoc = '<meta http-equiv="Content-Security-Policy" content="' + CSP.replace(/"/g, '&quot;') + '">' +
  '<style>*{scrollbar-width:none}::-webkit-scrollbar{display:none}</style>' + APP_HTML;
window.log = { toolCalls: [], messages: [] };

async function rpc(method, params) {
  const response = await fetch(MCP_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream',
      Authorization: 'Bearer ' + TOKEN },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: params || {} })
  });
  return (await response.json()).result;
}

window.addEventListener('message', async (event) => {
  if (event.source !== app.contentWindow) return;
  const msg = event.data;
  if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return;
  const reply = (result) => app.contentWindow.postMessage({ jsonrpc: '2.0', id: msg.id, result }, '*');
  const notify = (method, params) => app.contentWindow.postMessage({ jsonrpc: '2.0', method, params }, '*');
  if (msg.method === 'ui/initialize') {
    reply({ protocolVersion: '2026-01-26', hostInfo: { name: 'Open WebUI', version: 'test' },
      hostCapabilities: { openLinks: {}, downloadFile: {}, message: { text: {} }, serverTools: {},
        serverResources: {}, sandbox: { csp: {} } },
      hostContext: { theme: 'dark', platform: 'web', displayMode: 'inline', availableDisplayModes: ['inline'],
        locale: 'en-US', timeZone: 'UTC', containerDimensions: { width: 720, maxHeight: 10000 } } });
  } else if (msg.method === 'ui/notifications/initialized') {
    notify('ui/notifications/tool-input', { arguments: { reference: 'app-doc' } });
    notify('ui/notifications/tool-result', TOOL_RESULT);
  } else if (msg.method === 'tools/call') {
    window.log.toolCalls.push(msg.params);
    reply(await rpc('tools/call', msg.params));
  } else if (msg.method === 'ui/message') {
    window.log.messages.push(msg.params);
    reply({});
  } else if (msg.method === 'ui/notifications/size-changed') {
    app.style.height = Math.max(100, Math.min(10000, msg.params.height)) + 'px';
  } else if (msg.method === 'ui/resource-teardown' || msg.method === 'ping') {
    reply({});
  } else if (msg.method === 'ui/open-link') {
    reply({});
  }
});
</script>
</body></html>"""


def post_rpc(client, base_url, token, method, params=None):
    response = client.post(f"{base_url}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                           headers={"Accept": "application/json, text/event-stream",
                                    "Authorization": f"Bearer {token}"})
    response.raise_for_status()
    return response.json()["result"]


def test_the_app_renders_a_document_and_saves_a_comment(signed_in, idp, base_url, page):
    signed_in("alice")
    token = idp.issue_token("alice")
    client = httpx.Client(timeout=30)
    published = post_rpc(client, base_url, token, "tools/call", {
        "name": "publish_artifact", "arguments": {
            "content": "# Weekly metrics\n\nRevenue grew 12% quarter over quarter.", "filename": "metrics.md",
            "title": "Weekly metrics", "short_name": "app-doc", "visibility": "public"}})["structuredContent"]
    artifact = published["artifact"]
    result = post_rpc(client, base_url, token, "tools/call",
                      {"name": "get_artifact", "arguments": {"reference": "app-doc"}})["structuredContent"]
    app_html = post_rpc(client, base_url, token, "resources/read", {"uri": "ui://artifact"})["contents"][0]["text"]

    host = (HOST.replace("__APP__", json.dumps(app_html).replace("</", "<\\/"))
            .replace("__RESULT__", json.dumps({"content": [{"type": "text", "text": json.dumps(published)}],
                                               "structuredContent": result, "isError": False}))
            .replace("__TOKEN__", json.dumps(token)).replace("__MCP_URL__", json.dumps(f"{base_url}/mcp"))
            .replace("__CSP__", json.dumps(APP_CSP)))
    page.route(f"{base_url}/mcp-app-host", lambda route: route.fulfill(body=host, content_type="text/html"))
    page.goto(f"{base_url}/mcp-app-host")

    app = page.frame_locator("#app")
    doc = app.frame_locator("iframe")
    expect(app.locator("#title")).to_have_text("Weekly metrics")
    expect(doc.locator("h1")).to_have_text("Weekly metrics")
    expect(app.locator("#comments-title")).to_have_text("Comments (0)")

    doc.locator("p").evaluate("""(p) => {
      const range = document.createRange(); range.selectNodeContents(p);
      const selection = getSelection(); selection.removeAllRanges(); selection.addRange(range);
      document.dispatchEvent(new Event('selectionchange'));
    }""")
    expect(app.locator("#float")).to_be_visible()
    app.locator("#float").click()
    expect(app.locator("#quote")).to_have_text("Revenue grew 12% quarter over quarter.")
    app.locator("#text").fill("Cite the finance dashboard.")
    app.locator("#send").click()

    expect(app.locator("#comments-title")).to_have_text("Comments (1)")
    expect(app.locator("#comments-list")).to_contain_text("Cite the finance dashboard.")
    expect(app.locator("#status")).to_contain_text("Comment saved and sent to the chat.")

    log = page.evaluate("window.log")
    assert log["toolCalls"] == [{"name": "create_comment", "arguments": {
        "reference": artifact["uid"], "quote": "Revenue grew 12% quarter over quarter.",
        "comment": "Cite the finance dashboard.", "version": 1}}]
    message = log["messages"][0]["content"][0]["text"]
    assert log["messages"][0]["role"] == "user"
    assert "Weekly metrics" in message and artifact["uid"] in message and "version 1" in message
    assert "Revenue grew 12% quarter over quarter." in message and "Cite the finance dashboard." in message
    assert "update_artifact" in message
    assert page.request.get(f"/_/artifacts/{artifact['uid']}/comments").json()[0]["body"] == "Cite the finance dashboard."
