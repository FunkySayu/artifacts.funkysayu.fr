import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from playwright.sync_api import Page, expect

from .idp import CLIENT_ID, CLIENT_SECRET, IdP


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def base_url():  # picked up by pytest-playwright
    return f"http://127.0.0.1:{free_port()}"


@pytest.fixture(scope="session")
def idp(base_url):
    # "localhost" vs "127.0.0.1": the IdP is another site, so SameSite cookies behave as in production.
    with IdP(free_port(), f"{base_url}/_/auth/callback") as provider:
        yield provider


@pytest.fixture(scope="session", autouse=True)
def server(base_url, idp, tmp_path_factory):
    """The real server process, in its production auth mode."""
    tmp = tmp_path_factory.mktemp("server")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AUTH", "MCP_", "POST_LOGOUT"))} | {
        "AUTHENTIK_ISSUER": idp.url, "AUTHENTIK_CLIENT_ID": CLIENT_ID, "AUTHENTIK_CLIENT_SECRET": CLIENT_SECRET,
        "SECRET_KEY": "e2e", "BASE_URL": base_url, "DATA_DIR": str(tmp / "data")}
    with open(tmp / "server.log", "w+") as log:
        process = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", base_url.split(":")[-1]],
                                   cwd=Path(__file__).parents[2], env=env, stdout=log, stderr=log)
        try:
            for _ in range(150):
                try:
                    assert httpx.get(f"{base_url}/_/healthz").json() == {"status": "ok", "problems": []}
                    break
                except httpx.TransportError:
                    if process.poll() is not None:
                        break
                    time.sleep(0.1)
            else:
                process.kill()
            if process.poll() is not None:
                log.seek(0)
                pytest.fail(f"server did not start:\n{log.read()}")
            yield
        finally:
            process.terminate()
            process.wait()


def submit_credentials(page: Page, username: str, password: str | None = None) -> None:
    expect(page).to_have_title("Mock IdP")
    page.get_by_label("Username").fill(username)
    page.get_by_label("Password").fill(password or f"{username}-password")
    page.get_by_role("button", name="Log in").click()


def upload(page: Page, content: str, filename="a.txt", mime="text/plain", **fields) -> str:
    """Goes through the upload dialog, ends on the viewer and returns its URL."""
    page.goto("/")
    page.get_by_role("button", name="Upload").click()
    fill_upload(page, content, filename, mime, **fields)
    expect(page.locator("iframe")).to_be_visible()
    return page.url


def fill_upload(page: Page, content: str, filename="a.txt", mime="text/plain", visibility="private", **fields):
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("File").set_input_files({"name": filename, "mimeType": mime, "buffer": content.encode()})
    for label, value in fields.items():
        dialog.get_by_label(label.replace("_", " ")).fill(value)
    dialog.get_by_label("Visibility").select_option(visibility)
    dialog.get_by_role("button", name="Upload").click()


@pytest.fixture
def signed_in(new_context):
    """signed_in("alice"): a page in a fresh browser, logged in and showing the gallery."""
    def sign_in(username: str) -> Page:
        page = new_context().new_page()
        page.goto("/")
        submit_credentials(page, username)
        expect(page.locator("#name")).to_have_text(username.title())
        return page
    return sign_in
