import re

import pytest
from playwright.sync_api import expect

from .conftest import fill_upload, upload

PROBE = """<!doctype html><html><body><h1>static</h1><p></p><script>
const attempt = (f) => { try { return f() } catch (e) { return e.name } };
document.querySelector("h1").textContent = `cookie: ${attempt(() => document.cookie)}, parent: ${attempt(() => parent.document.title)}`;
fetch("/_/auth/me").then((r) => r.text(), () => "API blocked").then((t) => { document.querySelector("p").textContent = t });
</script></body></html>"""


# ---- upload dialog

def test_upload(signed_in, base_url):
    page = signed_in("alice")
    page.get_by_role("button", name="Upload").click()
    page.get_by_role("button", name="Cancel").click()
    expect(page.get_by_role("dialog")).to_be_hidden()

    page.get_by_role("button", name="Upload").click()
    fill_upload(page, "<html>cut", "r.html", "text/html", Title="Uploaded", Short_name="uploaded", Tags="ops, #infra")
    alert = page.get_by_role("dialog").get_by_role("alert")
    expect(alert).to_have_text("HTML appears truncated: <html> is never closed.")
    fill_upload(page, "<html><p>whole</html>", "r.html", "text/html")  # the other fields are kept
    expect(page).to_have_url(re.compile(f"{base_url}/a/[0-9a-f]{{32}}"))
    expect(page.get_by_role("heading", level=1)).to_have_text("Uploaded")

    page.goto("/")
    page.get_by_role("button", name="Upload").click()
    fill_upload(page, "x", Short_name="abc")  # the browser refuses to submit
    assert page.get_by_label("Short name").evaluate("e => e.validity.patternMismatch")
    fill_upload(page, "x", Short_name="uploaded")
    expect(alert).to_have_text("short_name 'uploaded' is already taken.")


# ---- gallery

def test_gallery_filters(signed_in):
    alice, bob = signed_in("alice"), signed_in("bob")
    upload(alice, "1", Title="walrus public", Short_name="walrus", Tags="arctic", visibility="public")
    upload(alice, "2", Title="walrus secret", visibility="private")
    upload(bob, "3", Title="walrus from bob")

    def search(page, text, scope):
        page.goto("/")
        page.get_by_label("Scope").select_option(scope)
        page.get_by_label("Filter").fill(text)
        page.get_by_label("Filter").press("Enter")
        return page.locator(".card strong")
    expect(search(alice, "walrus", "Mine")).to_have_text(["walrus secret", "walrus public"])
    expect(search(alice, "walrus", "All")).to_have_text(["walrus from bob", "walrus secret", "walrus public"])
    expect(search(bob, "walrus", "All")).to_have_text(["walrus from bob", "walrus public"])
    expect(search(bob, "walrus", "Mine")).to_have_text(["walrus from bob"])
    expect(search(bob, "no such thing", "All")).to_have_count(0)
    expect(bob.locator("#grid")).to_contain_text("No artifacts here")

    expect(search(bob, "arctic", "All")).to_have_text(["walrus public"])
    card = bob.locator(".card")
    for text in ("text/plain", "@alice", "/walrus", "#arctic"):
        expect(card).to_contain_text(text)
    card.click()
    expect(bob.get_by_role("heading", level=1)).to_have_text("walrus public")


def test_gallery_ignores_outdated_responses(signed_in):
    page = signed_in("alice")
    upload(page, "x", Title="late narwhal")
    page.goto("/")
    expect(page.locator(".card").first).to_be_visible()
    held = []
    page.route("**/_/artifacts?q=narwhal*", held.append)
    for text in ("narwhal", "no such thing"):
        page.get_by_label("Filter").fill(text)
        page.get_by_label("Filter").press("Enter")
    expect(page.locator("#grid")).to_contain_text("No artifacts here")
    assert held
    for route in held:
        with page.expect_response("**/_/artifacts?q=narwhal*"):
            route.continue_()
    page.wait_for_timeout(200)  # leave the page time to get it wrong
    expect(page.locator("#grid")).to_contain_text("No artifacts here")


# ---- viewer

@pytest.mark.parametrize("filename, mime, content, selector, text", [
    ("a.txt", "text/plain", "plain é", "body", "plain é"),
    ("a.md", "text/markdown", "# Heading", "h1", "Heading"),
    ("a.json", "application/json", '{"big":12345678901234567890}', "body", '{ "big": 12345678901234567890 }'),
    ("a.svg", "image/svg+xml", '<svg xmlns="http://www.w3.org/2000/svg"><text y="20">drawn</text></svg>', "text", "drawn"),
])
def test_renders(signed_in, filename, mime, content, selector, text):
    page = signed_in("alice")
    upload(page, content, filename, mime)
    expect(page.frame_locator("iframe").locator(selector)).to_have_text(text)


def test_html_runs_scripts_in_isolation(signed_in):
    page = signed_in("alice")
    url = upload(page, PROBE, "probe.html", "text/html")
    for frame in (page.frame_locator("iframe"), page):  # embedded, then opened directly
        expect(frame.locator("h1")).to_have_text("cookie: SecurityError, parent: SecurityError"
                                                 if frame is not page else re.compile("cookie: SecurityError"))
        expect(frame.locator("p")).to_have_text("API blocked")
        page.goto(url.replace("/a/", "/_/artifacts/") + "/raw")


def test_download_raw(signed_in, tmp_path):
    page = signed_in("alice")
    upload(page, "# Raw *md*", "a.md", "text/markdown", Title="My notes")
    page.get_by_role("button", name="Menu").click()
    with page.expect_download() as download:
        page.get_by_role("link", name="Download raw").click()
    assert download.value.suggested_filename == "My_notes.md"
    download.value.save_as(tmp_path / "raw")
    assert (tmp_path / "raw").read_text() == "# Raw *md*"


def test_menu_closes(signed_in):
    page = signed_in("alice")
    upload(page, "x")
    menu = page.locator("#menu")
    for close in (lambda: page.keyboard.press("Escape"), lambda: page.get_by_role("heading", level=1).click(),
                  lambda: page.locator("iframe").click()):
        page.get_by_role("button", name="Menu").click()
        expect(menu).to_be_visible()
        close()
        expect(menu).to_be_hidden()


def test_access(signed_in, new_context):
    alice, bob, anonymous = signed_in("alice"), signed_in("bob"), new_context().new_page()
    upload(alice, "shared text", Title="Shared", Short_name="shared", visibility="public")

    for visitor in (bob, anonymous):
        visitor.goto("/shared")
        expect(visitor.frame_locator("iframe").locator("body")).to_have_text("shared text")
        expect(visitor.locator("#byline")).to_contain_text("alice — ")
        expect(visitor.get_by_label("Access")).to_be_disabled()
        visitor.get_by_role("button", name="Menu").click()
        expect(visitor.get_by_role("link", name="Download raw")).to_be_visible()
        expect(visitor.get_by_role("button", name="Delete")).to_be_hidden()

    with alice.expect_response(lambda r: r.request.method == "PATCH"):
        alice.get_by_label("Access").select_option("Private")
    alice.reload()
    expect(alice.get_by_label("Access")).to_have_value("private")


def test_delete(signed_in, base_url):
    page = signed_in("alice")
    url = upload(page, "x", Title="Doomed pelican")
    for answer in ("dismiss", "accept"):
        page.once("dialog", lambda dialog: getattr(dialog, answer)())
        page.get_by_role("button", name="Menu").click()
        page.get_by_role("button", name="Delete").click()
        expect(page).to_have_url(url if answer == "dismiss" else f"{base_url}/")
    expect(page.get_by_text("Doomed pelican")).to_have_count(0)
    page.goto(url)
    expect(page.get_by_text("Artifact not found.")).to_be_visible()
