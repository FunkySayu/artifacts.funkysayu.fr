from playwright.sync_api import expect

from .conftest import submit_credentials


def test_login(page, base_url):
    page.goto("/")
    submit_credentials(page, "alice", "wrong")
    expect(page.get_by_role("alert")).to_have_text("Invalid credentials")
    assert page.request.get("/_/artifacts").status == 401

    submit_credentials(page, "alice")
    expect(page).to_have_url(f"{base_url}/")
    expect(page.locator("#name")).to_have_text("Alice")


def test_denied_at_the_idp(page):
    page.goto("/")
    page.get_by_role("button", name="Deny").click()
    expect(page.locator("body")).to_contain_text("Sign-in failed: access_denied The user said no")
    assert page.request.get("/_/artifacts").status == 401


def test_idp_failure_then_retry(page, idp):
    page.goto("/")
    idp.token_endpoint_down = True
    try:
        submit_credentials(page, "alice")
        expect(page.locator("body")).to_contain_text("Token exchange failed (HTTP 503)")
    finally:
        idp.token_endpoint_down = False
    assert page.request.get("/_/artifacts").status == 401
    page.goto("/")  # the IdP session is alive, no password needed
    expect(page.locator("#name")).to_have_text("Alice")


def test_callback_replay_is_refused(page, signed_in, base_url):
    with page.expect_request(lambda r: "/_/auth/callback" in r.url) as callback:
        page.goto("/")
        submit_credentials(page, "alice")
    expect(page.locator("#name")).to_have_text("Alice")
    for victim in (page, signed_in("bob")):
        victim.goto(callback.value.url)
        expect(victim.locator("body")).to_contain_text("Sign-in expired")


def test_logout_revokes_tokens_and_ends_the_sso_session(signed_in, idp):
    page = signed_in("dave")
    assert list(idp.tokens.values()).count("dave") == 2  # access + refresh
    page.get_by_role("button", name="Sign out").click()
    expect(page.locator("h1")).to_have_text("Signed out of the IdP")
    assert "dave" not in idp.tokens.values()
    assert page.request.get("/_/artifacts").status == 401
    page.goto("/")
    expect(page.get_by_label("Password")).to_be_visible()  # no silent sign-in


def test_logout_kills_copies_of_the_session_cookie(signed_in, new_context, idp):
    """Even when the IdP can't be told."""
    page, thief = signed_in("alice"), new_context()
    thief.add_cookies(page.context.cookies())
    assert thief.request.get("/_/artifacts").ok
    idp.revocation_endpoint_down = True
    try:
        page.get_by_role("button", name="Sign out").click()
        expect(page.locator("h1")).to_have_text("Signed out of the IdP")
    finally:
        idp.revocation_endpoint_down = False
    assert thief.request.get("/_/artifacts").status == 401


def test_expired_session_signs_back_in(signed_in, base_url):
    page = signed_in("alice")
    page.context.clear_cookies(name="ai_artifacts_session")
    page.get_by_label("Scope").select_option("All")  # the API's 401 sends the page through SSO
    page.wait_for_event("framenavigated", lambda f: f.url == f"{base_url}/")
    expect(page.locator("#name")).to_have_text("Alice")
    assert page.request.get("/_/artifacts").ok
