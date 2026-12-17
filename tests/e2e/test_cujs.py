"""Critical user journeys around who can see what. "Unpublished" means private."""

import pytest
from playwright.sync_api import Page, expect

from .conftest import submit_credentials, upload


def expect_visible(page: Page, text: str) -> None:
    expect(page.frame_locator("iframe").locator("body")).to_have_text(text)


def expect_refused(page: Page) -> None:
    expect(page.get_by_text("This artifact is private.")).to_be_visible()
    expect(page.locator("iframe")).to_have_count(0)


def expect_login(page: Page) -> None:
    expect(page).to_have_title("Mock IdP")
    expect(page.get_by_label("Password")).to_be_visible()


@pytest.fixture
def unpublished(signed_in):
    """URL of alice's private artifact."""
    return upload(signed_in("alice"), "top secret", Title="Unpublished plan", visibility="private")


def test_signed_in_user_cannot_view_someone_elses_unpublished_artifact(signed_in, unpublished):
    bob = signed_in("bob")
    bob.goto(unpublished)
    expect_refused(bob)
    expect(bob.get_by_text("Unpublished plan")).to_have_count(0)
    raw = bob.request.get(unpublished.replace("/a/", "/_/artifacts/") + "/raw")
    assert raw.status == 403 and "top secret" not in raw.text()


@pytest.mark.parametrize("username, allowed", [("alice", True), ("bob", False)])
def test_anonymous_user_signs_in_to_view_an_unpublished_artifact(page, unpublished, username, allowed):
    page.goto(unpublished)
    expect_login(page)
    submit_credentials(page, username)
    expect(page).to_have_url(unpublished)
    expect_visible(page, "top secret") if allowed else expect_refused(page)


def test_unpublished_artifact_is_gone_after_logout(signed_in, unpublished):
    page = signed_in("alice")
    page.goto(unpublished)
    expect_visible(page, "top secret")
    page.goto("/")
    page.get_by_role("button", name="Sign out").click()
    expect(page.get_by_text("Signed out of the IdP")).to_be_visible()

    page.goto(unpublished)
    expect_login(page)
    raw = unpublished.replace("/a/", "/_/artifacts/") + "/raw?render=true"  # what the iframe had loaded
    page.goto(raw)
    expect(page.locator("body")).to_contain_text("Not signed in.")


def test_back_button_after_logout_shows_nothing(signed_in, unpublished):
    page = signed_in("alice")
    page.goto(unpublished)
    expect_visible(page, "top secret")
    page.goto("/")
    page.get_by_role("button", name="Sign out").click()
    expect(page.get_by_text("Signed out of the IdP")).to_be_visible()
    for _ in range(2):  # the gallery, then the artifact
        page.go_back(wait_until="commit")
        expect_login(page)


def test_anonymous_user_can_view_a_public_artifact(page, signed_in):
    url = upload(signed_in("alice"), "for everyone", Title="Published plan", Short_name="published-plan",
                 visibility="public")
    for address in (url, "/published-plan"):
        page.goto(address)
        expect(page.get_by_role("heading", level=1)).to_have_text("Published plan")
        expect_visible(page, "for everyone")


def test_anonymous_user_is_asked_to_sign_in_on_the_gallery(page):
    page.goto("/")
    expect_login(page)


def test_gallery_lists_only_the_users_own_artifacts(signed_in):
    frank, grace = signed_in("frank"), signed_in("grace")  # they own nothing else
    upload(frank, "1", Title="Frank public")
    upload(frank, "2", Title="Frank private", visibility="private")
    upload(grace, "3", Title="Grace public")
    upload(grace, "4", Title="Grace private", visibility="private")
    for page, titles in ((frank, ["Frank private", "Frank public"]), (grace, ["Grace private", "Grace public"])):
        page.goto("/")
        expect(page.locator(".card strong")).to_have_text(titles)  # exactly these
