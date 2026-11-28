"""Regression tests for the flat UI assets (root must not be a 404)."""
from __future__ import annotations

from pathlib import Path

from conftest import login, csrf


def test_csp_allows_inline_styles_used_by_charts(client):
    r = client.get("/")
    csp = r.headers["content-security-policy"]
    assert "style-src 'self' 'unsafe-inline'" in csp, "chart/bar inline styles get blocked"


def test_hidden_modal_cannot_cover_login(client):
    css = (Path(__file__).parent / "ui_styles.css").read_text()
    assert "[hidden]{display:none!important}" in css, "modal overlay would block clicks"


def test_boot_checks_auth_before_loading_pages(client):
    js = (Path(__file__).parent / "ui_app.js").read_text()
    boot = js.split("async function boot()", 1)[1].split("function loginScreen()", 1)[0]
    assert boot.index("/auth/me") < boot.index("go("), "dashboard 401s before the auth check"


def test_root_serves_login_page(client):
    r = client.get("/")
    assert r.status_code == 200, r.text
    assert "RIX MTProxy Manager" in r.text
    assert "/static/app.js" in r.text


def test_flat_ui_assets_are_served(client):
    expected = {
        "/static/styles.css": "text/css",
        "/static/app.js": "javascript",
    }
    for path, fragment in expected.items():
        r = client.get(path)
        assert r.status_code == 200, (path, r.text)
        assert fragment in r.headers["content-type"]


def test_login_sets_session_and_me(client):
    data = login(client)
    assert "token" in data and "csrf_token" in data
    r = client.get("/api/v1/auth/me")
    assert r.status_code == 200, r.text
    assert r.json()["authenticated"] is True
