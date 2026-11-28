"""Regression tests for the flat UI assets (root must not be a 404)."""
from __future__ import annotations

from conftest import login, csrf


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
