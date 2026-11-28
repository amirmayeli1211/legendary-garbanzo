"""Telegram shareable links must be real and clickable, never masked."""
from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

from conftest import csrf, login

SECRET = "0123456789abcdef0123456789abcdef"


def _assert_telegram_link(url: str, host: str, port: int, secret: str) -> None:
    parsed = urlparse(url)
    assert parsed.scheme == "https"
    assert parsed.netloc == "t.me"
    assert parsed.path == "/proxy"
    q = parse_qs(parsed.query)
    assert q["server"] == [host]
    assert q["port"] == [str(port)]
    assert q["secret"] == [secret]
    assert re.fullmatch(r"[0-9a-f]{32}", q["secret"][0])


def _new_proxy(client, token):
    r = client.post("/api/v1/proxies", json={
        "name": "link-test-proxy", "host": "proxy.example.com", "port": 443,
        "secret": "a" * 32, "mode": "classic",
    }, headers=csrf(token))
    assert r.status_code == 201, r.text
    return r.json()["proxy"]


def test_user_link_is_one_click_and_uses_real_secret(client):
    data = login(client)
    proxy = _new_proxy(client, data["csrf_token"])
    user = client.post("/api/v1/users", json={
        "name": "link-test", "traffic_limit_gb": 1, "days": 1,
        "max_connections": 1, "secret": SECRET,
        "proxy_id": proxy["id"],
    }, headers=csrf(data["csrf_token"]))
    assert user.status_code == 201, user.text
    uid = user.json()["user"]["id"]

    link = client.get(f"/api/v1/users/{uid}/link").json()
    _assert_telegram_link(link["url"], proxy["host"], proxy["port"], SECRET)
    assert link["qr_data"].startswith("data:image")


def test_proxy_link_is_one_click(client):
    data = login(client)
    proxy = _new_proxy(client, data["csrf_token"])
    user = client.post("/api/v1/users", json={
        "name": "proxy-link-test", "traffic_limit_gb": 1, "days": 1,
        "max_connections": 1, "secret": SECRET,
    }, headers=csrf(data["csrf_token"]))
    assert user.status_code == 201, user.text
    uid = user.json()["user"]["id"]

    link = client.get(
        f"/api/v1/proxies/{proxy['id']}/link?user_id={uid}").json()
    _assert_telegram_link(link["url"], proxy["host"], proxy["port"], SECRET)


def test_sponsored_qr_uses_real_secret_not_masked(client):
    data = login(client)
    created = client.post("/api/v1/sponsored-proxies", json={
        "name": "sponsor-link-test", "host": "sponsor.example.com", "port": 443,
        "secret": SECRET, "starts_at": "2020-01-01T00:00:00Z",
        "ends_at": "2099-01-01T00:00:00Z", "priority": 1,
    }, headers=csrf(data["csrf_token"]))
    assert created.status_code == 201, created.text
    item = created.json()["item"]

    qr = client.get(f"/api/v1/sponsored-proxies/{item['id']}/qr").json()
    _assert_telegram_link(qr["url"], "sponsor.example.com", 443, SECRET)

    # The public/list views must still hide the raw secret.
    listed = client.get("/api/v1/sponsored-proxies").json()["items"]
    assert SECRET not in str(listed)
