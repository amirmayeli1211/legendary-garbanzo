"""Tests for the main-domain Xray VLESS + WebSocket version."""
from __future__ import annotations

import json
from urllib.parse import parse_qs, urlparse

import pytest

import xray

UUID = "3f2a1c4e-5b6d-4f7a-8c9b-0d1e2f3a4b5c"
DOMAIN = "rix-mtproxy-production.up.railway.app"
PATH = "/ws-rix-test"


@pytest.fixture
def xray_env(monkeypatch, tmp_path):
    monkeypatch.setenv("XRAY_UUID", UUID)
    monkeypatch.setenv("XRAY_WS_PATH", PATH)
    monkeypatch.setenv("RAILWAY_PUBLIC_DOMAIN", DOMAIN)
    monkeypatch.setenv("PANEL_PORT", "8081")
    monkeypatch.setenv("XRAY_DATA_DIR", str(tmp_path))
    return tmp_path


def test_vless_link_uses_main_domain_and_real_transport(xray_env):
    url = xray.settings().link
    u = urlparse(url)
    assert u.scheme == "vless"
    assert u.hostname == DOMAIN
    assert u.port == 443
    assert u.username.lower() == UUID
    q = parse_qs(u.query)
    assert q["security"] == ["tls"]
    assert q["type"] == ["ws"]
    assert q["host"] == [DOMAIN]
    assert q["path"] == [PATH]
    assert u.fragment == "RIX-Xray"


def test_public_projection_has_no_client_id(xray_env):
    assert "client_id" not in json.dumps(xray.settings().public())
    assert xray.settings().public()["domain"] == DOMAIN


def test_generated_config_and_caddyfile(xray_env):
    cfg = xray.settings()
    config_path = xray.write_config(cfg)
    data = json.loads(config_path.read_text(encoding="utf-8"))
    inbound = data["inbounds"][0]
    assert inbound["protocol"] == "vless"
    assert inbound["streamSettings"]["network"] == "ws"
    assert inbound["streamSettings"]["wsSettings"]["path"] == PATH
    assert inbound["settings"]["clients"][0]["id"] == UUID
    caddy = (xray_env / "Caddyfile").read_text(encoding="utf-8")
    assert f"handle {PATH}*" in caddy
    assert "reverse_proxy 127.0.0.1:8081" in caddy


def test_settings_reject_invalid_uuid(monkeypatch):
    monkeypatch.setenv("XRAY_UUID", "not-a-uuid")
    monkeypatch.setenv("RAILWAY_PUBLIC_DOMAIN", DOMAIN)
    with pytest.raises(ValueError):
        xray.settings()


def test_xray_endpoints_require_auth_and_return_link(client, xray_env):
    assert client.get("/api/v1/xray/link").status_code == 401
    from conftest import login
    login(client)
    r = client.get("/api/v1/xray/link")
    assert r.status_code == 200, r.text
    body = r.json()
    u = urlparse(body["url"])
    assert u.scheme == "vless" and u.hostname == DOMAIN
    assert body["qr_data"].startswith("data:image/")
    s = client.get("/api/v1/xray/status").json()
    assert s["configured"] is True
