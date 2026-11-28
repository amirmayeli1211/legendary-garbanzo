"""Tests for the read-only server inventory script."""
from __future__ import annotations

import json

import server_info


def _offline(monkeypatch):
    """Keep tests deterministic and free of network calls."""
    monkeypatch.setattr(server_info, "_public_ip", lambda: "203.0.113.7")
    monkeypatch.setattr(server_info, "_panel_health", lambda port: {"reachable": False})


def test_collects_at_least_twenty_public_items(monkeypatch):
    _offline(monkeypatch)
    data = server_info.collect()
    assert len(data) >= 20
    assert set(server_info.LABELS).issubset(data)
    assert data["public_ip"] == "203.0.113.7"
    cores = data["cpu_cores"]
    assert isinstance(cores, int) and cores >= 1
    assert isinstance(data["listening_ports"], list)
    assert isinstance(data["dns_servers"], list)
    assert isinstance(data["mtproxy_process"], dict)


def test_no_secret_env_value_is_collected_or_printed(monkeypatch):
    sentinel = "TOPSECRET_SENTINEL_42"
    monkeypatch.setenv("RIX_SECRET_SENTINEL", sentinel)
    _offline(monkeypatch)
    data = server_info.collect()
    text = server_info.render_text(data)
    blob = json.dumps(data, ensure_ascii=False)
    assert sentinel not in text and sentinel not in blob
    forbidden = ("token", "password", "secret", "private_key", "api_key")
    assert not any(word in key.lower() for key in data for word in forbidden)


def test_json_and_text_cli_modes(monkeypatch, capsys):
    _offline(monkeypatch)
    assert server_info.main(["--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["hostname"] and parsed["architecture"]

    assert server_info.main(["--text"]) == 0
    text = capsys.readouterr().out
    assert "rix@" in text
    assert "Host:" in text and "Public IP:" in text
    assert not any("\u0600" <= ch <= "\u06FF" for ch in text)
