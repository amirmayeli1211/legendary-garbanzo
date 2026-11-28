"""Regression tests for the Railway bootstrap / engine path mismatch."""
from __future__ import annotations

from pathlib import Path

import pytest

from engine import (
    DEFAULT_BINARY,
    DEFAULT_CONFIG_DIR,
    EngineConfig,
    EngineConfigError,
    build_command,
)
from daemon import DaemonConfig

ROOT = Path(__file__).resolve().parent


def test_missing_binary_error_points_to_bootstrap(tmp_path):
    cfg = EngineConfig(binary=str(tmp_path / "missing-proxy"), secrets=["a" * 32])
    with pytest.raises(EngineConfigError, match="install_mtproxy.sh"):
        build_command(cfg)


def test_engine_defaults_match_install_script_defaults():
    script = (ROOT / "install_mtproxy.sh").read_text(encoding="utf-8")
    assert f"${{{'MTPROXY_BIN'}:-{DEFAULT_BINARY}}}" in script
    assert f"${{{'MTPROXY_DATA_DIR'}:-{DEFAULT_CONFIG_DIR}}}" in script
    cfg = EngineConfig()
    assert cfg.binary == DEFAULT_BINARY
    assert cfg.config_dir == DEFAULT_CONFIG_DIR


def test_script_uses_upstream_binary_location():
    # Upstream Makefile emits objs/bin/mtproto-proxy, never a root-level binary.
    script = (ROOT / "install_mtproxy.sh").read_text(encoding="utf-8")
    assert "$SRC/objs/bin/mtproto-proxy" in script


def test_railway_uses_nixpacks_builder():
    # The Docker builder fails at BUILD_IMAGE on this Railway account.
    railway = (ROOT / "railway.toml").read_text(encoding="utf-8")
    assert 'builder = "nixpacks"' in railway


def test_nixpacks_installs_dev_headers_at_build():
    # Nix packages alone do not expose openssl headers to gcc.
    nixpacks = (ROOT / "nixpacks.toml").read_text(encoding="utf-8")
    assert "aptPkgs" in nixpacks
    assert "libssl-dev" in nixpacks
    assert "zlib1g-dev" in nixpacks


def test_daemon_upstream_matches_engine_flag():
    # DaemonConfig.upstream_port is where the daemon forwards clients; it must
    # be the same port the engine listens on via -H.
    assert DaemonConfig().upstream_port == EngineConfig().upstream_port == 8444


def test_engine_unavailable_without_secrets(client):
    assert client.get("/api/v1/health").json()["engine"] == "unavailable"


def test_supervisor_starts_when_assets_and_secret_present(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    import engine as engine_module
    import main

    binary = tmp_path / "mtproto-proxy"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)
    (tmp_path / "proxy-secret").write_text("secret")
    (tmp_path / "proxy-multi.conf").write_text("config")
    secret = "a" * 32

    class FakeSupervisor:
        started = False
        stopped = False

        def __init__(self, cfg):
            self.cfg = cfg

        async def start(self):
            type(self).started = True

        async def stop(self):
            type(self).stopped = True

        @property
        def running(self):
            return True

    def fake_config(*args, **kwargs):
        kwargs.setdefault("binary", str(binary))
        kwargs.setdefault("config_dir", str(tmp_path))
        kwargs.setdefault("secrets", [secret])
        return engine_module.EngineConfig(*args, **kwargs)

    monkeypatch.setenv("MTPROXY_SECRETS", secret)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "rix.db"))
    monkeypatch.setattr(main, "EngineConfig", fake_config)
    monkeypatch.setattr(main, "EngineSupervisor", FakeSupervisor)

    app = main.create_app()
    with TestClient(app) as client:
        assert FakeSupervisor.started
        assert client.get("/api/v1/health").json()["engine"] == "ready"
    assert FakeSupervisor.stopped


def test_describe_command_redacts_every_secret():
    from engine import describe_command

    secrets = ["a" * 32, "b" * 32]
    cmd = ["mtproto-proxy", "-S", secrets[0], "-S", secrets[1], "--aes-pwd", "/x"]
    text = describe_command(cmd)
    assert all(secret not in text for secret in secrets)
    assert text.count("****") == 2
    assert "/x" in text
