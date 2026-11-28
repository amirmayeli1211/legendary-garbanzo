"""Fresh app per test to isolate sessions and rate-limit counters."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ["SESSION_SECRET"] = "x" * 48
os.environ["ADMIN_PASSWORD"] = "local-test-password"


@pytest.fixture
def client():
    os.environ["DB_PATH"] = str(Path(tempfile.mkdtemp()) / "rix.db")
    from main import create_app
    import auth as auth_module

    # TestClient runs over plain http; Secure cookies are intentionally dropped.
    # Patch only in the test process so the production path keeps Secure=True.
    real_json = auth_module.JSONResponse

    class TestJsonResponse(real_json):
        def set_cookie(self, key, value="", *args, **kwargs):
            kwargs["secure"] = False
            return super().set_cookie(key, value, *args, **kwargs)

    auth_module.JSONResponse = TestJsonResponse

    app = create_app()
    with TestClient(app) as c:
        yield c


def csrf(token: str) -> dict[str, str]:
    return {"X-CSRF-Token": token}


def login(c):
    r = c.post("/api/v1/auth/login", json={"password": "local-test-password"})
    assert r.status_code == 200, r.text
    return r.json()
