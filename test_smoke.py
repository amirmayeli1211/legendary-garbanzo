"""Local smoke tests using FastAPI TestClient — no deployment, no public traffic."""
from __future__ import annotations

from conftest import csrf, login


def test_login_and_me(client):
    data = login(client)
    assert data["token"] and data["csrf_token"]
    r = client.get("/api/v1/auth/me")
    assert r.status_code == 200 and r.json()["authenticated"]


def test_wrong_password_rate_limited(client):
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"password": "wrong"})
    r = client.post("/api/v1/auth/login", json={"password": "wrong"})
    assert r.status_code == 429


def test_security_headers_and_csp(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert "nosniff" in r.headers["x-content-type-options"]
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_health_budget_contract(client):
    r = client.get("/api/v1/health/budget")
    assert r.status_code == 200
    assert set(r.json()) == {"spent_usd", "remaining_usd", "heartbeat_enabled", "egress_gb"}


def test_proxy_user_secret_flow(client):
    data = login(client)
    h = csrf(data["csrf_token"])
    proxy = client.post("/api/v1/proxies", json={
        "name": "local", "host": "127.0.0.1", "port": 443,
        "secret": "a" * 32, "mode": "classic",
    }, headers=h)
    assert proxy.status_code == 201, proxy.text
    user = client.post("/api/v1/users", json={
        "name": "test-user", "traffic_limit_gb": 1, "days": 1, "max_connections": 1,
    }, headers=h)
    assert user.status_code == 201, user.text
    body = user.json()["user"]
    assert body["secret_once"] and body["secret_masked"].startswith("********")
    listing = client.get("/api/v1/users").json()
    assert "secret_once" not in str(listing)
    assert "********" in str(listing)


def test_validation_and_csrf(client):
    data = login(client)
    r = client.post("/api/v1/users", json={"name": "x", "traffic_limit_gb": 1})
    assert r.status_code == 403
    r = client.post("/api/v1/proxies", json={
        "name": "x", "host": "127.0.0.1", "port": 443, "secret": "invalid"
    }, headers=csrf(data["csrf_token"]))
    assert r.status_code == 400 and r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_error_contract(client):
    r = client.get("/api/v1/users/999999")
    assert r.status_code in (401, 404)
    body = r.json()
    assert "error" in body and "code" in body["error"]


def test_public_no_secret(client):
    r = client.get("/api/v1/public/proxies")
    assert r.status_code == 200
    assert "secret" not in r.text


def test_bad_numeric_query_returns_400(client):
    login(client)
    r = client.get("/api/v1/users?page=abc")
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_nonnumeric_query_and_body_return_400(client):
    login(client)
    for path in ("/api/v1/users?page=abc", "/api/v1/logs?page=abc",
                 "/api/v1/users/1/history?page=abc"):
        r = client.get(path)
        assert r.status_code == 400, (path, r.text)
        assert r.json()["error"]["code"] == "VALIDATION_ERROR"
    h = csrf(login(client)["csrf_token"])
    r = client.post("/api/v1/users", json={"name": "x", "traffic_limit_gb": "abc"}, headers=h)
    assert r.status_code == 400 and r.json()["error"]["code"] == "VALIDATION_ERROR"
