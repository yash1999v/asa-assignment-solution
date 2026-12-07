import base64
import json
import logging
import os
import sys
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Ensure app/ is importable when running `pytest tests/ -v` from repo root
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app")))

import models  # noqa: E402
from database import Base, get_db  # noqa: E402
from main import app  # noqa: E402

SQLALCHEMY_TEST_DATABASE_URL = "sqlite:///./test_vulntracker.db"
engine = create_engine(
    SQLALCHEMY_TEST_DATABASE_URL, connect_args={"check_same_thread": False}
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


def register_and_login(username="alice", email="alice@example.com", password="StrongPassword123!"):
    reg = client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    assert reg.status_code == 201, reg.text
    login = client.post(
        "/auth/login",
        json={"username": username, "password": password},
    )
    assert login.status_code == 200, login.text
    return login.json()["access_token"]


def auth_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def create_sample_scan(token: str, title="SQL Injection in Search", cve_id="CVE-2024-0001"):
    resp = client.post(
        "/scans",
        headers=auth_headers(token),
        json={
            "title": title,
            "description": "Unsanitized input in query builder",
            "severity": "critical",
            "cve_id": cve_id,
            "affected_component": "app/database.py",
            "remediation_notes": "Use parameterized queries",
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


# ---------------------------------------------------------------------------
# Baseline API tests
# ---------------------------------------------------------------------------

def test_health():
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok", "service": "vulntracker-api"}


def test_register_user():
    res = client.post(
        "/auth/register",
        json={"username": "bob", "email": "bob@example.com", "password": "Password123!"},
    )
    assert res.status_code == 201
    assert res.json()["username"] == "bob"


def test_register_duplicate_username():
    register_and_login("alice", "alice@example.com")
    res = client.post(
        "/auth/register",
        json={"username": "alice", "email": "other@example.com", "password": "Password123!"},
    )
    assert res.status_code == 400


def test_login_success():
    token = register_and_login()
    assert isinstance(token, str) and len(token) > 10


def test_login_wrong_password():
    register_and_login()
    res = client.post(
        "/auth/login",
        json={"username": "alice", "password": "WrongPassword!"},
    )
    assert res.status_code == 401


def test_create_scan():
    token = register_and_login()
    scan = create_sample_scan(token)
    assert scan["title"] == "SQL Injection in Search"
    assert scan["severity"] == "critical"


def test_list_scans():
    token = register_and_login()
    create_sample_scan(token)
    res = client.get("/scans", headers=auth_headers(token))
    assert res.status_code == 200
    assert len(res.json()) == 1


def test_search_scans():
    token = register_and_login()
    create_sample_scan(token, title="OpenSSL Heartbleed", cve_id="CVE-2014-0160")
    res = client.get("/scans/search?q=Heartbleed", headers=auth_headers(token))
    assert res.status_code == 200
    body = res.json()
    assert body["count"] == 1
    assert body["results"][0]["title"] == "OpenSSL Heartbleed"


def test_update_scan_status():
    token = register_and_login()
    scan = create_sample_scan(token)
    res = client.patch(
        f"/scans/{scan['id']}",
        headers=auth_headers(token),
        json={"status": "resolved", "remediation_notes": "Patched"},
    )
    assert res.status_code == 200
    assert res.json()["status"] == "resolved"


def test_delete_scan():
    token = register_and_login()
    scan = create_sample_scan(token)
    res = client.delete(f"/scans/{scan['id']}", headers=auth_headers(token))
    assert res.status_code == 204
    get_res = client.get(f"/scans/{scan['id']}", headers=auth_headers(token))
    assert get_res.status_code == 404


# ---------------------------------------------------------------------------
# Task 1: Shared Report Link tests
# ---------------------------------------------------------------------------

def test_share_link_without_password():
    token = register_and_login()
    scan = create_sample_scan(token)

    share_res = client.post(f"/scans/{scan['id']}/share", headers=auth_headers(token))
    assert share_res.status_code == 201
    share_data = share_res.json()
    assert "/share/" in share_data["share_url"]
    assert share_data["password_protected"] is False

    share_token = share_data["share_url"].rsplit("/", 1)[-1]
    public_res = client.get(f"/share/{share_token}")
    assert public_res.status_code == 200
    assert public_res.headers.get("cache-control") == "no-store"
    assert public_res.headers.get("referrer-policy") == "no-referrer"
    public_data = public_res.json()
    assert public_data["title"] == scan["title"]
    assert "owner_id" not in public_data


def test_share_link_with_password():
    token = register_and_login()
    scan = create_sample_scan(token)

    share_res = client.post(
        f"/scans/{scan['id']}/share",
        headers=auth_headers(token),
        json={"password": "ReportSecret!99"},
    )
    assert share_res.status_code == 201
    share_token = share_res.json()["share_url"].rsplit("/", 1)[-1]

    # Missing password -> 401
    no_pw = client.get(f"/share/{share_token}")
    assert no_pw.status_code == 401

    # Wrong password -> 401
    bad_pw = client.get(f"/share/{share_token}?password=wrong")
    assert bad_pw.status_code == 401

    # Correct password via query parameter -> 200
    ok_query = client.get(f"/share/{share_token}?password=ReportSecret!99")
    assert ok_query.status_code == 200
    assert ok_query.json()["id"] == scan["id"]

    # Correct password via X-Share-Password header -> 200
    ok_header = client.get(
        f"/share/{share_token}",
        headers={"X-Share-Password": "ReportSecret!99"},
    )
    assert ok_header.status_code == 200
    assert ok_header.json()["id"] == scan["id"]


def test_share_link_expired_returns_410():
    token = register_and_login()
    scan = create_sample_scan(token)

    share_res = client.post(f"/scans/{scan['id']}/share", headers=auth_headers(token))
    share_token = share_res.json()["share_url"].rsplit("/", 1)[-1]

    # Force expiry in DB
    db = TestingSessionLocal()
    try:
        record = (
            db.query(models.SharedReportLink)
            .filter(models.SharedReportLink.token == share_token)
            .first()
        )
        record.expires_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()

    expired_res = client.get(f"/share/{share_token}")
    assert expired_res.status_code == 410


def test_share_link_owner_isolation_prevents_idor():
    alice_token = register_and_login("alice", "alice@example.com")
    bob_token = register_and_login("bob", "bob@example.com")
    alice_scan = create_sample_scan(alice_token)

    # Bob must not be able to create a share link for Alice's scan
    res = client.post(f"/scans/{alice_scan['id']}/share", headers=auth_headers(bob_token))
    assert res.status_code == 404


# ---------------------------------------------------------------------------
# Task 3: Security regression tests
# ---------------------------------------------------------------------------

def test_sql_injection_blocked_in_search():
    alice_token = register_and_login("alice", "alice@example.com")
    bob_token = register_and_login("bob", "bob@example.com")
    create_sample_scan(alice_token, title="Alice Secret Finding")
    create_sample_scan(bob_token, title="Bob Normal Finding")

    payload = "' OR '1'='1"
    res = client.get(f"/scans/search?q={payload}", headers=auth_headers(bob_token))
    assert res.status_code == 200
    assert res.json()["count"] == 0


def test_jwt_none_algorithm_rejected():
    register_and_login("alice", "alice@example.com")
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps({"sub": "alice"}).encode()).decode().rstrip("=")
    forged_token = f"{header}.{body}."

    res = client.get("/scans", headers=auth_headers(forged_token))
    assert res.status_code == 401


def test_get_scan_idor_blocked():
    alice_token = register_and_login("alice", "alice@example.com")
    bob_token = register_and_login("bob", "bob@example.com")
    alice_scan = create_sample_scan(alice_token)

    res = client.get(f"/scans/{alice_scan['id']}", headers=auth_headers(bob_token))
    assert res.status_code == 404


def test_login_does_not_log_plaintext_password(caplog):
    secret_pw = "SuperSecretPassword!42"
    register_and_login("alice", "alice@example.com", password=secret_pw)
    with caplog.at_level(logging.INFO):
        client.post("/auth/login", json={"username": "alice", "password": secret_pw})
        client.post("/auth/login", json={"username": "alice", "password": "WrongSecretPassword!99"})
    assert secret_pw not in caplog.text
    assert "WrongSecretPassword!99" not in caplog.text


def test_cors_does_not_reflect_untrusted_origin():
    res = client.get("/health", headers={"Origin": "https://evil.example.com"})
    assert res.status_code == 200
    assert res.headers.get("access-control-allow-origin") != "https://evil.example.com"
