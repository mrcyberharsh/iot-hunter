"""Regression coverage for role-bound team and API-key access."""
import hashlib
import hmac
import json
import socket
import uuid

import pytest
import webapp

pytestmark = pytest.mark.integration


def test_team_api_key_is_shown_once_and_role_limits_mutations(client, auth_headers):
    created = client.post(
        "/api/team/users",
        headers=auth_headers,
        json={"username": "read-only", "role": "viewer"},
    )

    assert created.status_code == 201
    member = created.json()
    api_key = member["initial_api_key"]["api_key"]
    assert api_key.startswith("ioth_")

    listed_keys = client.get("/api/api-keys", headers=auth_headers)
    assert listed_keys.status_code == 200
    assert api_key not in listed_keys.text
    assert "token_hash" not in listed_keys.text

    login = client.post("/api/auth/token", headers={"X-API-Key": api_key})
    assert login.status_code == 200
    assert login.json()["role"] == "viewer"
    viewer_headers = {
        "Authorization": f"Bearer {login.json()['access_token']}"
    }

    assert client.get("/api/devices", headers=viewer_headers).status_code == 200
    denied_scan = client.post(
        "/api/scan",
        headers=viewer_headers,
        json={
            "subnet": "192.168.10.0/24",
            "ports": [80],
            "authorized": True,
        },
    )
    assert denied_scan.status_code == 403
    assert client.get("/api/team/users", headers=viewer_headers).status_code == 403

    key_id = member["initial_api_key"]["id"]
    revoked = client.delete(f"/api/api-keys/{key_id}", headers=auth_headers)
    assert revoked.status_code == 200
    assert client.get("/api/devices", headers=viewer_headers).status_code == 401


def test_disabled_team_member_cannot_exchange_key_for_session(client, auth_headers):
    created = client.post(
        "/api/team/users",
        headers=auth_headers,
        json={"username": "temporary-operator", "role": "operator"},
    )
    member = created.json()

    disabled = client.patch(
        f"/api/team/users/{member['id']}",
        headers=auth_headers,
        json={"role": "operator", "disabled": True},
    )
    assert disabled.status_code == 200

    login = client.post(
        "/api/auth/token",
        headers={"X-API-Key": member["initial_api_key"]["api_key"]},
    )
    assert login.status_code == 401


def test_invalid_admin_secret_is_not_hashed_as_an_api_key(client, monkeypatch):
    def reject_password_hashing(*_args, **_kwargs):
        raise AssertionError("An admin secret must not enter the API-key hash path.")

    monkeypatch.setattr(webapp.hashlib, "pbkdf2_hmac", reject_password_hashing)
    response = client.post(
        "/api/auth/token",
        headers={"X-Admin-Secret": "incorrect-admin-secret"},
    )

    assert response.status_code == 401


def test_api_key_hashes_use_salted_pbkdf2():
    raw_key = "ioth_" + "a" * 43
    first_hash = webapp._hash_api_key(raw_key)
    second_hash = webapp._hash_api_key(raw_key)

    assert first_hash.startswith("pbkdf2_sha256$600000$")
    assert first_hash != second_hash
    assert raw_key not in first_hash
    assert webapp._verify_api_key(raw_key, first_hash)
    assert not webapp._verify_api_key("ioth_" + "b" * 43, first_hash)


def test_legacy_sha256_api_keys_are_revoked_on_database_upgrade(client, auth_headers):
    raw_key = "ioth_" + "c" * 43
    with webapp.db() as conn:
        conn.execute(
            "INSERT INTO team_users(id,username,role,created_at) "
            "VALUES('legacy-key-user','legacy-key-user','viewer',?)",
            (webapp.datetime.now(webapp.UTC).isoformat(),),
        )
        conn.execute(
            "INSERT INTO api_keys"
            "(id,user_id,name,key_prefix,token_hash,created_at) "
            "VALUES('legacy-key','legacy-key-user','old key',?,?,?)",
            (
                raw_key[:12],
                hashlib.sha256(raw_key.encode("utf-8")).hexdigest(),
                webapp.datetime.now(webapp.UTC).isoformat(),
            ),
        )

    webapp.init_db()
    with webapp.db() as conn:
        row = conn.execute(
            "SELECT revoked_at FROM api_keys WHERE id='legacy-key'"
        ).fetchone()

    assert row["revoked_at"]
    assert client.post("/api/auth/token", headers={"X-API-Key": raw_key}).status_code == 401


def test_team_user_validation_and_bootstrap_protection(client, auth_headers):
    invalid = client.post(
        "/api/team/users",
        headers=auth_headers,
        json={"username": "bad name", "role": "admin"},
    )
    assert invalid.status_code == 422

    cannot_delete_admin = client.delete(
        "/api/team/users/local-admin",
        headers=auth_headers,
    )
    assert cannot_delete_admin.status_code == 400
    blank_key_name = client.post(
        "/api/api-keys",
        headers=auth_headers,
        json={"user_id": "local-admin", "name": "   "},
    )
    assert blank_key_name.status_code == 400
    assert client.get("/api/devices", headers=auth_headers).status_code == 200


def test_scan_history_filters_and_audit_log_excludes_credentials(client, auth_headers):
    with webapp.db() as conn:
        for status in ("completed", "failed"):
            conn.execute(
                "INSERT INTO scans(id,created_at,subnet,status,results,errors) "
                "VALUES(?,?,?,?,?,?)",
                (
                    uuid.uuid4().hex,
                    f"2026-01-0{1 if status == 'completed' else '2'}T00:00:00+00:00",
                    "192.168.10.0/24",
                    status,
                    json.dumps([{"ip": "192.168.10.2"}]) if status == "completed" else "[]",
                    "[]" if status == "completed" else json.dumps([{"error": "failed"}]),
                ),
            )

    page = client.get("/api/scans?limit=1&offset=0", headers=auth_headers)
    assert page.status_code == 200
    assert page.json()["total"] == 2
    assert len(page.json()["items"]) == 1

    failed = client.get("/api/scans?status=failed", headers=auth_headers)
    assert failed.json()["items"][0]["error_count"] == 1
    assert client.get("/api/scans?status=unknown", headers=auth_headers).status_code == 400

    created = client.post(
        "/api/team/users",
        headers=auth_headers,
        json={"username": "audited-user", "role": "viewer"},
    )
    assert created.status_code == 201
    audit = client.get("/api/audit-log", headers=auth_headers)
    assert audit.status_code == 200
    assert any(item["action"] == "post /api/team/users" for item in audit.json()["items"])
    assert "initial_api_key" not in audit.text


def test_scan_trends_are_aggregated_from_persisted_runs(client, auth_headers):
    with webapp.db() as conn:
        conn.execute(
            "INSERT INTO scans(id,created_at,subnet,status,results,errors) "
            "VALUES(?,?,?,?,?,?)",
            (
                uuid.uuid4().hex,
                webapp.datetime.now(webapp.UTC).isoformat(),
                "192.168.10.0/24",
                "completed",
                "[]",
                "[]",
            ),
        )
    response = client.get("/api/scans/trends?days=7", headers=auth_headers)
    assert response.status_code == 200
    today = webapp.datetime.now(webapp.UTC).date().isoformat()
    today_row = next(row for row in response.json()["items"] if row["date"] == today)
    assert today_row["total"] == 1
    assert today_row["completed"] == 1
    assert client.get("/api/scans/trends?days=91", headers=auth_headers).status_code == 422


def test_safe_application_settings_persist_and_drive_scan_defaults(
    client, auth_headers, monkeypatch
):
    settings = {
        "default_scan_timeout": 1.5,
        "default_scan_ports": [80, 443],
        "auto_refresh_seconds": 30,
        "history_page_size": 50,
    }
    saved = client.put("/api/settings", headers=auth_headers, json=settings)
    assert saved.status_code == 200
    assert saved.json() == settings
    assert client.get("/api/settings", headers=auth_headers).json() == settings

    calls = []
    monkeypatch.setattr(
        webapp,
        "launch_scan",
        lambda subnet, ports, timeout: calls.append((subnet, ports, timeout)) or "scan-id",
    )
    response = client.post(
        "/api/scan",
        headers=auth_headers,
        json={"subnet": "192.168.10.0/24", "authorized": True},
    )
    assert response.status_code == 200
    assert calls == [("192.168.10.0/24", [80, 443], 1.5)]


def test_application_settings_reject_non_allowlisted_ports(client, auth_headers):
    response = client.put(
        "/api/settings",
        headers=auth_headers,
        json={
            "default_scan_timeout": 3,
            "default_scan_ports": [1],
            "auto_refresh_seconds": 10,
            "history_page_size": 25,
        },
    )
    assert response.status_code == 400


def test_scheduled_scans_use_saved_settings_when_overrides_are_omitted(
    client, auth_headers
):
    settings = client.put(
        "/api/settings",
        headers=auth_headers,
        json={
            "default_scan_timeout": 1.5,
            "default_scan_ports": [80, 443],
            "auto_refresh_seconds": 30,
            "history_page_size": 50,
        },
    )
    assert settings.status_code == 200
    response = client.post(
        "/api/schedule",
        headers=auth_headers,
        json={"cron_expr": "0 6 * * *", "subnet": "192.168.10.0/24"},
    )
    assert response.status_code == 200
    assert response.json()["ports"] == [80, 443]
    assert response.json()["timeout"] == 1.5


def test_alert_secrets_are_encrypted_and_never_returned(client, auth_headers):
    token = "123456789:telegram-test-secret"
    response = client.post(
        "/api/alerts/config",
        headers=auth_headers,
        json={
            "telegram_enabled": True,
            "telegram_bot_token": token,
            "telegram_chat_id": "123456",
        },
    )
    assert response.status_code == 200
    assert token not in response.text

    with webapp.db() as conn:
        encrypted = conn.execute(
            "SELECT encrypted_config FROM alert_config WHERE id=1"
        ).fetchone()["encrypted_config"]
    assert token not in encrypted
    assert client.get("/api/alerts/config", headers=auth_headers).json() == {
        "telegram_enabled": True,
        "telegram_configured": True,
        "webhook_enabled": False,
        "webhook_configured": False,
    }

    webapp.record_alert("new_device", "New device detected.", {"ip": "192.168.10.5"})
    history = client.get("/api/alerts?limit=10", headers=auth_headers)
    assert history.status_code == 200
    assert history.json()["items"][0]["kind"] == "new_device"
    assert token not in history.text


def test_webhook_signing_secret_is_one_time_and_private_urls_are_rejected(
    client, auth_headers, monkeypatch
):
    configured = client.post(
        "/api/alerts/config",
        headers=auth_headers,
        json={
            "webhook_enabled": True,
            "webhook_url": "https://hooks.example.test/receive?credential=private",
        },
    )
    assert configured.status_code == 200
    secret = configured.json()["webhook_signing_secret"]
    assert secret
    assert "private" not in configured.text

    public_status = client.get("/api/alerts/config", headers=auth_headers)
    assert public_status.status_code == 200
    assert secret not in public_status.text
    assert "hooks.example.test" not in public_status.text

    with webapp.db() as conn:
        encrypted = conn.execute(
            "SELECT encrypted_config FROM alert_config WHERE id=1"
        ).fetchone()["encrypted_config"]
    assert "hooks.example.test" not in encrypted
    assert "private" not in encrypted

    def private_resolution(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

    monkeypatch.setattr(webapp.socket, "getaddrinfo", private_resolution)
    with pytest.raises(ValueError, match="public IPs"):
        webapp._send_webhook(
            "https://hooks.example.test/receive", secret, "harmless test"
        )


def test_webhook_posts_pinned_https_request_with_hmac_signature(monkeypatch):
    monkeypatch.setattr(
        webapp.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))
        ],
    )
    captured = {}

    class FakeResponse:
        status = 204

        @staticmethod
        def read(_limit):
            return b""

    class FakeConnection:
        def __init__(self, hostname, address):
            captured["hostname"] = hostname
            captured["address"] = address

        def request(self, method, path, body, headers):
            captured.update(method=method, path=path, body=body, headers=headers)

        @staticmethod
        def getresponse():
            return FakeResponse()

        @staticmethod
        def close():
            captured["closed"] = True

    monkeypatch.setattr(webapp, "_PinnedHTTPSConnection", FakeConnection)
    secret = "webhook-signing-secret"
    webapp._send_webhook(
        "https://hooks.example.test/receive?source=iot-hunter",
        secret,
        "scan completed",
    )
    expected_signature = hmac.new(
        secret.encode(),
        captured["headers"]["X-IoT-Hunter-Timestamp"].encode()
        + b"."
        + captured["body"],
        hashlib.sha256,
    ).hexdigest()
    assert captured["address"] == "8.8.8.8"
    assert captured["method"] == "POST"
    assert captured["path"] == "/receive?source=iot-hunter"
    assert captured["headers"]["X-IoT-Hunter-Timestamp"].isdigit()
    assert captured["headers"]["X-IoT-Hunter-Signature"] == f"sha256={expected_signature}"
    assert captured["closed"]


def test_alert_configuration_requires_encryption_key(client, auth_headers, monkeypatch):
    monkeypatch.delenv("IOT_HUNTER_ENCRYPTION_KEY")
    response = client.post(
        "/api/alerts/config",
        headers=auth_headers,
        json={
            "telegram_enabled": True,
            "telegram_bot_token": "123456789:private",
            "telegram_chat_id": "123456",
        },
    )
    assert response.status_code == 503
    assert "private" not in response.text


def test_alert_channels_can_be_updated_independently(client, auth_headers):
    telegram = client.post(
        "/api/alerts/config",
        headers=auth_headers,
        json={
            "telegram_enabled": True,
            "telegram_bot_token": "123456789:telegram-secret",
            "telegram_chat_id": "123456",
        },
    )
    assert telegram.status_code == 200
    webhook = client.post(
        "/api/alerts/config",
        headers=auth_headers,
        json={
            "webhook_enabled": True,
            "webhook_url": "https://hooks.example.test/receive",
        },
    )
    assert webhook.status_code == 200
    status = client.get("/api/alerts/config", headers=auth_headers).json()
    assert status["telegram_enabled"] and status["webhook_enabled"]

    client.post(
        "/api/alerts/config",
        headers=auth_headers,
        json={"telegram_enabled": False},
    )
    status = client.get("/api/alerts/config", headers=auth_headers).json()
    assert not status["telegram_enabled"]
    assert status["webhook_enabled"]

    client.post(
        "/api/alerts/config",
        headers=auth_headers,
        json={"webhook_enabled": False},
    )
    status = client.get("/api/alerts/config", headers=auth_headers).json()
    assert not status["telegram_configured"]
    assert not status["webhook_configured"]
