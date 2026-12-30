# SPDX-FileCopyrightText: 2026 MR Cyber Pulse
# SPDX-License-Identifier: AGPL-3.0-or-later
"""IoT Hunter v4.0 web/API layer.

The v3.1 discovery and fingerprint modules remain the scanning engine.
Only private IPv4 ranges up to /24 are accepted by this service.
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import ssl
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

import yaml
from apscheduler.jobstores.base import JobLookupError
from apscheduler.schedulers.background import BackgroundScheduler
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from modules.discovery import scan_target_network
from modules.reporting import sanitize_report_data
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask

from modules import fingerprint

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BACKEND_DIR.parent
FRONTEND_DIR = PROJECT_DIR / "frontend"
DATA_DIR = Path(os.getenv("IOT_HUNTER_DATA", PROJECT_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
CONFIG_PATH = Path(os.getenv("IOT_HUNTER_CONFIG", BACKEND_DIR / "config.yaml"))
DB_PATH = Path(os.getenv("IOT_HUNTER_DB", DATA_DIR / "iot.db"))
CONFIG = yaml.safe_load(CONFIG_PATH.read_text()) if CONFIG_PATH.exists() else {}
SCAN_CFG = CONFIG.get("scan", {})
ALLOWED_PORTS = {21, 22, 23, 53, 80, 139, 443, 445, 1883, 8883, 8080, 8443}
API_KEY_HASH_ITERATIONS = 600_000
API_KEY_SALT_BYTES = 16
logger = logging.getLogger(__name__)


def _hash_api_key(raw_key: str) -> str:
    salt = secrets.token_bytes(API_KEY_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        raw_key.encode("utf-8"),
        salt,
        API_KEY_HASH_ITERATIONS,
        dklen=32,
    )
    return f"pbkdf2_sha256${API_KEY_HASH_ITERATIONS}${salt.hex()}${digest.hex()}"


def _verify_api_key(raw_key: str, stored_hash: str) -> bool:
    try:
        algorithm, iteration_text, salt_hex, digest_hex = stored_hash.split("$")
        iterations = int(iteration_text)
        salt = bytes.fromhex(salt_hex)
        expected_digest = bytes.fromhex(digest_hex)
    except (AttributeError, TypeError, ValueError):
        return False
    if (
        algorithm != "pbkdf2_sha256"
        or iterations != API_KEY_HASH_ITERATIONS
        or len(salt) != API_KEY_SALT_BYTES
        or len(expected_digest) != 32
    ):
        return False
    actual_digest = hashlib.pbkdf2_hmac(
        "sha256",
        raw_key.encode("utf-8"),
        salt,
        iterations,
        dklen=32,
    )
    return hmac.compare_digest(actual_digest, expected_digest)


@contextlib.asynccontextmanager
async def lifespan(_app: FastAPI):
    startup()
    try:
        yield
    finally:
        shutdown()


app = FastAPI(title="IoT Hunter API", version="4.0.0", lifespan=lifespan,
              description="Defensive IoT inventory for explicitly authorized private networks.")
app.mount("/assets", StaticFiles(directory=FRONTEND_DIR / "assets"), name="assets")
scheduler = BackgroundScheduler(timezone="UTC")
executor = concurrent.futures.ThreadPoolExecutor(max_workers=4)
jobs: dict[str, dict[str, Any]] = {}
jobs_lock = threading.Lock()
auth_failures: dict[str, list[float]] = {}
auth_lock = threading.Lock()
AUTH_MAX_FAILURES = 5
AUTH_WINDOW_SEC = 300
MIN_ADMIN_SECRET_LENGTH = 32
MAX_TRACKED_JOBS = 200
MAX_AUDIT_EVENTS = 10_000
MAX_ALERT_EVENTS = 10_000
schedule_jobs: dict[str, dict[str, Any]] = {}


def get_configured_admin_secret() -> str | None:
    secret = os.getenv("IOT_HUNTER_ADMIN_SECRET")
    if (
        not secret
        or len(secret) < MIN_ADMIN_SECRET_LENGTH
        or secret == "replace-with-a-long-random-secret"
    ):
        return None
    return secret


def db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
          ip TEXT PRIMARY KEY, mac TEXT, vendor TEXT, hostname TEXT,
          device_type TEXT, open_ports TEXT, cves TEXT, last_seen TEXT,
          subnet TEXT, online INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS scans (
          id TEXT PRIMARY KEY, created_at TEXT, subnet TEXT, status TEXT,
          results TEXT, errors TEXT NOT NULL DEFAULT '[]'
        );
        CREATE TABLE IF NOT EXISTS alerts (
          id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT,
          kind TEXT, message TEXT, payload TEXT
        );
        CREATE TABLE IF NOT EXISTS api_tokens (
          token_hash TEXT PRIMARY KEY, created_at TEXT, expires_at REAL,
          role TEXT NOT NULL DEFAULT 'admin', user_id TEXT, api_key_id TEXT
        );
        CREATE TABLE IF NOT EXISTS team_users (
          id TEXT PRIMARY KEY, username TEXT NOT NULL COLLATE NOCASE UNIQUE,
          role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')),
          created_at TEXT NOT NULL, disabled_at TEXT
        );
        CREATE TABLE IF NOT EXISTS api_keys (
          id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES team_users(id),
          name TEXT NOT NULL, key_prefix TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
          created_at TEXT NOT NULL, last_used_at TEXT, revoked_at TEXT
        );
        CREATE TABLE IF NOT EXISTS audit_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at TEXT NOT NULL,
          actor TEXT NOT NULL, role TEXT, action TEXT NOT NULL, resource TEXT NOT NULL,
          client_ip TEXT, status_code INTEGER NOT NULL,
          details_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS app_settings (
          key TEXT PRIMARY KEY, value TEXT NOT NULL,
          updated_at TEXT NOT NULL, updated_by TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alert_config (
          id INTEGER PRIMARY KEY CHECK(id=1), encrypted_config TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS api_rate_limits (
          token_hash TEXT PRIMARY KEY, window_start REAL NOT NULL, request_count INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS schedules (
          id TEXT PRIMARY KEY, cron_expr TEXT NOT NULL, subnet TEXT NOT NULL,
          ports TEXT NOT NULL, timeout REAL NOT NULL DEFAULT 3,
          created_at TEXT NOT NULL, last_run_at TEXT, last_status TEXT,
          last_error TEXT, last_scan_id TEXT
        );
        CREATE TABLE IF NOT EXISTS cve_cache (
          cache_key TEXT PRIMARY KEY, cached_at REAL, payload TEXT
        );
        """)

        migrations = (
            ("api_tokens", "expires_at", "REAL"),
            ("api_tokens", "role", "TEXT NOT NULL DEFAULT 'admin'"),
            ("api_tokens", "user_id", "TEXT"),
            ("api_tokens", "api_key_id", "TEXT"),
            ("scans", "errors", "TEXT NOT NULL DEFAULT '[]'"),
            ("schedules", "timeout", "REAL NOT NULL DEFAULT 3"),
            ("schedules", "last_run_at", "TEXT"),
            ("schedules", "last_status", "TEXT"),
            ("schedules", "last_error", "TEXT"),
            ("schedules", "last_scan_id", "TEXT"),
        )
        for table, column, declaration in migrations:
            columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            if column not in columns:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")

        ttl = int(CONFIG.get("api", {}).get("token_ttl_hours", 24)) * 3600
        conn.execute(
            "UPDATE api_tokens SET expires_at = strftime('%s', created_at) + ? "
            "WHERE expires_at IS NULL",
            (ttl,),
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_api_tokens_expires_at ON api_tokens(expires_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_api_tokens_api_key_id ON api_tokens(api_key_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_api_keys_user_active "
            "ON api_keys(user_id,revoked_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_api_keys_prefix_active "
            "ON api_keys(key_prefix,revoked_at)"
        )
        conn.execute(
            "UPDATE api_keys SET revoked_at=COALESCE(revoked_at,?) "
            "WHERE token_hash NOT LIKE 'pbkdf2_sha256$%'",
            (datetime.now(UTC).isoformat(),),
        )
        conn.execute(
            "INSERT OR IGNORE INTO team_users(id,username,role,created_at) "
            "VALUES('local-admin','local-admin','admin',?)",
            (datetime.now(UTC).isoformat(),),
        )


init_db()


def startup():
    if not get_configured_admin_secret():
        raise RuntimeError(
            "IOT_HUNTER_ADMIN_SECRET must be configured with at least "
            f"{MIN_ADMIN_SECRET_LENGTH} characters."
        )
    if not scheduler.running:
        scheduler.start()

    schedule_jobs.clear()
    with db() as conn:
        interruption = "Process restarted before the scan completed."
        conn.execute(
            "UPDATE scans SET status='failed', errors=? "
            "WHERE status IN ('queued', 'running')",
            (json.dumps([{"error": interruption}]),),
        )
        conn.execute(
            "UPDATE schedules SET last_status='interrupted', last_error=? "
            "WHERE last_status='running'",
            (interruption,),
        )
        rows = conn.execute(
            "SELECT id,cron_expr,subnet,ports,timeout,last_run_at,last_status,"
            "last_error,last_scan_id FROM schedules ORDER BY created_at"
        ).fetchall()

    from apscheduler.triggers.cron import CronTrigger

    for row in rows:
        schedule_id = row["id"]
        try:
            trigger = CronTrigger.from_crontab(row["cron_expr"])
            ports = json.loads(row["ports"] or "[]")
            scheduler.add_job(
                launch_scan,
                trigger,
                id=schedule_id,
                args=[row["subnet"], ports, float(row["timeout"]), schedule_id],
                replace_existing=True,
            )
            schedule_jobs[schedule_id] = {
                "id": schedule_id,
                "cron_expr": row["cron_expr"],
                "subnet": row["subnet"],
                "ports": ports,
                "timeout": float(row["timeout"]),
                "last_run_at": row["last_run_at"],
                "last_status": row["last_status"],
                "last_error": row["last_error"],
                "last_scan_id": row["last_scan_id"],
            }
        except (TypeError, ValueError, json.JSONDecodeError):
            logger.exception("Could not restore scheduled scan %s", schedule_id)
            with db() as conn:
                conn.execute(
                    "UPDATE schedules SET last_status='invalid', "
                    "last_error='Stored schedule configuration is invalid' WHERE id=?",
                    (schedule_id,),
                )
            continue


def shutdown():
    if scheduler.running:
        scheduler.shutdown(wait=False)


class ScanRequest(BaseModel):
    subnet: str = Field(min_length=1, max_length=512)
    ports: list[int] | None = Field(default=None, max_length=30)
    timeout: float | None = Field(default=None, ge=0.5, le=5)
    authorized: bool = False


class AlertConfig(BaseModel):
    telegram_enabled: bool | None = None
    telegram_bot_token: str | None = Field(default=None, max_length=256)
    telegram_chat_id: str | None = Field(default=None, max_length=128)
    email_enabled: bool | None = None
    smtp_host: str = ""
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_user: str = ""
    smtp_password: str = Field(default="", max_length=256)
    webhook_enabled: bool | None = None
    webhook_url: str | None = Field(default=None, max_length=2048)


class TeamUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    role: Literal["operator", "viewer"]


class TeamUserUpdate(BaseModel):
    role: Literal["operator", "viewer"]
    disabled: bool = False


class ApiKeyRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=80)


class ApplicationSettingsUpdate(BaseModel):
    default_scan_timeout: float = Field(ge=0.5, le=5)
    default_scan_ports: list[int] = Field(min_length=1, max_length=30)
    auto_refresh_seconds: int = Field(ge=0, le=300)
    history_page_size: int = Field(ge=10, le=100)


class ScheduleRequest(BaseModel):
    cron_expr: str = Field(min_length=9, max_length=100)
    subnet: str = Field(min_length=1, max_length=512)
    ports: list[int] | None = Field(default=None, max_length=30)
    timeout: float | None = Field(default=None, ge=0.5, le=5)


def validate_subnets(value: str) -> list[str]:
    parsed = []
    for raw in value.split(","):
        raw = raw.strip()
        if not raw:
            continue
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise HTTPException(400, f"Invalid subnet: {raw}") from exc
        if (not isinstance(network, ipaddress.IPv4Network) or
                not network.is_private or network.is_multicast or network.is_loopback or
                network.num_addresses > 256):
            raise HTTPException(400, "Only private IPv4 networks with at most 256 addresses (/24 or smaller) are allowed.")
        parsed.append(str(network))
    if not parsed or len(parsed) > 4:
        raise HTTPException(400, "Provide 1–4 authorized private subnets.")
    return list(dict.fromkeys(parsed))


def validate_ports(ports: list[int]) -> list[int]:
    if not ports or len(ports) > 30 or any(p not in ALLOWED_PORTS for p in ports):
        raise HTTPException(400, "Choose up to 30 ports from the documented safe port allow-list.")
    return sorted(set(ports))


def _insert_alert(conn: sqlite3.Connection, kind: str, message: str, payload: dict | None = None):
    conn.execute(
        "INSERT INTO alerts(created_at,kind,message,payload) VALUES(?,?,?,?)",
        (
            datetime.now(UTC).isoformat(),
            kind,
            message,
            json.dumps(payload or {}),
        ),
    )
    conn.execute(
        "DELETE FROM alerts WHERE id <= "
        "(SELECT id FROM alerts ORDER BY id DESC LIMIT 1 OFFSET ?)",
        (MAX_ALERT_EVENTS - 1,),
    )


def record_alert(kind: str, message: str, payload: dict | None = None):
    with db() as conn:
        _insert_alert(conn, kind, message, payload)


def _alert_cipher() -> Fernet:
    key = os.getenv("IOT_HUNTER_ENCRYPTION_KEY", "")
    if not key:
        raise HTTPException(
            503,
            "Persistent alert secrets are unavailable; configure "
            "IOT_HUNTER_ENCRYPTION_KEY.",
        )
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise HTTPException(
            503, "IOT_HUNTER_ENCRYPTION_KEY is not a valid Fernet key."
        ) from exc


def _read_alert_config(cipher: Fernet | None = None) -> dict[str, Any]:
    with db() as conn:
        row = conn.execute(
            "SELECT encrypted_config FROM alert_config WHERE id=1"
        ).fetchone()
    if not row:
        return {
            "telegram_enabled": False,
            "telegram_bot_token": "",
            "telegram_chat_id": "",
            "webhook_enabled": False,
            "webhook_url": "",
            "webhook_secret": "",
        }
    cipher = cipher or _alert_cipher()
    try:
        config = json.loads(cipher.decrypt(row["encrypted_config"].encode()).decode())
    except (InvalidToken, UnicodeDecodeError, json.JSONDecodeError) as exc:
        logger.exception("Stored alert configuration could not be decrypted")
        raise HTTPException(
            500, "Stored alert configuration could not be read."
        ) from exc
    return config


def _save_alert_config(config: dict[str, Any], cipher: Fernet) -> None:
    encrypted = cipher.encrypt(
        json.dumps(config, separators=(",", ":")).encode()
    ).decode()
    with db() as conn:
        conn.execute(
            "INSERT INTO alert_config(id,encrypted_config,updated_at) "
            "VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET "
            "encrypted_config=excluded.encrypted_config,"
            "updated_at=excluded.updated_at",
            (encrypted, datetime.now(UTC).isoformat()),
        )


def _validate_webhook_url(value: str) -> str:
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError as exc:
        raise HTTPException(400, "Invalid webhook URL.") from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or port not in (None, 443)
        or any(ord(char) < 32 for char in value)
    ):
        raise HTTPException(
            400,
            "Webhook URL must be an HTTPS URL on the standard port without "
            "embedded credentials or a fragment.",
        )
    return value.strip()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, address: str):
        super().__init__(hostname, 443, timeout=3, context=ssl.create_default_context())
        self._resolved_address = address

    def connect(self):
        raw_socket = socket.create_connection(
            (self._resolved_address, self.port), self.timeout
        )
        self.sock = self._context.wrap_socket(
            raw_socket, server_hostname=self.host
        )


def _send_webhook(url: str, signing_secret: str, message: str) -> None:
    parsed = urlsplit(_validate_webhook_url(url))
    addresses = {
        item[4][0]
        for item in socket.getaddrinfo(
            parsed.hostname, 443, type=socket.SOCK_STREAM
        )
    }
    if not addresses or any(
        not ipaddress.ip_address(address).is_global for address in addresses
    ):
        raise ValueError("Webhook host did not resolve exclusively to public IPs.")
    address = min(addresses)
    body = json.dumps(
        {
            "source": "iot-hunter",
            "event_id": uuid.uuid4().hex,
            "message": message[:500],
        },
        separators=(",", ":"),
    ).encode()
    timestamp = str(int(time.time()))
    signature = hmac.new(
        signing_secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
    ).hexdigest()
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    connection = _PinnedHTTPSConnection(parsed.hostname, address)
    try:
        connection.request(
            "POST",
            path,
            body=body,
            headers={
                "Host": parsed.hostname,
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "X-IoT-Hunter-Timestamp": timestamp,
                "X-IoT-Hunter-Signature": f"sha256={signature}",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        if response.status < 200 or response.status >= 300:
            raise ValueError(f"Webhook returned HTTP {response.status}.")
        response.read(64 * 1024 + 1)
    finally:
        connection.close()


def _send_alert_notifications(
    message: str, channel_filter: str | None = None
) -> list[str]:
    try:
        cipher = _alert_cipher()
        config = _read_alert_config(cipher)
    except HTTPException as exc:
        if exc.status_code == 503:
            return []
        raise
    failures: list[str] = []
    if config.get("telegram_enabled") and channel_filter in (None, "telegram"):
        token = config.get("telegram_bot_token", "")
        chat_id = config.get("telegram_chat_id", "")
        try:
            import requests

            with requests.Session() as session:
                session.trust_env = False
                with session.post(
                    f"https://api.telegram.org/bot{token}/sendMessage",
                    json={"chat_id": chat_id, "text": message[:500]},
                    timeout=(2, 3),
                    allow_redirects=False,
                    stream=True,
                ) as response:
                    if response.status_code < 200 or response.status_code >= 300:
                        raise ValueError(
                            f"Telegram returned HTTP {response.status_code}."
                        )
                    if len(response.raw.read(64 * 1024 + 1)) > 64 * 1024:
                        raise ValueError("Telegram response exceeded the size limit.")
        except (requests.RequestException, OSError, ValueError):
            logger.warning("Telegram alert delivery failed.")
            failures.append("telegram")
    if config.get("webhook_enabled") and channel_filter in (None, "webhook"):
        try:
            _send_webhook(
                config["webhook_url"], config["webhook_secret"], message
            )
        except (OSError, http.client.HTTPException, ValueError, HTTPException):
            logger.warning("Webhook alert delivery failed.")
            failures.append("webhook")
    return failures


def _deliver_scan_alert_safely(message: str) -> None:
    try:
        _send_alert_notifications(message)
    except (HTTPException, sqlite3.Error, InvalidToken, OSError, ValueError, KeyError):
        logger.warning("Scan alert delivery could not be completed.")


def _update_schedule_run(
    conn: sqlite3.Connection,
    schedule_id: str,
    scan_id: str,
    status: str,
    error: str | None = None,
    run_at: str | None = None,
):
    if run_at is None:
        conn.execute(
            "UPDATE schedules SET last_status=?,last_error=?,last_scan_id=? WHERE id=?",
            (status, error, scan_id, schedule_id),
        )
    else:
        conn.execute(
            "UPDATE schedules SET last_run_at=?,last_status=?,last_error=?,last_scan_id=? "
            "WHERE id=?",
            (run_at, status, error, scan_id, schedule_id),
        )


def scan_worker(
    job_id: str,
    subnets: list[str],
    ports: list[int],
    timeout: float,
    schedule_id: str | None = None,
):
    all_devices = []
    successful_subnets = []
    errors = []
    alert_events = []
    try:
        with jobs_lock:
            jobs[job_id]["status"] = "running"
        with db() as conn:
            conn.execute("UPDATE scans SET status='running' WHERE id=?", (job_id,))
            if schedule_id:
                _update_schedule_run(
                    conn,
                    schedule_id,
                    job_id,
                    "running",
                    run_at=datetime.now(timezone.utc).isoformat(),
                )

        # At most four concurrent private /24-sized network jobs.
        futures = {executor.submit(scan_target_network, net, ports, timeout): net for net in subnets}
        for future in concurrent.futures.as_completed(futures):
            net = futures[future]
            try:
                found = future.result()
                for device in found:
                    device["subnet"] = net
                all_devices.extend(found)
                successful_subnets.append(net)
            except Exception as exc:
                errors.append({"subnet": net, "error": str(exc)})
                alert_events.append(("scan_error", f"Scan failed for {net}: {exc}", {"subnet": net}))
            with jobs_lock:
                jobs[job_id]["completed_subnets"] += 1
                jobs[job_id]["progress"] = int(100 * jobs[job_id]["completed_subnets"] / len(futures))

        if not successful_subnets:
            now = datetime.now(timezone.utc).isoformat()
            error = "; ".join(item["error"] for item in errors) or "No subnet scan completed."
            with db() as conn:
                conn.execute(
                    "UPDATE scans SET status='failed',results='[]',errors=? WHERE id=?",
                    (json.dumps(errors), job_id),
                )
                for kind, message, payload in alert_events:
                    _insert_alert(conn, kind, message, payload)
                if schedule_id:
                    _update_schedule_run(conn, schedule_id, job_id, "failed", error)
            _deliver_scan_alert_safely(
                f"IoT Hunter scan {job_id[:8]} failed."
            )
            with jobs_lock:
                jobs[job_id].update(
                    status="failed",
                    progress=100,
                    results=[],
                    errors=errors,
                    error=error,
                    finished_at=now,
                )
            return

        # Fingerprinting and NVD lookups are inherited from the v3.1 module.
        enriched = fingerprint.run_fingerprint(all_devices)
        now = datetime.now(timezone.utc).isoformat()
        final_status = "partial" if errors else "completed"
        with db() as conn:
            placeholders = ",".join("?" for _ in successful_subnets)
            previous = {r["ip"]: dict(r) for r in conn.execute(
                f"SELECT * FROM devices WHERE subnet IN ({placeholders})", tuple(successful_subnets)  # nosec B608 - only '?' placeholders are interpolated
            )}
            current_ips = set()
            for item in enriched:
                ip = item["ip"]
                current_ips.add(ip)
                old = previous.get(ip)
                changed = old and (json.loads(old["open_ports"] or "[]") != item.get("open_ports", []))
                conn.execute("""INSERT OR REPLACE INTO devices
                    (ip,mac,vendor,hostname,device_type,open_ports,cves,last_seen,subnet,online)
                    VALUES(?,?,?,?,?,?,?,?,?,1)""",
                    (ip, item.get("mac"), item.get("vendor"), item.get("hostname"),
                     item.get("device_type"), json.dumps(item.get("open_ports", [])),
                     json.dumps(item.get("cves", [])), now, item.get("subnet")))
                if not old:
                    alert_events.append(("new_device", f"New device detected: {ip}", item))
                elif changed:
                    alert_events.append(("device_changed", f"Device ports changed: {ip}", item))
            for ip, old in previous.items():
                if ip not in current_ips:
                    conn.execute("UPDATE devices SET online=0 WHERE ip=? AND subnet IN (" + placeholders + ")", (ip, *successful_subnets))  # nosec B608 - only '?' placeholders are interpolated
                    if old["online"]:
                        alert_events.append(
                            ("device_offline", f"Device went offline: {ip}", {"ip": ip})
                        )
            conn.execute(
                "UPDATE scans SET status=?,results=?,errors=? WHERE id=?",
                (final_status, json.dumps(enriched), json.dumps(errors), job_id),
            )
            if schedule_id:
                error = "; ".join(item["error"] for item in errors) if errors else None
                _update_schedule_run(conn, schedule_id, job_id, final_status, error)
            for kind, message, payload in alert_events:
                _insert_alert(conn, kind, message, payload)
        if alert_events:
            _deliver_scan_alert_safely(
                f"IoT Hunter scan {job_id[:8]} {final_status}: "
                f"{len(enriched)} device(s), {len(alert_events)} alert event(s)."
            )
        with jobs_lock:
            jobs[job_id].update(
                status=final_status,
                progress=100,
                results=enriched,
                errors=errors,
                finished_at=now,
            )
    except Exception as exc:
        now = datetime.now(timezone.utc).isoformat()
        error = str(exc)
        try:
            with db() as conn:
                conn.execute(
                    "UPDATE scans SET status='failed',errors=? WHERE id=?",
                    (json.dumps([{"error": error}]), job_id),
                )
                if schedule_id:
                    _update_schedule_run(conn, schedule_id, job_id, "failed", error)
        except sqlite3.Error:
            logger.exception("Could not persist failed scan %s", job_id)
            error = f"{error}; failure status could not be persisted"
        with jobs_lock:
            if job_id in jobs:
                jobs[job_id].update(
                    status="failed",
                    error=error,
                    errors=errors or [{"error": error}],
                    finished_at=now,
                )


def launch_scan(
    subnet: str,
    ports: list[int],
    timeout: float = 3,
    schedule_id: str | None = None,
) -> str:
    nets = validate_subnets(subnet)
    checked_ports = validate_ports(ports)
    job_id = uuid.uuid4().hex
    created_at = datetime.now(timezone.utc).isoformat()
    with db() as conn:
        conn.execute(
            "INSERT INTO scans(id,created_at,subnet,status,results,errors) "
            "VALUES(?,?,?,'queued','[]','[]')",
            (job_id, created_at, ",".join(nets)),
        )
    with jobs_lock:
        # Finished jobs are persisted in SQLite, so cap the in-memory copies.
        finished = [
            k for k, v in jobs.items()
            if v.get("status") in ("completed", "partial", "failed")
        ]
        for old_id in finished[:max(0, len(jobs) - MAX_TRACKED_JOBS)]:
            jobs.pop(old_id, None)
        jobs[job_id] = {"id": job_id, "status": "queued", "progress": 0,
                        "completed_subnets": 0, "total_subnets": len(nets),
                        "results": [], "errors": [], "created_at": created_at}
    try:
        threading.Thread(
            target=scan_worker,
            args=(job_id, nets, checked_ports, timeout, schedule_id),
            daemon=True,
        ).start()
    except RuntimeError as exc:
        with db() as conn:
            conn.execute(
                "UPDATE scans SET status='failed',errors=? WHERE id=?",
                (json.dumps([{"error": str(exc)}]), job_id),
            )
            if schedule_id:
                _update_schedule_run(conn, schedule_id, job_id, "failed", str(exc))
        with jobs_lock:
            jobs[job_id].update(status="failed", error=str(exc), finished_at=created_at)
        raise
    return job_id


def validate_bearer_token(authorization: str | None) -> str:
    parts = authorization.split(None, 1) if authorization else []
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(401, "Bearer token required")
    token = parts[1].strip()
    digest = hashlib.sha256(token.encode()).hexdigest()
    now = time.time()
    with db() as conn:
        valid = conn.execute(
            "SELECT t.expires_at,k.revoked_at,u.disabled_at "
            "FROM api_tokens t "
            "LEFT JOIN api_keys k ON k.id=t.api_key_id "
            "LEFT JOIN team_users u ON u.id=t.user_id "
            "WHERE t.token_hash=?",
            (digest,),
        ).fetchone()
        if (
            not valid
            or not valid["expires_at"]
            or float(valid["expires_at"]) <= now
            or (valid["revoked_at"] is not None)
            or (valid["disabled_at"] is not None)
        ):
            if valid and valid["expires_at"] and float(valid["expires_at"]) <= now:
                conn.execute("DELETE FROM api_tokens WHERE token_hash=?", (digest,))
                conn.execute("DELETE FROM api_rate_limits WHERE token_hash=?", (digest,))
            raise HTTPException(401, "Invalid or expired token")
        limit = int(CONFIG.get("api", {}).get("rate_limit", 100))
        row = conn.execute("SELECT window_start,request_count FROM api_rate_limits WHERE token_hash=?", (digest,)).fetchone()
        if not row or now - float(row["window_start"]) >= 60:
            conn.execute("INSERT OR REPLACE INTO api_rate_limits(token_hash,window_start,request_count) VALUES(?,?,1)", (digest, now))
        elif int(row["request_count"]) >= limit:
            raise HTTPException(429, "Rate limit exceeded")
        else:
            conn.execute("UPDATE api_rate_limits SET request_count=request_count+1 WHERE token_hash=?", (digest,))
    return digest


def token_identity(token_hash: str) -> dict[str, Any]:
    with db() as conn:
        row = conn.execute(
            "SELECT t.role,t.user_id,t.api_key_id,u.username "
            "FROM api_tokens t LEFT JOIN team_users u ON u.id=t.user_id "
            "WHERE t.token_hash=?",
            (token_hash,),
        ).fetchone()
    if not row:
        raise HTTPException(401, "Invalid or expired token")
    return {
        "role": row["role"],
        "user_id": row["user_id"],
        "api_key_id": row["api_key_id"],
        "username": row["username"] or "local-admin",
    }


def get_application_settings() -> dict[str, Any]:
    settings: dict[str, Any] = {
        "default_scan_timeout": float(SCAN_CFG.get("default_timeout", 3)),
        "default_scan_ports": list(
            SCAN_CFG.get("default_ports", [22, 80, 443, 8080])
        ),
        "auto_refresh_seconds": 10,
        "history_page_size": 25,
    }
    with db() as conn:
        rows = conn.execute("SELECT key,value FROM app_settings").fetchall()
    try:
        settings.update({row["key"]: json.loads(row["value"]) for row in rows})
    except json.JSONDecodeError as exc:
        logger.exception("Stored application settings are invalid")
        raise HTTPException(500, "Stored application settings could not be read.") from exc
    return settings


def rate_limited_token(
    request: Request,
    authorization: str | None = Header(default=None),
):
    validated = getattr(request.state, "validated_token_hash", None)
    if validated is None:
        validated = validate_bearer_token(authorization)
        request.state.validated_token_hash = validated
    return validated


def _role_allows(role: str, method: str, path: str) -> bool:
    if role == "admin":
        return True
    normalized_path = "/api" + path[3:] if path.startswith("/v1/") else path
    read_paths = {
        "/api/devices",
        "/api/scans",
        "/api/scans/trends",
        "/api/schedule",
        "/api/alerts",
    }
    if normalized_path in read_paths or normalized_path.startswith(
        ("/api/scan/", "/api/scans/", "/api/report/")
    ):
        return method in {"GET", "HEAD"} or bool(
            role == "operator"
            and (
                normalized_path == "/api/schedule"
                or normalized_path.startswith("/api/schedule/")
            )
            and method in {"POST", "DELETE"}
        )
    return bool(
        role == "operator"
        and normalized_path == "/api/scan"
        and method == "POST"
    )


def _is_api_path(path: str) -> bool:
    return path in {"/api", "/v1"} or path.startswith(("/api/", "/v1/"))


def _api_error_response(
    status_code: int,
    detail: Any,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"detail": detail},
        headers=headers,
    )


def _record_request_audit(
    request: Request,
    status_code: int,
) -> None:
    principal = getattr(request.state, "principal", {})
    route = request.scope.get("route")
    resource = getattr(route, "path", request.url.path)
    auth_path = request.url.path in {"/api/auth/token", "/v1/auth/token"}
    action = (
        "auth.login" if status_code < 400 else "auth.login_failed"
    ) if auth_path else f"{request.method.lower()} {resource}"
    actor = principal.get("username", "anonymous")
    role = principal.get("role")
    client_ip = request.client.host if request.client else None
    details = json.dumps({"method": request.method, "status_code": status_code})
    with db() as conn:
        conn.execute(
            "INSERT INTO audit_events"
            "(occurred_at,actor,role,action,resource,client_ip,status_code,details_json) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (
                datetime.now(timezone.utc).isoformat(),
                actor,
                role,
                action,
                resource,
                client_ip,
                status_code,
                details,
            ),
        )
        conn.execute(
            "DELETE FROM audit_events WHERE id <= "
            "(SELECT id FROM audit_events ORDER BY id DESC LIMIT 1 OFFSET ?)",
            (MAX_AUDIT_EVENTS - 1,),
        )


@app.exception_handler(HTTPException)
async def handle_http_exception(_request: Request, exc: HTTPException):
    return _api_error_response(exc.status_code, exc.detail, exc.headers)


@app.exception_handler(RequestValidationError)
async def handle_validation_error(_request: Request, exc: RequestValidationError):
    sanitized_errors = [
        {
            "loc": error["loc"],
            "msg": error["msg"],
            "type": error["type"],
        }
        for error in exc.errors()
    ]
    return _api_error_response(422, sanitized_errors)


@app.middleware("http")
async def protect_dashboard_api(request: Request, call_next):
    path = request.url.path
    is_versioned_api = _is_api_path(path)
    is_auth_route = path in ("/api/auth/token", "/v1/auth/token")
    if is_versioned_api and not is_auth_route:
        try:
            token_hash = rate_limited_token(
                request, request.headers.get("authorization")
            )
            principal = token_identity(token_hash)
            request.state.principal = principal
            if not _role_allows(
                principal["role"], request.method, request.url.path
            ):
                raise HTTPException(403, "This account role cannot perform this action.")
        except HTTPException as exc:
            response = _api_error_response(exc.status_code, exc.detail, exc.headers)
        else:
            response = await call_next(request)
    else:
        response = await call_next(request)
    if is_versioned_api and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        try:
            _record_request_audit(request, response.status_code)
        except sqlite3.Error:
            logger.exception("Could not record API audit event")
            if response.status_code < 400:
                response = _api_error_response(
                    500, "The request completed but could not be audited."
                )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    if is_versioned_api:
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["Vary"] = "Authorization"
    return response


@app.get("/", response_class=HTMLResponse)
def dashboard():
    page = FRONTEND_DIR / "index.html"
    if not page.exists():
        return HTMLResponse("<h1>IoT Hunter v4.0</h1><p>Dashboard asset missing.</p>", status_code=500)
    return HTMLResponse(page.read_text(encoding="utf-8"))


@app.post("/api/auth/token")
def issue_api_token(
    request: Request,
    x_admin_secret: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
):
    now = time.time()
    configured_secret = get_configured_admin_secret()
    if not configured_secret:
        raise HTTPException(
            503,
            "Administrator authentication is not configured securely.",
        )

    client_key = request.client.host if request.client else "unknown"
    with auth_lock:
        for key, timestamps in list(auth_failures.items()):
            recent = [
                timestamp
                for timestamp in timestamps
                if now - timestamp < AUTH_WINDOW_SEC
            ]
            if recent:
                auth_failures[key] = recent
            else:
                auth_failures.pop(key, None)
        failures = [timestamp for timestamp in auth_failures.get(client_key, []) if now - timestamp < AUTH_WINDOW_SEC]
        if len(failures) >= AUTH_MAX_FAILURES:
            auth_failures[client_key] = failures
            retry_after = max(1, int(AUTH_WINDOW_SEC - (now - failures[0])))
            raise HTTPException(429, "Too many authentication failures.", headers={"Retry-After": str(retry_after)})

    is_admin = bool(x_admin_secret) and secrets.compare_digest(
        x_admin_secret.encode("utf-8"), configured_secret.encode("utf-8")
    )
    key_record = None
    if (
        not is_admin
        and x_api_key
        and x_api_key.startswith("ioth_")
        and len(x_api_key) == 48
    ):
        with db() as conn:
            key_candidates = conn.execute(
                "SELECT k.id,k.user_id,k.token_hash,u.username,u.role "
                "FROM api_keys k JOIN team_users u ON u.id=k.user_id "
                "WHERE k.key_prefix=? AND k.revoked_at IS NULL "
                "AND u.disabled_at IS NULL",
                (x_api_key[:12],),
            ).fetchall()
        key_record = next(
            (
                row
                for row in key_candidates
                if _verify_api_key(x_api_key, row["token_hash"])
            ),
            None,
        )
    if not is_admin and not key_record:
        with auth_lock:
            auth_failures.setdefault(client_key, []).append(now)
        raise HTTPException(401, "Invalid administrator secret or API key.")

    with auth_lock:
        auth_failures.pop(client_key, None)

    role = "admin" if is_admin else key_record["role"]
    user_id = "local-admin" if is_admin else key_record["user_id"]
    username = "local-admin" if is_admin else key_record["username"]
    api_key_id = None if is_admin else key_record["id"]
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    ttl = int(CONFIG.get("api", {}).get("token_ttl_hours", 24)) * 3600
    created_at = datetime.now(timezone.utc).isoformat()
    with db() as conn:
        conn.execute(
            "DELETE FROM api_tokens WHERE expires_at IS NULL OR expires_at <= ?",
            (now,),
        )
        conn.execute(
            "DELETE FROM api_rate_limits WHERE window_start <= ? "
            "OR token_hash NOT IN (SELECT token_hash FROM api_tokens)",
            (now - 60,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO api_tokens"
            "(token_hash,created_at,expires_at,role,user_id,api_key_id) "
            "VALUES(?,?,?,?,?,?)",
            (digest, created_at, now + ttl, role, user_id, api_key_id),
        )
        if api_key_id:
            conn.execute(
                "UPDATE api_keys SET last_used_at=? WHERE id=?",
                (created_at, api_key_id),
            )
    request.state.principal = {
        "username": username,
        "role": role,
        "user_id": user_id,
        "api_key_id": api_key_id,
    }
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": ttl,
        "username": username,
        "role": role,
    }


def _create_api_key(
    conn: sqlite3.Connection, user_id: str, name: str
) -> dict[str, str]:
    if not name.strip():
        raise HTTPException(400, "API key name cannot be blank.")
    user = conn.execute(
        "SELECT id,role,disabled_at FROM team_users WHERE id=?",
        (user_id,),
    ).fetchone()
    if not user or user["disabled_at"] is not None:
        raise HTTPException(404, "Active team member not found.")
    raw_key = "ioth_" + secrets.token_urlsafe(32)
    key_id = uuid.uuid4().hex
    created_at = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO api_keys"
        "(id,user_id,name,key_prefix,token_hash,created_at) VALUES(?,?,?,?,?,?)",
        (
            key_id,
            user_id,
            name.strip(),
            raw_key[:12],
            _hash_api_key(raw_key),
            created_at,
        ),
    )
    return {
        "id": key_id,
        "name": name.strip(),
        "key_prefix": raw_key[:12],
        "api_key": raw_key,
    }


@app.get("/api/team/users")
def list_team_users():
    with db() as conn:
        rows = conn.execute(
            "SELECT u.id,u.username,u.role,u.created_at,u.disabled_at,"
            "COUNT(CASE WHEN k.revoked_at IS NULL THEN 1 END) AS active_keys "
            "FROM team_users u LEFT JOIN api_keys k ON k.user_id=u.id "
            "GROUP BY u.id ORDER BY u.username COLLATE NOCASE"
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/team/users", status_code=201)
def create_team_user(body: TeamUserRequest):
    user_id = uuid.uuid4().hex
    created_at = datetime.now(timezone.utc).isoformat()
    with db() as conn:
        try:
            conn.execute(
                "INSERT INTO team_users(id,username,role,created_at) VALUES(?,?,?,?)",
                (user_id, body.username, body.role, created_at),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "A team member with that username already exists.") from exc
        initial_key = _create_api_key(
            conn, user_id, f"Initial access for {body.username}"
        )
    return {
        "id": user_id,
        "username": body.username,
        "role": body.role,
        "created_at": created_at,
        "initial_api_key": initial_key,
    }


@app.patch("/api/team/users/{user_id}")
def update_team_user(user_id: str, body: TeamUserUpdate):
    if user_id == "local-admin":
        raise HTTPException(400, "The bootstrap administrator cannot be changed here.")
    disabled_at = datetime.now(timezone.utc).isoformat() if body.disabled else None
    with db() as conn:
        result = conn.execute(
            "UPDATE team_users SET role=?,disabled_at=? WHERE id=?",
            (body.role, disabled_at, user_id),
        )
        if result.rowcount != 1:
            raise HTTPException(404, "Team member not found.")
        conn.execute("UPDATE api_keys SET revoked_at=? WHERE user_id=? AND ? IS NOT NULL",
                     (disabled_at, user_id, disabled_at))
        if body.disabled:
            conn.execute("DELETE FROM api_tokens WHERE user_id=?", (user_id,))
        else:
            conn.execute(
                "UPDATE api_tokens SET role=? WHERE user_id=?",
                (body.role, user_id),
            )
    return {"updated": True}


@app.delete("/api/team/users/{user_id}")
def delete_team_user(user_id: str):
    if user_id == "local-admin":
        raise HTTPException(400, "The bootstrap administrator cannot be deleted.")
    disabled_at = datetime.now(timezone.utc).isoformat()
    with db() as conn:
        result = conn.execute(
            "UPDATE team_users SET disabled_at=? WHERE id=? AND disabled_at IS NULL",
            (disabled_at, user_id),
        )
        if result.rowcount != 1:
            raise HTTPException(404, "Active team member not found.")
        conn.execute(
            "UPDATE api_keys SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
            (disabled_at, user_id),
        )
        conn.execute("DELETE FROM api_tokens WHERE user_id=?", (user_id,))
    return {"deleted": True}


@app.get("/api/api-keys")
def list_api_keys():
    with db() as conn:
        rows = conn.execute(
            "SELECT k.id,k.user_id,u.username,k.name,k.key_prefix,k.created_at,"
            "k.last_used_at,k.revoked_at FROM api_keys k "
            "JOIN team_users u ON u.id=k.user_id ORDER BY k.created_at DESC"
        ).fetchall()
    return [dict(row) for row in rows]


@app.post("/api/api-keys", status_code=201)
def create_api_key(body: ApiKeyRequest):
    with db() as conn:
        key = _create_api_key(conn, body.user_id, body.name)
    return key


@app.delete("/api/api-keys/{key_id}")
def revoke_api_key(key_id: str):
    revoked_at = datetime.now(timezone.utc).isoformat()
    with db() as conn:
        result = conn.execute(
            "UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
            (revoked_at, key_id),
        )
        if result.rowcount != 1:
            raise HTTPException(404, "Active API key not found.")
        conn.execute("DELETE FROM api_tokens WHERE api_key_id=?", (key_id,))
    return {"revoked": True}


@app.get("/api/devices", dependencies=[Depends(rate_limited_token)])
def devices():
    with db() as conn:
        return [dict(r) | {"open_ports": json.loads(r["open_ports"] or "[]"),
                           "cves": json.loads(r["cves"] or "[]")}
                for r in conn.execute("SELECT * FROM devices ORDER BY online DESC, ip")]


@app.get("/api/settings")
def read_application_settings():
    return get_application_settings()


@app.put("/api/settings")
def update_application_settings(
    body: ApplicationSettingsUpdate,
    request: Request,
):
    ports = validate_ports(body.default_scan_ports)
    values = {
        "default_scan_timeout": body.default_scan_timeout,
        "default_scan_ports": ports,
        "auto_refresh_seconds": body.auto_refresh_seconds,
        "history_page_size": body.history_page_size,
    }
    updated_at = datetime.now(timezone.utc).isoformat()
    updated_by = getattr(request.state, "principal", {}).get(
        "username", "local-admin"
    )
    with db() as conn:
        conn.executemany(
            "INSERT INTO app_settings(key,value,updated_at,updated_by) "
            "VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
            "value=excluded.value,updated_at=excluded.updated_at,"
            "updated_by=excluded.updated_by",
            [
                (key, json.dumps(value), updated_at, updated_by)
                for key, value in values.items()
            ],
        )
    return values


@app.get("/api/scans")
def list_scan_history(
    status: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=1_000_000),
):
    allowed_statuses = {"queued", "running", "completed", "partial", "failed"}
    if status and status not in allowed_statuses:
        raise HTTPException(400, "Invalid scan status filter.")
    with db() as conn:
        total = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE (? IS NULL OR status=?)",
            (status, status),
        ).fetchone()[0]
        rows = conn.execute(
            "SELECT id,created_at,subnet,status,results,errors FROM scans "
            "WHERE (? IS NULL OR status=?) "
            "ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?",
            (status, status, limit, offset),
        ).fetchall()
    items = []
    for row in rows:
        try:
            results = json.loads(row["results"] or "[]")
            errors = json.loads(row["errors"] or "[]")
        except json.JSONDecodeError as exc:
            logger.exception("Corrupt scan history row %s", row["id"])
            raise HTTPException(500, "Stored scan history could not be read.") from exc
        items.append(
            {
                "id": row["id"],
                "created_at": row["created_at"],
                "subnet": row["subnet"],
                "status": row["status"],
                "device_count": len(results) if isinstance(results, list) else 0,
                "error_count": len(errors) if isinstance(errors, list) else 0,
            }
        )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@app.get("/api/scans/trends")
def scan_history_trends(days: int = Query(default=7, ge=1, le=90)):
    today = datetime.now(UTC).date()
    start_day = today - timedelta(days=days - 1)
    with db() as conn:
        rows = conn.execute(
            "SELECT substr(created_at,1,10) AS scan_day,status,COUNT(*) AS total "
            "FROM scans WHERE created_at>=? GROUP BY scan_day,status",
            (datetime.combine(start_day, datetime.min.time(), UTC).isoformat(),),
        ).fetchall()
    by_day: dict[str, dict[str, int]] = {}
    for row in rows:
        counters = by_day.setdefault(
            row["scan_day"],
            {"total": 0, "queued": 0, "running": 0, "completed": 0, "partial": 0, "failed": 0},
        )
        count = int(row["total"])
        counters["total"] += count
        if row["status"] in counters:
            counters[row["status"]] += count
    return {
        "days": days,
        "items": [
            {
                "date": (start_day + timedelta(days=offset)).isoformat(),
                **by_day.get(
                    (start_day + timedelta(days=offset)).isoformat(),
                    {"total": 0, "queued": 0, "running": 0, "completed": 0, "partial": 0, "failed": 0},
                ),
            }
            for offset in range(days)
        ],
    }


@app.get("/api/audit-log")
def list_audit_events(
    action: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=1_000_000),
):
    with db() as conn:
        total = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE (? IS NULL OR action=?)",
            (action, action),
        ).fetchone()[0]
        rows = conn.execute(
            "SELECT id,occurred_at,actor,role,action,resource,client_ip,"
            "status_code,details_json FROM audit_events "
            "WHERE (? IS NULL OR action=?) "
            "ORDER BY id DESC LIMIT ? OFFSET ?",
            (action, action, limit, offset),
        ).fetchall()
    try:
        items = [
            {
                **{key: row[key] for key in (
                    "id",
                    "occurred_at",
                    "actor",
                    "role",
                    "action",
                    "resource",
                    "client_ip",
                    "status_code",
                )},
                "details": json.loads(row["details_json"] or "{}"),
            }
            for row in rows
        ]
    except json.JSONDecodeError as exc:
        logger.exception("Corrupt API audit event encountered")
        raise HTTPException(500, "Stored audit history could not be read.") from exc
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@app.post("/api/scan")
def start_scan(body: ScanRequest):
    if not body.authorized:
        raise HTTPException(400, "Confirm that you are authorized to assess these networks.")
    settings = get_application_settings()
    ports = body.ports if body.ports is not None else settings["default_scan_ports"]
    timeout = (
        body.timeout
        if body.timeout is not None
        else settings["default_scan_timeout"]
    )
    job_id = launch_scan(body.subnet, ports, timeout)
    return {"id": job_id, "status": "queued"}


@app.get("/api/scan/{scan_id}/status")
def scan_status(scan_id: str):
    with jobs_lock:
        job = jobs.get(scan_id)
    if not job:
        with db() as conn:
            row = conn.execute(
                "SELECT id,status,created_at,errors FROM scans WHERE id=?",
                (scan_id,),
            ).fetchone()
        if not row:
            raise HTTPException(404, "Scan not found")
        result = dict(row)
        result["errors"] = json.loads(result.pop("errors") or "[]")
        result["progress"] = 100 if result["status"] in {"completed", "partial", "failed"} else 0
        return result
    return {k: v for k, v in job.items() if k != "results"}


@app.get("/api/scan/{scan_id}/results")
def scan_results(scan_id: str):
    with jobs_lock:
        job = jobs.get(scan_id)
    if job:
        return {
            "id": scan_id,
            "status": job["status"],
            "results": job.get("results", []),
            "errors": job.get("errors", []),
        }
    with db() as conn:
        row = conn.execute(
            "SELECT status,results,errors FROM scans WHERE id=?",
            (scan_id,),
        ).fetchone()
    if not row:
        raise HTTPException(404, "Scan not found")
    return {
        "id": scan_id,
        "status": row["status"],
        "results": json.loads(row["results"] or "[]"),
        "errors": json.loads(row["errors"] or "[]"),
    }


@app.post("/api/alerts/config")
def set_alert_config(body: AlertConfig):
    if body.email_enabled:
        raise HTTPException(501, "Email alert delivery is not implemented.")
    with db() as conn:
        has_config = conn.execute(
            "SELECT 1 FROM alert_config WHERE id=1"
        ).fetchone()
    cipher = _alert_cipher() if has_config or (
        body.telegram_enabled or body.webhook_enabled
    ) else None
    previous = _read_alert_config(cipher)
    config = dict(previous)

    if body.telegram_enabled is not None:
        if body.telegram_enabled:
            token = (body.telegram_bot_token or "").strip() or previous.get(
                "telegram_bot_token", ""
            )
            chat_id = (body.telegram_chat_id or "").strip() or previous.get(
                "telegram_chat_id", ""
            )
            if not token or not chat_id:
                raise HTTPException(
                    400, "Telegram requires both a bot token and chat ID."
                )
            if not re.fullmatch(r"-?\d+|@\w{5,}", chat_id):
                raise HTTPException(400, "Invalid Telegram chat ID.")
            config.update(
                telegram_enabled=True,
                telegram_bot_token=token,
                telegram_chat_id=chat_id,
            )
        else:
            config.update(
                telegram_enabled=False,
                telegram_bot_token="",
                telegram_chat_id="",
            )

    new_webhook_secret = None
    if body.webhook_enabled is not None:
        if body.webhook_enabled:
            submitted_url = (body.webhook_url or "").strip()
            webhook_url = (
                _validate_webhook_url(submitted_url)
                if submitted_url
                else previous.get("webhook_url", "")
            )
            if not webhook_url:
                raise HTTPException(
                    400, "Webhook delivery requires an HTTPS URL."
                )
            webhook_secret = previous.get("webhook_secret", "")
            if not webhook_secret:
                webhook_secret = secrets.token_urlsafe(32)
                new_webhook_secret = webhook_secret
            config.update(
                webhook_enabled=True,
                webhook_url=webhook_url,
                webhook_secret=webhook_secret,
            )
        else:
            config.update(
                webhook_enabled=False, webhook_url="", webhook_secret=""
            )

    if body.telegram_enabled is None and body.webhook_enabled is None:
        raise HTTPException(400, "No alert channel settings were provided.")

    telegram_configured = bool(config.get("telegram_bot_token"))
    webhook_configured = bool(config.get("webhook_url"))
    if not config.get("telegram_enabled") and not config.get("webhook_enabled"):
        with db() as conn:
            conn.execute("DELETE FROM alert_config WHERE id=1")
    else:
        if cipher is None:
            cipher = _alert_cipher()
        _save_alert_config(config, cipher)

    result = {
        "saved": True,
        "telegram_enabled": bool(config.get("telegram_enabled")),
        "telegram_configured": telegram_configured,
        "webhook_enabled": bool(config.get("webhook_enabled")),
        "webhook_configured": webhook_configured,
    }
    if new_webhook_secret:
        result["webhook_signing_secret"] = new_webhook_secret
    return result


@app.get("/api/alerts/config")
def read_alert_config():
    config = _read_alert_config()
    return {
        "telegram_enabled": bool(config.get("telegram_enabled")),
        "telegram_configured": bool(config.get("telegram_bot_token")),
        "webhook_enabled": bool(config.get("webhook_enabled")),
        "webhook_configured": bool(config.get("webhook_url")),
    }


@app.get("/api/alerts")
def list_alerts(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=1_000_000),
):
    with db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        rows = conn.execute(
            "SELECT id,created_at,kind,message,payload FROM alerts "
            "ORDER BY id DESC LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
    try:
        items = [
            {
                "id": row["id"],
                "created_at": row["created_at"],
                "kind": row["kind"],
                "message": row["message"],
                "payload": json.loads(row["payload"] or "{}"),
            }
            for row in rows
        ]
    except json.JSONDecodeError as exc:
        logger.exception("Corrupt alert history row encountered")
        raise HTTPException(500, "Stored alert history could not be read.") from exc
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@app.post("/api/alerts/test")
def test_alert_delivery(
    channel: Literal["telegram", "webhook"] | None = None,
):
    config = _read_alert_config()
    channels = [
        name
        for name in ("telegram", "webhook")
        if config.get(f"{name}_enabled") and (channel is None or channel == name)
    ]
    if not channels:
        raise HTTPException(400, "Configure an alert destination first.")
    failures = _send_alert_notifications(
        "IoT Hunter alert delivery test.", channel_filter=channel
    )
    sent = [name for name in channels if name not in failures]
    if failures:
        raise HTTPException(
            502,
            {"message": "One or more alert destinations failed.", "failed": failures},
        )
    return {"sent": sent}


@app.post("/api/schedule")
def add_schedule(body: ScheduleRequest):
    nets = validate_subnets(body.subnet)
    settings = get_application_settings()
    ports = validate_ports(
        body.ports
        if body.ports is not None
        else settings["default_scan_ports"]
    )
    try:
        from apscheduler.triggers.cron import CronTrigger
        trigger = CronTrigger.from_crontab(body.cron_expr)
    except ValueError as exc:
        raise HTTPException(400, f"Invalid cron expression: {exc}") from exc
    schedule_id = uuid.uuid4().hex[:12]
    timeout = (
        body.timeout
        if body.timeout is not None
        else settings["default_scan_timeout"]
    )
    with db() as conn:
        conn.execute(
            "INSERT INTO schedules(id,cron_expr,subnet,ports,timeout,created_at) "
            "VALUES(?,?,?,?,?,?)",
            (
                schedule_id,
                body.cron_expr,
                ",".join(nets),
                json.dumps(ports),
                timeout,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
    job_registered = False
    try:
        scheduler.add_job(
            launch_scan,
            trigger,
            id=schedule_id,
            args=[",".join(nets), ports, timeout, schedule_id],
            replace_existing=True,
        )
        job_registered = True
    finally:
        if not job_registered:
            with db() as conn:
                conn.execute("DELETE FROM schedules WHERE id=?", (schedule_id,))
    schedule_jobs[schedule_id] = {
        "id": schedule_id,
        "cron_expr": body.cron_expr,
        "subnet": ",".join(nets),
        "ports": ports,
        "timeout": timeout,
        "last_run_at": None,
        "last_status": None,
        "last_error": None,
        "last_scan_id": None,
    }
    return schedule_jobs[schedule_id]


@app.get("/api/schedule")
def list_schedules():
    with db() as conn:
        rows = conn.execute(
            "SELECT id,cron_expr,subnet,ports,timeout,last_run_at,last_status,"
            "last_error,last_scan_id FROM schedules ORDER BY created_at"
        ).fetchall()
    return [
        {
            "id": row["id"],
            "cron_expr": row["cron_expr"],
            "subnet": row["subnet"],
            "ports": json.loads(row["ports"] or "[]"),
            "timeout": float(row["timeout"]),
            "last_run_at": row["last_run_at"],
            "last_status": row["last_status"],
            "last_error": row["last_error"],
            "last_scan_id": row["last_scan_id"],
        }
        for row in rows
    ]


@app.delete("/api/schedule/{schedule_id}")
def delete_schedule(schedule_id: str):
    with db() as conn:
        exists = conn.execute("SELECT 1 FROM schedules WHERE id=?", (schedule_id,)).fetchone()
    if not exists:
        raise HTTPException(404, "Schedule not found")
    try:
        scheduler.remove_job(schedule_id)
    except JobLookupError:
        pass
    schedule_jobs.pop(schedule_id, None)
    with db() as conn:
        conn.execute("DELETE FROM schedules WHERE id=?", (schedule_id,))
    return {"deleted": True}


# Backward-compatible versioned API aliases.
@app.post("/v1/auth/token")
def issue_v1_api_token(
    request: Request,
    x_admin_secret: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
):
    return issue_api_token(request, x_admin_secret, x_api_key)


@app.get("/v1/devices")
def v1_devices():
    return devices()


@app.post("/v1/scan")
def v1_start_scan(body: ScanRequest):
    return start_scan(body)


@app.get("/v1/scan/{scan_id}/status")
def v1_scan_status(scan_id: str):
    return scan_status(scan_id)


@app.get("/v1/scan/{scan_id}/results")
def v1_scan_results(scan_id: str):
    return scan_results(scan_id)


@app.post("/v1/alerts/config")
def v1_set_alert_config(body: AlertConfig):
    return set_alert_config(body)


@app.post("/v1/schedule")
def v1_add_schedule(body: ScheduleRequest):
    return add_schedule(body)


@app.get("/v1/schedule")
def v1_list_schedules():
    return list_schedules()


@app.delete("/v1/schedule/{schedule_id}")
def v1_delete_schedule(schedule_id: str):
    return delete_schedule(schedule_id)


@app.get("/api/report/{scan_id}/pdf")
def report_pdf(scan_id: str):
    # Scan IDs are generated as UUID hex strings; reject any other path parameter.
    if not re.fullmatch(r"[0-9a-f]{32}", scan_id):
        raise HTTPException(400, "Invalid scan ID")
    with db() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Scan not found")
    import tempfile

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table
    results = sanitize_report_data(json.loads(row["results"] or "[]"))
    if not isinstance(results, list) or any(
        not isinstance(item, dict) for item in results
    ):
        raise HTTPException(500, "Stored scan results are invalid.")
    # Create the output file inside the fixed data directory. The request value
    # is never used to construct a filesystem path.
    report_file = tempfile.NamedTemporaryFile(
        mode="wb", suffix=".pdf", prefix="iot-hunter-report-",
        dir=str(DATA_DIR), delete=False
    )
    path = report_file.name
    report_file.close()
    try:
        styles = getSampleStyleSheet()
        story = [Paragraph("IoT Hunter v4.0 — Security Report", styles["Title"]),
                 Paragraph(f"Timestamp: {escape(str(row['created_at'] or 'N/A'))}", styles["Normal"]),
                 Paragraph(f"Scan parameters: {escape(str(row['subnet'] or 'N/A'))}", styles["Normal"]),
                 Spacer(1, .5 * cm),
                 Paragraph("Scan Summary", styles["Heading2"]),
                 Paragraph(f"Discovered devices: {len(results)}", styles["Normal"]),
                 Paragraph("Device Inventory & Open Ports", styles["Heading2"])]
        rows = [["IP", "Ports", "Device Type", "Hostname"]]
        for item in results:
            ports = item.get("open_ports", []) or []
            if not isinstance(ports, (list, tuple, set)):
                ports = [ports]
            rows.append([
                escape(str(item.get("ip", ""))),
                escape(", ".join(str(port) for port in ports)),
                escape(str(item.get("device_type", ""))),
                escape(str(item.get("hostname", ""))),
            ])

        story.append(Table(rows))
        doc = SimpleDocTemplate(path, pagesize=A4)
        doc.build(story)
    except Exception as exc:
        Path(path).unlink(missing_ok=True)
        logger.exception("PDF report generation failed for scan %s", scan_id)
        raise HTTPException(500, "Unable to generate PDF report.") from exc

    return FileResponse(
        path,
        filename=f"iot-hunter-{scan_id}.pdf",
        media_type="application/pdf",
        background=BackgroundTask(lambda: Path(path).unlink(missing_ok=True)),
    )


@app.get("/v1/report/{scan_id}/pdf")
def v1_report_pdf(scan_id: str):
    return report_pdf(scan_id)
