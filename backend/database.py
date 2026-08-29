"""
ShareHost — SQLite database layer.

Design notes:
- Only PUBLIC keys are ever stored (devices.public_key). Private keys never
  leave the device that generated them.
- Session tokens/credentials are short-lived and stored hashed where possible.
- All expiration enforcement happens here / in backend code, never trusting
  the client or frontend to self-expire.
"""

import sqlite3
import time
import secrets
import os
from contextlib import contextmanager
from pathlib import Path

# On Railway, mount a persistent Volume and point SHAREHOST_DB_PATH at a file
# inside it (e.g. /data/sharehost.db) — without a volume, the filesystem is
# wiped on every redeploy and all devices/sessions would be lost.
DB_PATH = Path(os.environ.get("SHAREHOST_DB_PATH", str(Path(__file__).parent / "sharehost.db")))

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id       TEXT UNIQUE NOT NULL,
    public_key      TEXT NOT NULL,          -- base64 ed25519 public key
    label           TEXT,                    -- e.g. "VPS-01", "Laptop"
    created_at      REAL NOT NULL,
    last_seen       REAL,
    revoked         INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id          TEXT UNIQUE NOT NULL,   -- high-entropy public identifier
    host_device_id      TEXT NOT NULL,
    receiver_device_id  TEXT,
    type                TEXT NOT NULL,          -- 'terminal' | 'tunnel'
    status              TEXT NOT NULL DEFAULT 'pending', -- pending|active|expired|revoked
    credential_hash     TEXT NOT NULL,          -- hash of host's short-lived credential
    receiver_credential_hash TEXT,              -- hash of receiver's credential, set on join
    created_at          REAL NOT NULL,
    expires_at          REAL NOT NULL,
    last_activity       REAL,
    FOREIGN KEY (host_device_id) REFERENCES devices(device_id)
);

CREATE TABLE IF NOT EXISTS tunnels (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT UNIQUE NOT NULL,
    hostname        TEXT UNIQUE NOT NULL,       -- <random>.connect.sharehost
    local_port      INTEGER NOT NULL,
    created_at      REAL NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE TABLE IF NOT EXISTS session_connections (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL,
    device_id       TEXT NOT NULL,
    role            TEXT NOT NULL,   -- 'host' | 'receiver'
    connected_at    REAL NOT NULL,
    disconnected_at REAL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
"""


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_db() as conn:
        conn.executescript(SCHEMA)


# ---------- devices ----------

def register_device(device_id: str, public_key: str, label: str | None = None):
    with get_db() as conn:
        conn.execute(
            "INSERT INTO devices (device_id, public_key, label, created_at, last_seen, revoked) "
            "VALUES (?, ?, ?, ?, ?, 0)",
            (device_id, public_key, label, time.time(), time.time()),
        )


def get_device(device_id: str):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
        return dict(row) if row else None


def touch_device(device_id: str):
    with get_db() as conn:
        conn.execute("UPDATE devices SET last_seen = ? WHERE device_id = ?", (time.time(), device_id))


def revoke_device(device_id: str):
    with get_db() as conn:
        conn.execute("UPDATE devices SET revoked = 1 WHERE device_id = ?", (device_id,))


def list_devices():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM devices ORDER BY created_at DESC")]


# ---------- sessions ----------

MAX_SESSION_SECONDS = 10 * 24 * 3600  # hard server-side cap: 10 days


def create_session(session_id: str, host_device_id: str, type_: str,
                    credential_hash: str, duration_seconds: int):
    duration_seconds = min(duration_seconds, MAX_SESSION_SECONDS)  # enforced server-side, never trust client
    now = time.time()
    with get_db() as conn:
        conn.execute(
            "INSERT INTO sessions (session_id, host_device_id, type, status, credential_hash, "
            "created_at, expires_at, last_activity) VALUES (?, ?, ?, 'pending', ?, ?, ?, ?)",
            (session_id, host_device_id, type_, credential_hash, now, now + duration_seconds, now),
        )
    return now + duration_seconds


def get_session(session_id: str):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        return dict(row) if row else None


def set_session_status(session_id: str, status: str):
    with get_db() as conn:
        conn.execute("UPDATE sessions SET status = ? WHERE session_id = ?", (status, session_id))


def attach_receiver(session_id: str, receiver_device_id: str, receiver_credential_hash: str):
    with get_db() as conn:
        conn.execute(
            "UPDATE sessions SET receiver_device_id = ?, receiver_credential_hash = ?, "
            "status = 'active' WHERE session_id = ?",
            (receiver_device_id, receiver_credential_hash, session_id),
        )


def touch_session_activity(session_id: str):
    with get_db() as conn:
        conn.execute("UPDATE sessions SET last_activity = ? WHERE session_id = ?", (time.time(), session_id))


def expire_due_sessions(inactivity_timeout_seconds: int = 3600):
    """Mark sessions expired if past expires_at OR idle too long. Backend-driven, not client-driven."""
    now = time.time()
    with get_db() as conn:
        conn.execute(
            "UPDATE sessions SET status = 'expired' "
            "WHERE status IN ('pending','active') AND expires_at <= ?",
            (now,),
        )
        conn.execute(
            "UPDATE sessions SET status = 'expired' "
            "WHERE status = 'active' AND last_activity IS NOT NULL AND ? - last_activity > ?",
            (now, inactivity_timeout_seconds),
        )
        rows = conn.execute("SELECT session_id FROM sessions WHERE status = 'expired'").fetchall()
        return [r["session_id"] for r in rows]


def list_active_sessions():
    with get_db() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM sessions WHERE status IN ('pending','active') ORDER BY created_at DESC"
        )]


# ---------- tunnels ----------

def create_tunnel(session_id: str, hostname: str, local_port: int):
    with get_db() as conn:
        conn.execute(
            "INSERT INTO tunnels (session_id, hostname, local_port, created_at) VALUES (?, ?, ?, ?)",
            (session_id, hostname, local_port, time.time()),
        )


def get_tunnel_by_hostname(hostname: str):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM tunnels WHERE hostname = ?", (hostname,)).fetchone()
        return dict(row) if row else None


def gen_tunnel_hostname(suffix: str | None = None) -> str:
    suffix = suffix or os.environ.get("SHAREHOST_TUNNEL_DOMAIN", "t.sharehost.indevs.in")
    return f"{secrets.token_urlsafe(12).replace('_', '').replace('-', '')[:16]}.{suffix}"


# ---------- session_connections ----------

def log_connection(session_id: str, device_id: str, role: str):
    with get_db() as conn:
        conn.execute(
            "INSERT INTO session_connections (session_id, device_id, role, connected_at) VALUES (?, ?, ?, ?)",
            (session_id, device_id, role, time.time()),
        )


def log_disconnection(session_id: str, device_id: str):
    with get_db() as conn:
        conn.execute(
            "UPDATE session_connections SET disconnected_at = ? "
            "WHERE session_id = ? AND device_id = ? AND disconnected_at IS NULL",
            (time.time(), session_id, device_id),
        )
