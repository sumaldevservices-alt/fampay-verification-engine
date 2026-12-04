"""SQLite persistence for verified transaction references.

Set DATABASE_PATH to a durable shared filesystem path in production. SQLite on
an ephemeral/serverless filesystem is not a cross-instance duplicate guarantee.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone


def _database_path() -> str:
    path = os.getenv("DATABASE_PATH", "verification.sqlite3").strip()
    if not path or path == ":memory:":
        raise RuntimeError("DATABASE_PATH must be a persistent file path, not :memory:.")
    return path


def _connect() -> sqlite3.Connection:
    path = _database_path()
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10)
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS verified_utrs (
            utr TEXT PRIMARY KEY,
            amount TEXT NOT NULL,
            verified_at TEXT NOT NULL
        )"""
    )
    return conn


def is_verified(utr: str) -> bool:
    with _connect() as conn:
        return conn.execute(
            "SELECT 1 FROM verified_utrs WHERE utr = ?", (utr,)
        ).fetchone() is not None


def claim_verified(utr: str, amount: str) -> bool:
    """Atomically claim a UTR; return False if another request already claimed it."""
    verified_at = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        cursor = conn.execute(
            "INSERT OR IGNORE INTO verified_utrs (utr, amount, verified_at) VALUES (?, ?, ?)",
            (utr, amount, verified_at),
        )
        return cursor.rowcount == 1


def verified_count() -> int:
    with _connect() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM verified_utrs").fetchone()[0])
