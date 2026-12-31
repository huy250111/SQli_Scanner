"""In-memory SQLite fixture database for local SQLi_Scanner lab testing."""

from __future__ import annotations

import secrets
import sqlite3
import threading
import time
from collections import deque
from typing import Any


MAX_SLEEP_SECONDS = 1.2


def _sqlite_sleep(seconds: Any) -> int:
    try:
        delay = float(seconds)
    except (TypeError, ValueError):
        return 0
    delay = max(0.0, min(delay, MAX_SLEEP_SECONDS))
    if delay > 0:
        time.sleep(delay)
    return 1


class LabDatabase:
    """Thread-safe in-memory SQLite database with vulnerable and safe queries."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._timing_conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._timing_conn.create_function("SLEEP", 1, _sqlite_sleep)
        self._csrf_tokens: deque[str] = deque(maxlen=512)
        self._seed()

    def _seed(self) -> None:
        users_rows = [
            ("1", "alice", "student"),
            ("2", "bob", "reviewer"),
            ("3", "charlie", "maintainer"),
        ]
        cur = self._conn.cursor()
        cur.execute("CREATE TABLE users (id TEXT, username TEXT, role TEXT)")
        cur.executemany("INSERT INTO users VALUES (?, ?, ?)", users_rows)
        cur.execute("CREATE TABLE products (id INTEGER, name TEXT, category TEXT)")
        cur.executemany(
            "INSERT INTO products VALUES (?, ?, ?)",
            [
                (1, "Apple Juice", "beverages"),
                (2, "Orange Juice", "beverages"),
                (3, "Green Tea", "tea"),
            ],
        )
        self._conn.commit()

        tcur = self._timing_conn.cursor()
        tcur.execute("CREATE TABLE users (id TEXT, username TEXT, role TEXT)")
        tcur.executemany("INSERT INTO users VALUES (?, ?, ?)", users_rows)
        self._timing_conn.commit()

    def query_user_vuln(self, raw_id: str) -> tuple[list[dict[str, Any]], str | None]:
        sql = f"SELECT id, username, role FROM users WHERE id = '{raw_id}'"
        with self._lock:
            try:
                rows = self._conn.execute(sql).fetchall()
                return [{"id": r[0], "username": r[1], "role": r[2]} for r in rows], None
            except sqlite3.Error as exc:
                return [], f"sqlite3.OperationalError: {exc}"

    def query_user_safe(self, raw_id: str) -> tuple[list[dict[str, Any]], str | None]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, username, role FROM users WHERE id = ?", (raw_id,)
            ).fetchall()
            return [{"id": r[0], "username": r[1], "role": r[2]} for r in rows], None

    def query_product_paren2(self, query: str) -> tuple[list[dict[str, Any]], str | None]:
        sql = f"SELECT id, name, category FROM products WHERE ((name LIKE '%{query}%'))"
        with self._lock:
            try:
                rows = self._conn.execute(sql).fetchall()
                return [{"id": r[0], "name": r[1], "category": r[2]} for r in rows], None
            except sqlite3.Error as exc:
                return [], f"sqlite3.OperationalError: {exc}"

    def query_timing_blind(self, raw_id: str) -> None:
        """Execute a blind vulnerable query whose output is always constant."""
        sql = f"SELECT id FROM users WHERE id = '{raw_id}'"
        with self._lock:
            try:
                self._timing_conn.execute(sql).fetchall()
            except sqlite3.Error:
                return

    def issue_csrf_token(self) -> str:
        token = f"lab_rot_{secrets.token_hex(12)}"
        with self._lock:
            self._csrf_tokens.append(token)
        return token

    def consume_csrf_token(self, token: str) -> bool:
        if not token:
            return False
        with self._lock:
            try:
                self._csrf_tokens.remove(token)
                return True
            except ValueError:
                return False

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            finally:
                self._timing_conn.close()
