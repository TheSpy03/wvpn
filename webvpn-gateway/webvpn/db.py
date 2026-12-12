"""SQLite 访问层。

写操作统一走 BEGIN IMMEDIATE：票据、站点会话的「一次性消费」依赖
「检查 + 更新」在同一把写锁内完成，否则并发下必然双花。
"""
from __future__ import annotations

import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

SCHEMA_VERSION = 1
_SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def connect(db_path: str) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def init_db(db_path: str) -> None:
    conn = connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(_SCHEMA_PATH.read_text(encoding="utf-8"))
        if conn.execute("SELECT 1 FROM schema_migrations LIMIT 1").fetchone() is None:
            conn.execute("INSERT INTO schema_migrations(version, applied_at, note) VALUES (?,?,?)",
                         (SCHEMA_VERSION, int(time.time()), "initial"))
    finally:
        conn.close()


@contextmanager
def write_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
