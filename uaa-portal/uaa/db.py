"""SQLite 访问层：连接管理、迁移、事务。

要点：
- 每请求独立连接（线程安全），WAL 模式下读写并发可用
- 写操作统一用 BEGIN IMMEDIATE，避免「先查后写」的竞态（票据/授权码一次性消费依赖此）
- 所有 SQL 使用参数化查询，杜绝拼接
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
    # check_same_thread=False：连接仍在单次请求内独占使用，只是 FastAPI 会把同步端点
    # 放到线程池执行，创建与使用可能不在同一线程。连接不跨请求共享，因此无并发写风险。
    conn = sqlite3.connect(db_path, timeout=10, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def init_db(db_path: str) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True) if "/" in db_path else None
    conn = connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(_SCHEMA_PATH.read_text(encoding="utf-8"))
        cur = conn.execute("SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1")
        row = cur.fetchone()
        if row is None:
            conn.execute("INSERT INTO schema_migrations(version, applied_at, note) VALUES (?,?,?)",
                         (SCHEMA_VERSION, int(time.time()), "initial"))
        conn.commit()
    finally:
        conn.close()


@contextmanager
def write_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """写事务：立即取写锁，保证「检查 + 消费」原子性。"""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
