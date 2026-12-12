"""结构化审计：append-only + 哈希链，记录「发生了什么」但不记录「内容」。

这个模块的设计目标是：**日志本身不能成为新的泄露面**。

调研中反复出现的两类事故都源于日志内容：
- 完整 URL 进访问日志 → query 里带着 `ticket=`、`token=`、`sessionid=`，
  日志服务器成了凭据仓库，且往往比业务系统更容易被读到（运维、外包、备份）。
- 「不记任何日志」→ 湖北护网那次，借 WebVPN 探测 CAS 完全没有痕迹，
  事后无法界定影响面。

所以这里记**形状**而不是**内容**：`/oa/doc/{id}?a&b` 而不是
`/oa/doc/1024?token=eyJhbGci...`。
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid

_GENESIS = "0" * 64
_ID_SEG = re.compile(r"^(\d{1,12}|[0-9a-fA-F]{8,}|\d{4}-\d{2}-\d{2}|[A-Za-z0-9_-]{20,})$")
_MAX_KEYS = 8


def path_shape(path: str, query_keys: list[str] | None = None) -> str:
    """把路径归一化成可聚合、可对比、且不含敏感值的形状。"""
    segs = []
    for seg in (path or "/").split("/")[:12]:
        if not seg:
            continue
        segs.append("{id}" if _ID_SEG.match(seg) else seg[:40])
    out = "/" + "/".join(segs)
    keys = [k[:24] for k in (query_keys or [])][:_MAX_KEYS]
    if keys:
        # 只留参数名：`?ticket=` 这种「存在但不值钱」的信息对排障够用
        out += "?" + "&".join(sorted(keys))
    return out[:200]


def _canon(detail: dict) -> str:
    return json.dumps(detail, ensure_ascii=False, sort_keys=True, separators=(",", ":"))[:4000]


def _tail(conn) -> tuple[int, str]:
    row = conn.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    return (row["seq"], row["hash"]) if row else (0, _GENESIS)


def write(conn, *, action: str, decision: str, session_id: str | None = None,
          user_id: str | None = None, slug: str | None = None, method: str | None = None,
          shape: str | None = None, status: int | None = None, size: int | None = None,
          ms: int | None = None, reason: str | None = None, detail: dict | None = None) -> int:
    now = int(time.time())
    seq, prev = _tail(conn)
    body = _canon(detail or {})
    h = hashlib.sha256(
        f"{seq}|{now}|{session_id}|{user_id}|{slug}|{action}|{method}|{shape}|"
        f"{status}|{decision}|{reason}|{body}|{prev}".encode()).hexdigest()
    cur = conn.execute(
        """INSERT INTO audit_log(ts,session_id,user_id,slug,action,method,path_shape,status,
                                 bytes,ms,decision,reason,detail,prev_hash,hash)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (now, session_id, user_id, slug, action, method, shape, status, size, ms,
         decision, reason, body, prev, h))
    return int(cur.lastrowid or 0)


def verify_chain(conn, limit: int = 200000) -> tuple[bool, int | None]:
    """校验哈希链。返回 (是否完整, 首个断点 seq)。

    注意它只能证明「没人偷偷改过中间的记录且没重算整条链」。
    有库写权限的人可以从头重算 —— 所以链必须定期把链头锚定到网关之外
    （对象存储的合规锁、另一套日志系统），否则它只有"防误删"的价值。
    """
    prev = _GENESIS
    rows = conn.execute(
        "SELECT seq,ts,session_id,user_id,slug,action,method,path_shape,status,decision,"
        "reason,detail,hash FROM audit_log ORDER BY seq LIMIT ?", (limit,)).fetchall()
    for row in rows:
        expect = hashlib.sha256(
            f"{row['seq'] - 1 if prev != _GENESIS else 0}|{row['ts']}|{row['session_id']}|"
            f"{row['user_id']}|{row['slug']}|{row['action']}|{row['method']}|"
            f"{row['path_shape']}|{row['status']}|{row['decision']}|{row['reason']}|"
            f"{row['detail']}|{prev}".encode()).hexdigest()
        if expect != row["hash"]:
            return False, row["seq"]
        prev = row["hash"]
    return True, None


def security_event(conn, *, severity: str, kind: str, user_id: str | None = None,
                   session_id: str | None = None, ip_hash: str | None = None,
                   detail: dict | None = None) -> str:
    eid = "evt_" + uuid.uuid4().hex[:16]
    conn.execute(
        "INSERT INTO security_events(id,ts,severity,kind,user_id,session_id,ip_hash,detail)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (eid, int(time.time()), severity, kind, user_id, session_id, ip_hash,
         _canon(detail or {})))
    return eid


# --------------------------------------------------------------------------- #
# 链头外锚
# --------------------------------------------------------------------------- #
def head(conn) -> tuple[int, str]:
    seq, h = _tail(conn)
    return int(seq), h


def _anchor_hash(prev_anchor: str, seq: int, hash_: str, ts: int) -> str:
    return hashlib.sha256(f"{prev_anchor}|{seq}|{hash_}|{ts}".encode()).hexdigest()


def last_anchor(conn) -> dict | None:
    row = conn.execute("SELECT * FROM audit_anchors ORDER BY created_at DESC, seq DESC "
                       "LIMIT 1").fetchone()
    return dict(row) if row is not None else None


def anchor(conn, *, out_path: str | None = None, source: str = "cli") -> dict:
    """把当前链头写到库外的 append-only 文件，并在库内留一条对照记录。

    哈希链能证明「中间没人改」，但证明不了「尾部没被砍掉」——
    砍掉尾部后剩下的链依然自洽。锚点就是那条「某一时刻链头在哪」的外部证词。
    """
    import os

    seq, h = head(conn)
    prev = last_anchor(conn)
    if prev and int(prev["seq"]) == seq and prev["hash"] == h:
        return {"changed": False, "seq": seq, "hash": h, "note": "链头未变"}
    prev_hash = prev["anchor_hash"] if prev else ""
    ts = int(time.time())
    ah = _anchor_hash(prev_hash, seq, h, ts)
    record = {"seq": seq, "hash": h, "ts": ts, "source": source,
              "prev_anchor": prev_hash, "anchor_hash": ah}
    if out_path:
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        try:
            os.write(fd, (json.dumps(record, sort_keys=True) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)
    conn.execute(
        "INSERT INTO audit_anchors(seq,hash,created_at,source,prev_anchor,anchor_hash)"
        " VALUES (?,?,?,?,?,?)", (seq, h, ts, source, prev_hash, ah))
    return {"changed": True, **record, "out": out_path or ""}


def verify_anchors(conn) -> tuple[bool, str]:
    prev = last_anchor(conn)
    if prev is None:
        return True, "尚无锚点（只能做链自校验，建议每日锚定到库外存储）"
    if int(prev["seq"]) == 0:
        return True, "锚定于空库（seq=0）"
    seq, h = head(conn)
    if seq < int(prev["seq"]):
        return False, f"库内最新 seq={seq} 早于锚点 seq={prev['seq']}：尾部记录被删除"
    row = conn.execute("SELECT hash FROM audit_log WHERE seq=?", (int(prev["seq"]),)).fetchone()
    if row is None:
        return False, f"锚定的 seq={prev['seq']} 在库中不存在"
    if row["hash"] != prev["hash"]:
        return False, f"seq={prev['seq']} 的哈希与锚点不一致：历史被重算"
    expect = _anchor_hash(prev["prev_anchor"], int(prev["seq"]), prev["hash"],
                          int(prev["created_at"]))
    if expect != prev["anchor_hash"]:
        return False, "锚点自身哈希不成立：锚点行被改动"
    return True, f"锚点 seq={prev['seq']} 与库内记录一致"
