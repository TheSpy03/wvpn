"""审计日志：append-only + 哈希链 + 强制脱敏。

为什么必须脱敏：
调研中多数 WebVPN 事故的取证都卡在「日志里存着含 ticket/token 的完整 URL」——
日志既是证据，也成了凭据泄露源。这里在写入层做字段级脱敏，
而不是依赖开发者自觉。
"""
from __future__ import annotations

import json
import re
import time
from typing import Any

from .crypto import new_id, sha256_hex

GENESIS = "0" * 64

# 键名命中即脱敏（大小写不敏感）
_SENSITIVE_KEYS = re.compile(
    r"(pass|pwd|secret|token|ticket|code|assertion|credential|cookie|authorization|"
    r"session|otp|totp|recovery|key|signature|challenge|verifier|assertion)",
    re.I,
)
# 值层面兜底：URL 中的敏感查询参数
_SENSITIVE_QUERY = re.compile(
    r"([?&](?:ticket|token|code|access_token|id_token|refresh_token|password|otp|"
    r"session|assertion|key)=)([^&#\s]+)", re.I,
)
_BEARER = re.compile(r"(Bearer\s+)([A-Za-z0-9._\-]+)", re.I)


def redact_value(value: Any) -> Any:
    if isinstance(value, str):
        if len(value) > 256:
            value = value[:256] + "…"
        value = _SENSITIVE_QUERY.sub(lambda m: m.group(1) + _mask(m.group(2)), value)
        value = _BEARER.sub(lambda m: m.group(1) + _mask(m.group(2)), value)
        return value
    return value


def _mask(raw: str) -> str:
    """保留可关联性（哈希前 8 位），但不可还原。"""
    return f"***{sha256_hex(raw)[:8]}"


def redact(obj: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "…"
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if _SENSITIVE_KEYS.search(str(k)) and not isinstance(v, (dict, list)):
                out[k] = _mask(str(v)) if v not in (None, "") else v
            else:
                out[k] = redact(v, depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact(v, depth + 1) for v in obj[:50]]
    return redact_value(obj)


def canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def append(conn, *, event: str, outcome: str, actor_id: str | None = None,
           actor_type: str = "user", client_id: str | None = None,
           session_id: str | None = None, ip_hash: str | None = None,
           ua_hash: str | None = None, target: str | None = None,
           risk: int = 0, detail: dict | None = None) -> int:
    """写入一条审计。调用方若已在事务中则复用，否则自建事务保证链连续。"""
    own_tx = not conn.in_transaction
    if own_tx:
        conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row["entry_hash"] if row else GENESIS
        ts = int(time.time())
        safe_detail = canonical(redact(detail or {}))
        body = {
            "ts": ts, "event": event, "actor_id": actor_id, "actor_type": actor_type,
            "client_id": client_id, "session_id": session_id, "ip_hash": ip_hash,
            "ua_hash": ua_hash, "target": target, "outcome": outcome, "risk": risk,
            "detail": safe_detail,
        }
        entry_hash = sha256_hex(prev + canonical(body))
        cur = conn.execute(
            """INSERT INTO audit_log(ts,event,actor_id,actor_type,client_id,session_id,
                   ip_hash,ua_hash,target,outcome,risk,detail,prev_hash,entry_hash)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (ts, event, actor_id, actor_type, client_id, session_id, ip_hash, ua_hash,
             target, outcome, risk, safe_detail, prev, entry_hash),
        )
        if own_tx:
            conn.execute("COMMIT")
        return int(cur.lastrowid)
    except Exception:
        if own_tx:
            conn.execute("ROLLBACK")
        raise


def security_event(conn, *, severity: str, kind: str, user_id: str | None = None,
                   ip_hash: str | None = None, detail: dict | None = None) -> str:
    eid = new_id("evt_")
    conn.execute(
        "INSERT INTO security_events(id,ts,severity,kind,user_id,ip_hash,detail) VALUES (?,?,?,?,?,?,?)",
        (eid, int(time.time()), severity, kind, user_id, ip_hash,
         canonical(redact(detail or {}))),
    )
    return eid


def verify_chain(conn, limit: int = 100_000) -> tuple[bool, int | None]:
    """校验哈希链完整性。返回 (是否完整, 首个异常 seq)。

    注意：能改库的攻击者可以整体重算链，所以「链校验通过」不等于「未被篡改」；
    真正的防线是把每日链头哈希外送到独立的 WORM 存储（见 docs/DESIGN-uaa-portal.md）。
    """
    prev = GENESIS
    cur = conn.execute(
        "SELECT seq,ts,event,actor_id,actor_type,client_id,session_id,ip_hash,ua_hash,"
        "target,outcome,risk,detail,prev_hash,entry_hash FROM audit_log ORDER BY seq LIMIT ?",
        (limit,),
    )
    for row in cur:
        body = {k: row[k] for k in ("ts", "event", "actor_id", "actor_type", "client_id",
                                    "session_id", "ip_hash", "ua_hash", "target",
                                    "outcome", "risk", "detail")}
        expect = sha256_hex(row["prev_hash"] + canonical(body))
        if row["prev_hash"] != prev or expect != row["entry_hash"]:
            return False, int(row["seq"])
        prev = row["entry_hash"]
    return True, None


# --------------------------------------------------------------------------- #
# 链头外锚（让「有库写权限者重算整条链」这条路失效）
# --------------------------------------------------------------------------- #
def head(conn) -> tuple[int, str]:
    row = conn.execute("SELECT seq,entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    return (int(row["seq"]), row["entry_hash"]) if row else (0, GENESIS)


def _anchor_hash(prev_anchor: str, seq: int, entry_hash: str, ts: int) -> str:
    return sha256_hex(f"{prev_anchor}|{seq}|{entry_hash}|{ts}")


def last_anchor(conn) -> dict | None:
    row = conn.execute(
        "SELECT * FROM audit_anchors ORDER BY created_at DESC, seq DESC LIMIT 1").fetchone()
    return dict(row) if row is not None else None


def anchor(conn, *, out_path: str | None = None, source: str = "cli") -> dict:
    """把当前链头锚定到库外（append-only 文件），并在库内留一条对照记录。

    顺序是「先写外部文件、再写库」：外部文件才是权威证据。
    库内那条记录只用于日常查询；两者不一致时以文件为准。
    """
    import os

    seq, entry_hash = head(conn)
    prev = last_anchor(conn)
    if prev and int(prev["seq"]) == seq and prev["entry_hash"] == entry_hash:
        return {"changed": False, "seq": seq, "entry_hash": entry_hash,
                "note": "链头未变，无需重复锚定"}
    prev_hash = prev["anchor_hash"] if prev else ""
    ts = int(time.time())
    ah = _anchor_hash(prev_hash, seq, entry_hash, ts)
    record = {"seq": seq, "entry_hash": entry_hash, "ts": ts, "source": source,
              "prev_anchor": prev_hash, "anchor_hash": ah}
    if out_path:
        line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)          # 落盘：锚点若只停在页缓存，掉电后等于没写
        finally:
            os.close(fd)
    conn.execute(
        """INSERT INTO audit_anchors(seq,entry_hash,created_at,source,prev_anchor,anchor_hash)
           VALUES (?,?,?,?,?,?)""",
        (seq, entry_hash, ts, source, prev_hash, ah))
    return {"changed": True, **record, "out": out_path or ""}


def verify_anchors(conn) -> tuple[bool, str]:
    """校验「库内链」与「最近锚点」是否一致。

    这是唯一能发现「有人删掉尾部记录并重算剩下一段」的检查：
    链校验本身永远通过，因为重算的链是自洽的。
    """
    prev = last_anchor(conn)
    if prev is None:
        return True, "尚无锚点（只能做链自校验，建议配置每日锚定）"
    seq, entry_hash = head(conn)
    if int(prev["seq"]) == 0:
        # 空库时的锚点（seq=0 即创世哈希）：只能证明「当时还没有记录」
        return True, "锚定于空库（seq=0）；此后新增的记录无法用这条锚点覆盖"
    if seq < int(prev["seq"]):
        return False, f"库内最新记录 seq={seq} 早于已锚定的 seq={prev['seq']}：尾部记录被删除"
    row = conn.execute("SELECT entry_hash FROM audit_log WHERE seq=?", (int(prev["seq"]),)).fetchone()
    if row is None:
        return False, f"已锚定的 seq={prev['seq']} 在库中不存在"
    if row["entry_hash"] != prev["entry_hash"]:
        return False, f"seq={prev['seq']} 的哈希与锚点不一致：历史被重算"
    expect = _anchor_hash(prev["prev_anchor"], int(prev["seq"]), prev["entry_hash"],
                          int(prev["created_at"]))
    if expect != prev["anchor_hash"]:
        return False, "锚点自身的哈希不成立：锚点行被改动"
    return True, f"锚点 seq={prev['seq']} 与库内记录一致"
