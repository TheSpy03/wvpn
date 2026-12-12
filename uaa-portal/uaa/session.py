"""会话管理。

会话是「已认证状态」的唯一载体，也是被攻击者最想搬走的东西。这里做四件事：
1. 只在 Cookie 中保存高熵 sid，库里存哈希 —— 拖库不能冒用；
2. 登录成功后立即轮换 sid —— 防会话固定（session fixation）；
3. 绑定 UA 与设备指纹 —— UA 突变直接判失效（会话被复制到别的浏览器/脚本）；
4. 绝对超时 + 空闲超时双重约束，并发会话数上限，支持一键全端下线。
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass

from .crypto import hash_token, hmac_hex, new_id, sha256_hex


@dataclass(frozen=True)
class ClientMeta:
    ip: str
    ua: str
    accept_language: str = ""
    sec_ch_ua: str = ""
    sec_ch_ua_platform: str = ""
    sec_fetch_site: str = ""
    origin: str = ""
    referer: str = ""

    def device_fp(self) -> str:
        # 服务端自行计算，不信任前端上报的指纹（前端可伪造）
        raw = "|".join([self.ua, self.accept_language, self.sec_ch_ua, self.sec_ch_ua_platform])
        return sha256_hex(raw)[:32]


def ip_hash(pepper: bytes, ip: str) -> str:
    return hmac_hex(pepper, f"ip:{ip}")[:32]


def ua_hash(ua: str) -> str:
    return sha256_hex(ua or "-")[:32]


def cookie_name(s) -> str:
    # __Host- 前缀强制 Secure + Path=/ + 无 Domain，可防子域写入 Cookie（会话固定的一种）
    return "__Host-uaa_sid" if s.cookie_secure else "uaa_sid"


def delete_cookie_kwargs(s) -> dict:
    """删除 Cookie 的属性必须和写入时一致。

    `__Host-` 前缀要求 Secure + Path=/ + 无 Domain，缺一项浏览器就整条丢弃这条
    Set-Cookie：服务端认为删掉了，浏览器却还在发旧 sid。登出后仍「像没退」、
    换账号后还是上一个身份，根子都在这里。
    """
    return {"path": "/", "httponly": True, "secure": s.cookie_secure, "samesite": "lax"}


def csrf_cookie_name(s) -> str:
    return "__Host-uaa_csrf" if s.cookie_secure else "uaa_csrf"


def new_sid() -> str:
    return secrets.token_urlsafe(32)


def create(conn, s, *, user_id: str, amr: set[str], aal: int, meta: ClientMeta,
           auth_time: int | None = None) -> tuple[str, dict]:
    now = int(time.time())
    sid = new_sid()
    sid_hash = hash_token(sid)
    session_id = new_id("ses_")

    # 并发会话上限：超出则踢最早的，并留下事件（用户可在安全中心看到）
    rows = conn.execute(
        "SELECT id, created_at FROM sessions WHERE user_id=? AND revoked_at IS NULL "
        "AND expires_at>? ORDER BY created_at", (user_id, now)).fetchall()
    if len(rows) >= s.max_sessions_per_user:
        excess = len(rows) - s.max_sessions_per_user + 1
        for row in rows[:excess]:
            conn.execute("UPDATE sessions SET revoked_at=?, revoke_reason=? WHERE id=?",
                         (now, "concurrency_limit", row["id"]))

    conn.execute(
        """INSERT INTO sessions(id,sid_hash,user_id,amr,aal,auth_time,created_at,last_seen_at,
               expires_at,idle_expires_at,ip_hash,ua_hash,device_fp_hash)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (session_id, sid_hash, user_id, ",".join(sorted(amr)), aal,
         auth_time or now, now, now, now + s.session_abs_ttl,
         now + s.session_idle_ttl, ip_hash(s.pepper, meta.ip), ua_hash(meta.ua),
         meta.device_fp()),
    )
    return sid, {"id": session_id, "aal": aal, "amr": ",".join(sorted(amr)),
                 "auth_time": auth_time or now, "created_at": now}


def load(conn, s, sid: str | None, meta: ClientMeta) -> tuple[dict | None, str | None]:
    """返回 (session, fail_reason)。fail_reason 用于审计，不返回给客户端。"""
    if not sid:
        return None, "no_cookie"
    row = conn.execute(
        "SELECT * FROM sessions WHERE sid_hash=?", (hash_token(sid),)).fetchone()
    if row is None:
        return None, "unknown_sid"
    now = int(time.time())
    if row["revoked_at"]:
        return None, f"revoked:{row['revoke_reason'] or 'unknown'}"
    if row["expires_at"] <= now:
        return None, "expired_absolute"
    if row["idle_expires_at"] <= now:
        return None, "expired_idle"
    if row["ua_hash"] != ua_hash(meta.ua):
        # UA 变化说明 Cookie 被搬到了另一环境：直接吊销，宁可让用户重登
        conn.execute("UPDATE sessions SET revoked_at=?, revoke_reason=? WHERE id=?",
                     (now, "ua_mismatch", row["id"]))
        return None, "ua_mismatch"
    if row["device_fp_hash"] and row["device_fp_hash"] != meta.device_fp():
        conn.execute("UPDATE sessions SET revoked_at=?, revoke_reason=? WHERE id=?",
                     (now, "device_mismatch", row["id"]))
        return None, "device_mismatch"

    # 滑动续期，写放大用 60s 节流抑制
    if now - row["last_seen_at"] >= 60:
        conn.execute("UPDATE sessions SET last_seen_at=?, idle_expires_at=? WHERE id=?",
                     (now, now + s.session_idle_ttl, row["id"]))
    sess = dict(row)
    sess["aal"] = int(sess["aal"])
    return sess, None


def rotate(conn, s, sess: dict, meta: ClientMeta) -> str:
    """登录/提权后重建会话标识，旧 sid 立即失效（防固定攻击）。"""
    now = int(time.time())
    new_sid_value = new_sid()
    conn.execute(
        "UPDATE sessions SET sid_hash=?, last_seen_at=?, idle_expires_at=? WHERE id=?",
        (hash_token(new_sid_value), now, now + s.session_idle_ttl, sess["id"]),
    )
    return new_sid_value


def elevate(conn, sess: dict, *, amr: set[str], aal: int) -> None:
    """step-up 成功：更新认证强度与认证时间，不改变会话标识（保留登录态连续性）。"""
    now = int(time.time())
    merged = set(filter(None, (sess.get("amr") or "").split(","))) | amr
    conn.execute("UPDATE sessions SET amr=?, aal=?, auth_time=?, last_seen_at=? WHERE id=?",
                 (",".join(sorted(merged)), aal, now, now, sess["id"]))
    sess["amr"] = ",".join(sorted(merged))
    sess["aal"] = aal
    sess["auth_time"] = now


def revoke(conn, session_id: str, reason: str) -> None:
    conn.execute("UPDATE sessions SET revoked_at=?, revoke_reason=? WHERE id=? AND revoked_at IS NULL",
                 (int(time.time()), reason, session_id))


def revoke_all(conn, user_id: str, reason: str, *, except_id: str | None = None) -> int:
    now = int(time.time())
    if except_id:
        cur = conn.execute(
            "UPDATE sessions SET revoked_at=?, revoke_reason=? "
            "WHERE user_id=? AND revoked_at IS NULL AND id<>?", (now, reason, user_id, except_id))
    else:
        cur = conn.execute(
            "UPDATE sessions SET revoked_at=?, revoke_reason=? WHERE user_id=? AND revoked_at IS NULL",
            (now, reason, user_id))
    return cur.rowcount or 0


def list_active(conn, user_id: str) -> list[dict]:
    now = int(time.time())
    rows = conn.execute(
        "SELECT id,amr,aal,created_at,last_seen_at,expires_at,idle_expires_at FROM sessions "
        "WHERE user_id=? AND revoked_at IS NULL AND expires_at>? ORDER BY last_seen_at DESC",
        (user_id, now)).fetchall()
    return [dict(r) for r in rows]
