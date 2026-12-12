"""令牌签发与校验。

三类令牌职责分明：
- id_token：自包含、短命（5 分钟）、ES256 签名，供 RP 离线验签并读取身份断言；
- access_token：不透明随机串、库内只存哈希，可即时吊销（自包含 JWT 无法吊销，是事故放大器）；
- refresh_token：一次性轮换 + 复用检测，一旦旧令牌被二次使用即判定泄露，整族吊销。
"""
from __future__ import annotations

import secrets
import time

from .crypto import b64u_encode, hash_token, jwt_encode
from .errors import ApiError


def _signing_key(s) -> dict:
    for item in s.sig_keys:
        if item["kid"] == s.active_sig_kid:
            return item
    return s.sig_keys[0]


def issue_id_token(s, *, user: dict, client_id: str, scope: str, amr: set[str],
                   aal: int, auth_time: int, nonce: str | None,
                   access_token: str | None = None) -> str:
    now = int(time.time())
    key = _signing_key(s)
    payload = {
        "iss": s.issuer,
        "sub": user["id"],
        "aud": client_id,
        "exp": now + s.id_token_ttl,
        "iat": now,
        "auth_time": auth_time,
        "amr": sorted(amr),
        "acr": f"aal{aal}",
        "azp": client_id,
        "jti": secrets.token_urlsafe(12),
    }
    if nonce:
        payload["nonce"] = nonce
    if "profile" in scope.split():
        payload["preferred_username"] = user["username"]
        payload["name"] = user["display_name"]
    if access_token:
        payload["at_hash"] = b64u_encode(sha256_bytes(access_token)[:16])
    return jwt_encode(payload, kid=key["kid"], alg=key["alg"], key=key["key"])


def sha256_bytes(text: str) -> bytes:
    import hashlib

    return hashlib.sha256(text.encode()).digest()


def issue_access_token(conn, s, *, user_id: str, client_id: str, session_id: str,
                       scope: str, aal: int, ttl: int | None = None) -> str:
    token = "at_" + secrets.token_urlsafe(32)
    now = int(time.time())
    conn.execute(
        """INSERT INTO access_tokens(token_hash,client_id,user_id,session_id,scope,aal,
               issued_at,expires_at) VALUES (?,?,?,?,?,?,?,?)""",
        (hash_token(token), client_id, user_id, session_id, scope, aal, now,
         now + (ttl or s.access_token_ttl)),
    )
    return token


def issue_refresh_token(conn, s, *, user_id: str, client_id: str, session_id: str,
                        scope: str, aal: int, family_id: str | None = None) -> tuple[str, str]:
    token = "rt_" + secrets.token_urlsafe(32)
    family = family_id or secrets.token_urlsafe(16)
    now = int(time.time())
    conn.execute(
        """INSERT INTO refresh_tokens(token_hash,family_id,client_id,user_id,session_id,
               scope,aal,issued_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?)""",
        (hash_token(token), family, client_id, user_id, session_id, scope, aal,
         now, now + s.refresh_token_ttl),
    )
    return token, family


def _session_alive(conn, session_id: str, now: int) -> bool:
    row = conn.execute("SELECT revoked_at,expires_at,idle_expires_at FROM sessions WHERE id=?",
                       (session_id,)).fetchone()
    if row is None or row["revoked_at"] or row["expires_at"] <= now:
        return False
    return row["idle_expires_at"] > now


def verify_access_token(conn, token: str) -> dict:
    """不透明令牌 + 实时会话校验。

    只校验令牌表是不够的：用户被强制下线后，已签发的令牌仍能在有效期内使用，
    这会让「一键下线」和「账号被盗后止损」形同虚设。因此必须联查会话。
    """
    row = conn.execute(
        "SELECT * FROM access_tokens WHERE token_hash=?", (hash_token(token),)).fetchone()
    now = int(time.time())
    if row is None or row["revoked_at"] or row["expires_at"] <= now:
        raise ApiError("invalid_token", "访问令牌无效或已过期", 401)
    if not _session_alive(conn, row["session_id"], now):
        raise ApiError("invalid_token", "登录状态已失效，请重新登录", 401)
    return dict(row)


def rotate_refresh_token(conn, s, token: str, *, client_id: str) -> tuple[str, str, dict]:
    row = conn.execute(
        "SELECT * FROM refresh_tokens WHERE token_hash=?", (hash_token(token),)).fetchone()
    now = int(time.time())
    if row is None:
        raise ApiError("invalid_grant", "刷新令牌无效", 400)
    if row["revoked_at"]:
        raise ApiError("invalid_grant", "刷新令牌已失效", 400)
    if row["client_id"] != client_id:
        raise ApiError("invalid_grant", "刷新令牌与客户端不匹配", 400)
    if row["expires_at"] <= now:
        raise ApiError("invalid_grant", "刷新令牌已过期", 400)
    if not _session_alive(conn, row["session_id"], now):
        # 会话已被吊销（下线/风控/改密），刷新令牌必须同步失效
        conn.execute("UPDATE refresh_tokens SET revoked_at=? WHERE family_id=? AND revoked_at IS NULL",
                     (now, row["family_id"]))
        raise ApiError("invalid_grant", "登录状态已失效，请重新登录", 400)

    if row["consumed_at"]:
        # 复用检测：同一 refresh_token 被用两次，几乎必然是被窃取后并发使用
        conn.execute("UPDATE refresh_tokens SET reuse_detected=1, revoked_at=? WHERE token_hash=?",
                     (now, row["token_hash"]))
        conn.execute("UPDATE refresh_tokens SET revoked_at=?, reuse_detected=1 "
                     "WHERE family_id=? AND revoked_at IS NULL", (now, row["family_id"]))
        raise ApiError("invalid_grant", "刷新令牌已被使用，已吊销该会话全部令牌", 400)

    conn.execute("UPDATE refresh_tokens SET consumed_at=? WHERE token_hash=?", (now, row["token_hash"]))
    new_token, family = issue_refresh_token(
        conn, s, user_id=row["user_id"], client_id=row["client_id"],
        session_id=row["session_id"], scope=row["scope"], aal=row["aal"],
        family_id=row["family_id"])
    return new_token, family, dict(row)


def revoke_user_tokens(conn, user_id: str, reason: str = "logout") -> None:
    now = int(time.time())
    conn.execute("UPDATE access_tokens SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                 (now, user_id))
    conn.execute("UPDATE refresh_tokens SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                 (now, user_id))
