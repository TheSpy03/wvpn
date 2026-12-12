"""数据访问层：用户、凭据、设备、接入方、身份变更申请。

原则：
- 敏感字段（手机号、邮箱、TOTP 种子、待生效的新联系方式）一律 AEAD 加密，
  AAD 绑定「表名 + 字段 + 用户 ID」，防止密文在行之间搬移；
- 需要「是否存在」判断时用 HMAC 指纹比对，不解密；
- 所有状态变更带乐观锁或幂等条件，避免并发覆盖。
"""
from __future__ import annotations

import json
import time

from .config import Settings
from .crypto import aead_decrypt, aead_encrypt, hmac_hex, new_id
from .passwords import hash_password


# --------------------------------------------------------------------------- #
# 用户
# --------------------------------------------------------------------------- #
def normalize_username(username: str) -> str:
    return (username or "").strip().lower()


def get_user_by_username(conn, username: str):
    return conn.execute("SELECT * FROM users WHERE username_lower=?",
                        (normalize_username(username),)).fetchone()


def get_user(conn, user_id: str):
    return conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()


def _enc(s: Settings, value: str, aad: str) -> str:
    return aead_encrypt(s.enc_key, value, aad=aad, kid=s.enc_kid)


def _dec(s: Settings, blob: str | None, aad: str) -> str | None:
    if not blob:
        return None
    try:
        return aead_decrypt(s.enc_key, blob, aad=aad)
    except Exception:
        return None


def create_user(conn, s: Settings, *, username: str, password: str | None,
                display_name: str, email: str | None = None,
                phone: str | None = None, status: str = "active",
                enforce_policy: bool = True) -> str:
    if password and enforce_policy:
        from .passwords import password_policy

        problems = password_policy(username, password, display_name)
        if problems:
            raise ValueError("密码不符合策略：" + "；".join(problems))
    uid = new_id("usr_")
    now = int(time.time())
    pwd_hash = hash_password(s, password) if password else None
    conn.execute(
        """INSERT INTO users(id,username,username_lower,display_name,email_enc,email_hmac,
               phone_enc,phone_hmac,status,pwd_hash,pwd_algo,pwd_pepper_kid,pwd_updated_at,
               created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (uid, username.strip(), normalize_username(username), display_name,
         _enc(s, email, f"users:{uid}:email") if email else None,
         hmac_hex(s.pepper, f"email:{email}") if email else None,
         _enc(s, phone, f"users:{uid}:phone") if phone else None,
         hmac_hex(s.pepper, f"phone:{phone}") if phone else None,
         status, pwd_hash, f"argon2id-t{s.argon2_time_cost}-m{s.argon2_memory_cost}" if pwd_hash else None,
         s.pepper_kid if pwd_hash else None, now if pwd_hash else None, now, now),
    )
    return uid


def set_password(conn, s: Settings, user_id: str, password: str) -> None:
    conn.execute(
        "UPDATE users SET pwd_hash=?, pwd_algo=?, pwd_pepper_kid=?, pwd_updated_at=?, "
        "must_change_pwd=0, failed_count=0, locked_until=NULL, updated_at=?, version=version+1 "
        "WHERE id=?",
        (hash_password(s, password), f"argon2id-t{s.argon2_time_cost}-m{s.argon2_memory_cost}",
         s.pepper_kid, int(time.time()), int(time.time()), user_id),
    )


def register_failure(conn, user_id: str, *, max_failures: int = 10,
                     lock_seconds: int = 900) -> None:
    now = int(time.time())
    row = conn.execute("SELECT failed_count FROM users WHERE id=?", (user_id,)).fetchone()
    count = (row["failed_count"] if row else 0) + 1
    locked_until = now + lock_seconds if count >= max_failures else None
    conn.execute("UPDATE users SET failed_count=?, locked_until=?, updated_at=? WHERE id=?",
                 (count, locked_until, now, user_id))


def clear_failures(conn, user_id: str) -> None:
    conn.execute("UPDATE users SET failed_count=0, locked_until=NULL, last_login_at=?, updated_at=? "
                 "WHERE id=?", (int(time.time()), int(time.time()), user_id))


def is_locked(user) -> bool:
    return bool(user["locked_until"] and user["locked_until"] > int(time.time()))


def display_contacts(s: Settings, user) -> dict:
    return {
        "email": _dec(s, user["email_enc"], f"users:{user['id']}:email"),
        "phone": _dec(s, user["phone_enc"], f"users:{user['id']}:phone"),
    }


def masked_contacts(s: Settings, user) -> dict:
    c = display_contacts(s, user)
    out = {}
    for k, v in c.items():
        if not v:
            out[k] = None
        elif k == "email" and "@" in v:
            name, dom = v.split("@", 1)
            out[k] = (name[:2] + "***@" + dom) if len(name) > 2 else "***@" + dom
        else:
            out[k] = v[:3] + "****" + v[-4:] if len(v) >= 8 else "****"
    return out


# --------------------------------------------------------------------------- #
# Passkey
# --------------------------------------------------------------------------- #
def list_passkeys(conn, user_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT id,credential_id,nickname,alg,sign_count,created_at,last_used_at,cloned_flag "
        "FROM webauthn_credentials WHERE user_id=? ORDER BY created_at DESC", (user_id,)).fetchall()
    return [dict(r) for r in rows]


def get_passkey_by_cred(conn, credential_id: str):
    return conn.execute("SELECT * FROM webauthn_credentials WHERE credential_id=?",
                        (credential_id,)).fetchone()


def add_passkey(conn, *, user_id: str, result: dict, nickname: str, ip_hash: str) -> str:
    pk_id = new_id("pk_")
    conn.execute(
        """INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key_pem,alg,
               sign_count,transports,aaguid,nickname,backup_eligible,backup_state,created_at,
               last_used_at,last_used_ip)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (pk_id, user_id, result["credential_id"], result["public_key_pem"], result["alg"],
         result["sign_count"], None, result["aaguid"], nickname, 1 if result["backup_eligible"] else 0,
         1 if result["backup_state"] else 0, int(time.time()), int(time.time()), ip_hash),
    )
    return pk_id


def touch_passkey(conn, pk_id: str, sign_count: int, ip_hash: str, *, cloned: bool) -> None:
    conn.execute(
        "UPDATE webauthn_credentials SET sign_count=?, last_used_at=?, last_used_ip=?, "
        "cloned_flag=? WHERE id=?",
        (sign_count, int(time.time()), ip_hash, 1 if cloned else 0, pk_id),
    )


# --------------------------------------------------------------------------- #
# TOTP
# --------------------------------------------------------------------------- #
def get_totp(conn, user_id: str):
    return conn.execute("SELECT * FROM totp_secrets WHERE user_id=?", (user_id,)).fetchone()


def save_totp(conn, s: Settings, user_id: str, secret: str) -> None:
    conn.execute(
        """INSERT INTO totp_secrets(user_id,secret_enc,enc_kid,digits,period,created_at)
           VALUES (?,?,?,6,30,?)
           ON CONFLICT(user_id) DO UPDATE SET secret_enc=excluded.secret_enc,
               enc_kid=excluded.enc_kid, confirmed_at=NULL, last_used_step=0""",
        (user_id, _enc(s, secret, f"totp:{user_id}"), s.enc_kid, int(time.time())),
    )


def totp_secret(s: Settings, row) -> str | None:
    return _dec(s, row["secret_enc"], f"totp:{row['user_id']}")


def confirm_totp(conn, user_id: str, step: int) -> None:
    conn.execute("UPDATE totp_secrets SET confirmed_at=?, last_used_step=? WHERE user_id=?",
                 (int(time.time()), step, user_id))


def mark_totp_step(conn, user_id: str, step: int) -> bool:
    """条件更新：只有严格递增才写入，天然防并发重放。

    必须检查 rowcount：若并发请求同时通过 verify，只有一个能把 step 推进，
    另一个拿到 0 行更新，应当判定为「该验证码已被使用」。
    """
    cur = conn.execute(
        "UPDATE totp_secrets SET last_used_step=? WHERE user_id=? AND last_used_step<?",
        (step, user_id, step))
    return (cur.rowcount or 0) == 1


# --------------------------------------------------------------------------- #
# 恢复码
# --------------------------------------------------------------------------- #
def replace_recovery_codes(conn, user_id: str, hashes: list[str]) -> None:
    conn.execute("DELETE FROM recovery_codes WHERE user_id=?", (user_id,))
    now = int(time.time())
    for h in hashes:
        conn.execute("INSERT INTO recovery_codes(id,user_id,code_hash,created_at) VALUES (?,?,?,?)",
                     (new_id("rc_"), user_id, h, now))


def consume_recovery_code(conn, user_id: str, code_hash: str) -> bool:
    cur = conn.execute(
        "UPDATE recovery_codes SET used_at=? WHERE user_id=? AND code_hash=? AND used_at IS NULL",
        (int(time.time()), user_id, code_hash))
    return (cur.rowcount or 0) == 1


# --------------------------------------------------------------------------- #
# 设备
# --------------------------------------------------------------------------- #
def upsert_device(conn, user_id: str, fp_hash: str, label: str = "") -> None:
    now = int(time.time())
    conn.execute(
        """INSERT INTO devices(id,user_id,fp_hash,first_seen,last_seen,label) VALUES (?,?,?,?,?,?)
           ON CONFLICT(user_id,fp_hash) DO UPDATE SET last_seen=excluded.last_seen""",
        (new_id("dev_"), user_id, fp_hash, now, now, label[:64]),
    )


def is_known_device(conn, user_id: str, fp_hash: str) -> bool:
    return conn.execute("SELECT 1 FROM devices WHERE user_id=? AND fp_hash=?",
                        (user_id, fp_hash)).fetchone() is not None


# --------------------------------------------------------------------------- #
# 接入方
# --------------------------------------------------------------------------- #
def get_client(conn, client_id: str):
    return conn.execute("SELECT * FROM clients WHERE client_id=?", (client_id,)).fetchone()


def create_client(conn, *, client_id: str, name: str, redirect_uris: list[str],
                  client_type: str = "public", secret_hash: str | None = None,
                  scopes: str = "openid profile", aal_min: int = 1,
                  post_logout_uris: list[str] | None = None) -> None:
    now = int(time.time())
    conn.execute(
        """INSERT INTO clients(client_id,name,type,secret_hash,redirect_uris,post_logout_uris,
               allowed_scopes,require_pkce,aal_min,created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (client_id, name, client_type, secret_hash,
         json.dumps(redirect_uris), json.dumps(post_logout_uris or []),
         scopes, 1, aal_min, now, now),
    )


# --------------------------------------------------------------------------- #
# 身份信息变更（改绑手机/邮箱）—— 冷却 + 复核 + 双通道通知
# --------------------------------------------------------------------------- #
def create_identity_change(conn, s: Settings, *, user_id: str, change_type: str,
                           new_value: str, cooling: int | None = None) -> str:
    rid = new_id("icr_")
    now = int(time.time())
    effective = now + (cooling if cooling is not None else s.identity_change_cooling)
    conn.execute(
        """INSERT INTO identity_change_requests(id,user_id,change_type,new_value_enc,
               new_value_hmac,status,requested_at,effective_at)
           VALUES (?,?,?,?,?,?,?,?)""",
        (rid, user_id, change_type,
         _enc(s, new_value, f"icr:{rid}:{change_type}"),
         hmac_hex(s.pepper, f"{change_type}:{new_value}"),
         "cooling", now, effective),
    )
    return rid


def get_identity_change(conn, rid: str):
    return conn.execute("SELECT * FROM identity_change_requests WHERE id=?", (rid,)).fetchone()


def list_identity_changes(conn, user_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT id,change_type,status,requested_at,effective_at,reason FROM "
        "identity_change_requests WHERE user_id=? ORDER BY requested_at DESC LIMIT 20",
        (user_id,)).fetchall()
    return [dict(r) for r in rows]


def apply_identity_change(conn, s: Settings, rid: str, *, actor: str) -> bool:
    """冷却期结束后才允许生效；生效时把新值写入 users 并标记 approved。"""
    row = get_identity_change(conn, rid)
    now = int(time.time())
    if row is None or row["status"] not in ("cooling", "pending_review"):
        return False
    if row["effective_at"] > now:
        return False
    value = _dec(s, row["new_value_enc"], f"icr:{rid}:{row['change_type']}")
    if value is None:
        return False
    if row["change_type"] == "email":
        conn.execute("UPDATE users SET email_enc=?, email_hmac=?, updated_at=? WHERE id=?",
                     (_enc(s, value, f"users:{row['user_id']}:email"),
                      hmac_hex(s.pepper, f"email:{value}"), now, row["user_id"]))
    elif row["change_type"] == "phone":
        conn.execute("UPDATE users SET phone_enc=?, phone_hmac=?, updated_at=? WHERE id=?",
                     (_enc(s, value, f"users:{row['user_id']}:phone"),
                      hmac_hex(s.pepper, f"phone:{value}"), now, row["user_id"]))
    conn.execute("UPDATE identity_change_requests SET status='approved', approved_at=?, "
                 "reviewed_by=? WHERE id=?", (now, actor, rid))
    return True


def cancel_identity_change(conn, rid: str, *, reason: str = "user_cancelled") -> bool:
    cur = conn.execute(
        "UPDATE identity_change_requests SET status='cancelled', cancelled_at=?, reason=? "
        "WHERE id=? AND status IN ('cooling','pending_review')",
        (int(time.time()), reason, rid))
    return (cur.rowcount or 0) == 1


# --------------------------------------------------------------------------- #
# WebAuthn 一次性挑战
# --------------------------------------------------------------------------- #
def create_challenge(conn, challenge: str, *, user_id: str | None, purpose: str,
                     action: str | None = None, ttl: int = 300) -> None:
    from .crypto import hash_token as _h

    now = int(time.time())
    conn.execute(
        "INSERT INTO webauthn_challenges(challenge_hash,user_id,purpose,action,expires_at,created_at) "
        "VALUES (?,?,?,?,?,?)",
        (_h(challenge), user_id, purpose, action, now + ttl, now))


def consume_challenge(conn, challenge: str, *, purpose: str) -> dict | None:
    """原子消费：并发/重放下只有一次能成功。返回被消费的挑战记录。"""
    from .crypto import hash_token as _h

    ch = _h(challenge)
    now = int(time.time())
    row = conn.execute("SELECT * FROM webauthn_challenges WHERE challenge_hash=?",
                       (ch,)).fetchone()
    if row is None or row["purpose"] != purpose:
        return None
    if row["expires_at"] <= now:
        return None
    cur = conn.execute(
        "UPDATE webauthn_challenges SET consumed_at=? "
        "WHERE challenge_hash=? AND consumed_at IS NULL", (now, ch))
    if (cur.rowcount or 0) != 1:
        return None
    return dict(row)


def consume_ctx(conn, jti: str | None, *, purpose: str, user_id: str | None = None) -> bool:
    """消费一个授权信封（一次性）。返回 True 表示本次可用。

    没有 jti 的信封（旧版本签发）直接放行：升级不能把正在登录的人卡死在半路。
    但新签发的信封一律带 jti，因此「重放」只会成功一次。
    """
    if not jti:
        return True
    now = int(time.time())
    cur = conn.execute(
        "INSERT INTO used_ctx(jti,purpose,user_id,used_at) VALUES (?,?,?,?) "
        "ON CONFLICT(jti) DO NOTHING", (jti[:64], purpose, user_id, now))
    if (cur.rowcount or 0) == 1:
        return True
    # 已存在：无论用途是否相同都按重放处理。同一 jti 被挪到别的用途本身
    # 就是异常信号，没有「宽容一点放过去」的理由。
    return False
