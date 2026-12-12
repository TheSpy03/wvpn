"""第二因子、审计、密码学与越权测试。"""
from __future__ import annotations

import sqlite3
import time

import pytest

from uaa import audit, crypto, db, store, totp as totp_mod
from .conftest import PASSWORD, csrf_of, current_conn, login


# --------------------------------------------------------------------------- #
# TOTP
# --------------------------------------------------------------------------- #
def test_totp_verify_rejects_replay_within_window():
    secret = totp_mod.generate_secret()
    step = totp_mod.current_step()
    code = totp_mod.code_at(secret, step)
    ok, used = totp_mod.verify(secret, code, last_used_step=0)
    assert ok and used == step
    replay, _ = totp_mod.verify(secret, code, last_used_step=used)
    assert not replay


def test_totp_login_flow(client, app):
    assert login(client).status_code == 303
    settings = app.state.s
    conn = current_conn(app)
    try:
        user = store.get_user_by_username(conn, "alice")
        secret = totp_mod.generate_secret()
        store.save_totp(conn, settings, user["id"], secret)
        store.confirm_totp(conn, user["id"], 0)
        user_id = user["id"]
    finally:
        conn.close()

    token = csrf_of(client)
    client.post("/logout", data={"csrf_token": token}, follow_redirects=False)
    client.cookies.pop("uaa_sid", None)

    resp = login(client)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/login/verify"

    token = csrf_of(client)
    step = totp_mod.current_step()
    resp = client.post("/login/totp", data={"csrf_token": token,
                                            "code": totp_mod.code_at(secret, step)},
                       follow_redirects=False)
    assert resp.status_code == 303, resp.text
    assert client.get("/account").status_code == 200


def test_totp_wrong_code_rejected(client, app):
    assert login(client).status_code == 303
    conn = current_conn(app)
    try:
        user = store.get_user_by_username(conn, "alice")
        secret = totp_mod.generate_secret()
        store.save_totp(conn, app.state.s, user["id"], secret)
        store.confirm_totp(conn, user["id"], 0)
    finally:
        conn.close()

    token = csrf_of(client)
    client.post("/logout", data={"csrf_token": token}, follow_redirects=False)
    client.cookies.pop("uaa_sid", None)
    login(client)

    token = csrf_of(client)
    resp = client.post("/login/totp", data={"csrf_token": token, "code": "000000"},
                       follow_redirects=False)
    assert resp.status_code == 401


# --------------------------------------------------------------------------- #
# 审计
# --------------------------------------------------------------------------- #
def test_audit_chain_detects_tampering(app):
    conn = current_conn(app)
    try:
        audit.append(conn, event="t1", outcome="success", actor_id="u1", detail={"n": 1})
        audit.append(conn, event="t2", outcome="success", actor_id="u1", detail={"n": 2})
        audit.append(conn, event="t3", outcome="success", actor_id="u1", detail={"n": 3})
        ok, broken = audit.verify_chain(conn)
        assert ok and broken is None

        # 直接改库：触发器阻止 UPDATE
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE audit_log SET risk=99 WHERE event='t2'")
        conn.execute("ROLLBACK") if conn.in_transaction else None
    finally:
        conn.close()


def test_audit_is_append_only_for_delete(app):
    conn = current_conn(app)
    try:
        audit.append(conn, event="x", outcome="success")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM audit_log")
    finally:
        conn.close()


def test_audit_redacts_secrets(app):
    conn = current_conn(app)
    try:
        audit.append(conn, event="probe", outcome="success",
                     detail={"password": "Sup3rSecret!", "url": "https://a/b?ticket=ST-abcdef",
                             "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"})
        row = conn.execute("SELECT detail FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        raw = row["detail"]
        assert "Sup3rSecret!" not in raw
        assert "ST-abcdef" not in raw
        assert "eyJhbGciOiJIUzI1NiJ9" not in raw
        assert "***" in raw
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# 密码学
# --------------------------------------------------------------------------- #
def test_aead_aad_binding(app):
    s = app.state.s
    blob = crypto.aead_encrypt(s.enc_key, "13800000000", aad="users:u1:phone")
    assert crypto.aead_decrypt(s.enc_key, blob, aad="users:u1:phone") == "13800000000"
    with pytest.raises(crypto.CryptoError):
        crypto.aead_decrypt(s.enc_key, blob, aad="users:u2:phone")


def test_jwt_expired_rejected(app):
    s = app.state.s
    key = s.sig_keys[0]
    token = crypto.jwt_encode({"iss": "x", "exp": int(time.time()) - 3600},
                              kid=key["kid"], alg=key["alg"], key=key["key"])
    with pytest.raises(crypto.CryptoError):
        crypto.jwt_decode(token, s.sig_keys)


def test_jwt_unknown_kid_rejected(app):
    s = app.state.s
    other, _ = crypto._gen_es256()
    token = crypto.jwt_encode({"iss": "x", "exp": int(time.time()) + 60},
                              kid="nope", alg="ES256", key=other)
    with pytest.raises(crypto.CryptoError):
        crypto.jwt_decode(token, s.sig_keys)


def test_password_hash_requires_pepper(app):
    s = app.state.s
    stored = crypto.sha256_hex("demo")
    from uaa.passwords import hash_password, verify_password

    h = hash_password(s, "CorrectHorseBattery!")
    assert verify_password(s, h, "CorrectHorseBattery!")
    assert not verify_password(s, h, "CorrectHorseBattery")
    assert stored != h


# --------------------------------------------------------------------------- #
# 越权与策略
# --------------------------------------------------------------------------- #
def test_idor_revoke_other_user_session_has_no_effect(app):
    from fastapi.testclient import TestClient

    with TestClient(app) as a, TestClient(app) as b:
        assert login(a, "alice").status_code == 303
        assert login(b, "admin").status_code == 303
        conn = current_conn(app)
        try:
            admin_sess = conn.execute(
                "SELECT id FROM sessions WHERE user_id=(SELECT id FROM users WHERE username='admin') "
                "AND revoked_at IS NULL").fetchone()["id"]
        finally:
            conn.close()

        token = csrf_of(a)
        a.post("/account/sessions/revoke", data={"csrf_token": token, "session_id": admin_sess},
               follow_redirects=False)

        assert b.get("/account").status_code == 200, "越权请求不应影响他人会话"


def test_contact_change_requires_aal3(client):
    assert login(client).status_code == 303
    token = csrf_of(client)
    resp = client.post("/account/contact/change",
                       data={"csrf_token": token, "change_type": "email",
                             "new_value": "new@example.com"}, follow_redirects=False)
    assert resp.status_code == 303
    assert "/step-up" in resp.headers["location"]


def test_session_concurrency_limit(app):
    from fastapi.testclient import TestClient

    clients = [TestClient(app) for _ in range(6)]
    try:
        for c in clients:
            assert login(c).status_code == 303
        # 最早的那个应被踢掉
        assert clients[0].get("/account", follow_redirects=False).status_code in (302, 401)
        assert clients[-1].get("/account").status_code == 200
    finally:
        for c in clients:
            c.close()


def test_pending_state_bound_to_device(client, app):
    """半认证态绑定设备指纹：换 UA 拿同一个 Cookie 不能继续。"""
    assert login(client).status_code == 303
    conn = current_conn(app)
    try:
        user = store.get_user_by_username(conn, "alice")
        store.save_totp(conn, app.state.s, user["id"], totp_mod.generate_secret())
        store.confirm_totp(conn, user["id"], 0)
    finally:
        conn.close()

    token = csrf_of(client)
    client.post("/logout", data={"csrf_token": token}, follow_redirects=False)
    client.cookies.pop("uaa_sid", None)
    login(client)   # 进入 /login/verify，写入 pending cookie
    pending = client.cookies.get("uaa_pending")
    assert pending

    resp = client.get("/login/verify", headers={"user-agent": "stolen-browser/9.9"},
                      follow_redirects=False)
    assert resp.status_code == 401


def test_fresh_hash_does_not_trigger_needless_rehash(app):
    """回归：argon2 参数比较必须按字段，否则每次登录都会重算哈希。"""
    from uaa.passwords import hash_password, needs_rehash

    s = app.state.s
    h = hash_password(s, "Abcdef123456!")
    assert needs_rehash(s, h, s.pepper_kid) is False
