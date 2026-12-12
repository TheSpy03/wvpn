"""自查阶段补充的攻击场景测试：这些用例在首轮实现中会失败，修复后转绿。"""
from __future__ import annotations

import time

import pytest

from uaa import ratelimit, session as sess_mod, store, totp as totp_mod
from .conftest import PASSWORD, csrf_of, current_conn, login


def issue_tokens_for(client, app, user_name="alice"):
    """跑一遍授权码流程，拿到 access/refresh token。"""
    import base64
    import hashlib
    import secrets
    from urllib.parse import parse_qs, urlparse

    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    url = ("/authorize?client_id=portal-app&redirect_uri=http://localhost:8000/callback"
           f"&response_type=code&scope=openid%20offline_access&state=s"
           f"&code_challenge={challenge}&code_challenge_method=S256")
    resp = client.get(url, follow_redirects=False)
    if resp.status_code == 200 and "授权确认" in resp.text:
        # offline_access 属敏感 scope，需显式同意
        import re

        ctx = re.search(r'name="ctx" value="([^"]+)"', resp.text).group(1)
        token = csrf_of(client)
        resp = client.post("/authorize/decision",
                           data={"csrf_token": token, "ctx": ctx, "decision": "allow"},
                           follow_redirects=False)
    location = resp.headers["location"]
    if "code=" not in location:
        # 尚未登录：先登录，登录后会回到授权端点
        req = parse_qs(urlparse(location).query)["req"][0]
        token = csrf_of(client)
        resp = client.post("/login", data={"username": user_name, "password": PASSWORD,
                                           "csrf_token": token, "req": req},
                           follow_redirects=False)
        resp = client.get(resp.headers["location"], follow_redirects=False)
        location = resp.headers["location"]
    code = parse_qs(urlparse(location).query)["code"][0]
    body = client.post("/token", data={
        "grant_type": "authorization_code", "client_id": "portal-app", "code": code,
        "code_verifier": verifier,
        "redirect_uri": "http://localhost:8000/callback"}).json()
    return body


def test_access_token_void_after_session_revoked(client, app):
    """用户被强制下线后，已签发的 access token 必须立即失效，而不是等它自然过期。"""
    assert login(client).status_code == 303
    body = issue_tokens_for(client, app)
    access = body["access_token"]
    assert client.get("/userinfo", headers={"authorization": f"Bearer {access}"}).status_code == 200

    conn = current_conn(app)
    try:
        user = store.get_user_by_username(conn, "alice")
        sess_mod.revoke_all(conn, user["id"], "admin_revoke")
    finally:
        conn.close()

    resp = client.get("/userinfo", headers={"authorization": f"Bearer {access}"})
    assert resp.status_code == 401


def test_refresh_token_void_after_session_revoked(client, app):
    assert login(client).status_code == 303
    body = issue_tokens_for(client, app)
    refresh = body["refresh_token"]
    assert refresh

    conn = current_conn(app)
    try:
        user = store.get_user_by_username(conn, "alice")
        sess_mod.revoke_all(conn, user["id"], "admin_revoke")
    finally:
        conn.close()

    resp = client.post("/token", data={"grant_type": "refresh_token",
                                       "client_id": "portal-app",
                                       "refresh_token": refresh})
    assert resp.status_code == 400


def test_revoking_session_kills_its_tokens(client, app):
    assert login(client).status_code == 303
    body = issue_tokens_for(client, app)
    access = body["access_token"]

    conn = current_conn(app)
    try:
        sid = conn.execute("SELECT id FROM sessions WHERE revoked_at IS NULL").fetchone()["id"]
    finally:
        conn.close()

    token = csrf_of(client)
    client.post("/account/sessions/revoke", data={"csrf_token": token, "session_id": sid},
                follow_redirects=False)
    assert client.get("/userinfo", headers={"authorization": f"Bearer {access}"}).status_code == 401


def test_userinfo_no_store(client):
    assert login(client).status_code == 303
    body = issue_tokens_for(client, app=client.app)
    resp = client.get("/userinfo", headers={"authorization": f"Bearer {body['access_token']}"})
    assert resp.headers.get("cache-control") == "no-store"


def test_totp_step_cannot_be_reused_concurrently(client, app):
    """并发提交同一时间步的验证码：只能有一次成功。"""
    conn = current_conn(app)
    try:
        user = store.get_user_by_username(conn, "alice")
        secret = totp_mod.generate_secret()
        store.save_totp(conn, app.state.s, user["id"], secret)
        step = totp_mod.current_step()
        assert store.mark_totp_step(conn, user["id"], step) is True
        assert store.mark_totp_step(conn, user["id"], step) is False
    finally:
        conn.close()


def test_rate_limit_can_be_cleared_for_maintenance(app):
    conn = current_conn(app)
    try:
        for _ in range(3):
            ratelimit.hit(conn, "ip_login", "1.2.3.4")
        ratelimit.reset(conn, "ip_login", "1.2.3.4")
        assert ratelimit.peek(conn, "ip_login", "1.2.3.4") == 0
    finally:
        conn.close()


def test_redirect_uri_https_enforced_in_prod(monkeypatch):
    """生产环境不允许 http 回调（回环地址也不行，除非显式放开）。"""
    from uaa import policy

    client = {"client_id": "x", "redirect_uris": '["http://sso.example.edu.cn/cb"]',
              "post_logout_uris": "[]", "status": "active", "type": "public",
              "allowed_scopes": "openid", "require_pkce": 1, "aal_min": 1}
    with pytest.raises(Exception):
        policy.validate_redirect_uri(client, "http://sso.example.edu.cn/cb", allow_insecure=False)


def test_cleanup_purges_expired_rows(client, app):
    from uaa.maintenance import purge_expired

    conn = current_conn(app)
    try:
        user = store.get_user_by_username(conn, "alice")
        conn.execute("INSERT INTO auth_codes(code_hash,client_id,user_id,session_id,redirect_uri,"
                     "scope,code_challenge,code_challenge_method,aal,amr,auth_time,issued_at,"
                     "expires_at) VALUES ('deadbeef','portal-app',?,'s','http://x','openid',"
                     "'c','S256',1,'pwd',0,0,?)", (user["id"], int(time.time()) - 10))
        stats = purge_expired(conn, older_than_days=0)
        assert stats["auth_codes"] >= 1
        assert conn.execute("SELECT COUNT(*) c FROM auth_codes WHERE code_hash='deadbeef'"
                            ).fetchone()["c"] == 0
    finally:
        conn.close()
