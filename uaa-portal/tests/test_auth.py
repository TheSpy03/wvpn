"""登录与会话安全测试。"""
from __future__ import annotations

import pytest

from .conftest import PASSWORD, csrf_of, login


def test_login_success_and_cookie_flags(client):
    resp = login(client)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/account"
    cookie_header = resp.headers.get("set-cookie", "")
    assert "HttpOnly" in cookie_header
    assert "SameSite=lax" in cookie_header
    assert client.get("/account").status_code == 200


def test_session_id_rotates_on_each_login(client):
    login(client)
    first = client.cookies.get("uaa_sid")
    login(client)
    second = client.cookies.get("uaa_sid")
    assert first and second and first != second


def test_unknown_user_indistinguishable_from_bad_password(client):
    r1 = login(client, username="nobody", password="whatever-long-enough")
    r2 = login(client, username="alice", password="wrong-password-here")
    assert r1.status_code == r2.status_code == 401
    body1 = r1.text
    body2 = r2.text
    assert "账号或密码不正确" in body1 and "账号或密码不正确" in body2
    # 页面除 csrf token 外不应有可区分信息
    assert "不存在" not in body1 and "锁定" not in body1


def test_csrf_required_for_login(client):
    resp = client.post("/login", data={"username": "alice", "password": PASSWORD},
                       follow_redirects=False)
    assert resp.status_code == 403
    assert "验证" in resp.text or "过期" in resp.text


def test_cross_origin_login_rejected(client):
    token = csrf_of(client)
    resp = client.post("/login", data={"username": "alice", "password": PASSWORD,
                                       "csrf_token": token},
                       headers={"origin": "https://evil.example.com"},
                       follow_redirects=False)
    assert resp.status_code == 403


def test_brute_force_triggers_rate_limit(client):
    seen_429 = False
    for _ in range(12):
        resp = login(client, username="alice", password="wrong-password-xyz")
        if resp.status_code == 429:
            seen_429 = True
            break
    assert seen_429, "连续失败应触发限速"


def test_session_revoked_when_user_agent_changes(client):
    login(client)
    assert client.get("/account").status_code == 200
    resp = client.get("/account", headers={"user-agent": "another-browser/1.0"},
                      follow_redirects=False)
    assert resp.status_code in (302, 401)


def test_logout_clears_session(client):
    login(client)
    token = csrf_of(client)
    resp = client.post("/logout", data={"csrf_token": token}, follow_redirects=False)
    assert resp.status_code == 303
    assert client.get("/account", follow_redirects=False).status_code in (302, 401)


def test_account_requires_login(client):
    resp = client.get("/account", follow_redirects=False)
    assert resp.status_code in (302, 401)
    if resp.status_code == 302:
        assert "/login" in resp.headers["location"]


def test_security_headers_present(client):
    resp = client.get("/login")
    assert resp.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert resp.headers["x-content-type-options"] == "nosniff"


def test_oversized_body_rejected(client):
    big = "a" * (70 * 1024)
    resp = client.post("/login", content=big,
                       headers={"content-type": "application/x-www-form-urlencoded"})
    assert resp.status_code == 413
