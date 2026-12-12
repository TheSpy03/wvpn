"""第三轮修复的回归用例（网关侧）。

每一条都对应 SELF_REVIEW 里「剩余问题」的一条，或以「上一轮只测到单请求」为由
补上的攻击面：并发隔离、身份头伪造、大响应、外部跳转、slug 复用。
"""
from __future__ import annotations

import base64
import threading
import time

import pytest
from fastapi.testclient import TestClient

from webvpn import ratelimit, store
from webvpn.crypto import hmac_hex

from .conftest import SLUG, build_app, enter, login, make_settings, site_url


# --------------------------------------------------------------------------- #
# R6. 身份头：客户端不能自称身份，网关能用 HMAC 证明身份
# --------------------------------------------------------------------------- #
def test_client_identity_headers_are_stripped(app, client):
    login(client)
    enter(client, SLUG)
    got = client.get(site_url(SLUG, "/echo"),
                     headers={"x-webvpn-user": "admin", "x-webvpn-aal": "9"})
    body = got.json()
    assert body["webvpn_user"] == "", "客户端带来的身份头必须被剥离"
    assert body["webvpn_sig"] == ""


def test_gateway_signs_identity_when_key_configured(monkeypatch, tmp_path,
                                                    upstream_port, idp_port):
    key = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
    s = make_settings(monkeypatch, tmp_path, upstream_port, idp_port,
                      extra_env={"VPN_IDENTITY_KEY": key})
    assert s.identity_key is not None
    app2 = build_app(s, upstream_port)
    with TestClient(app2, base_url="http://vpn.test") as c:
        login(c)
        enter(c, SLUG)
        body = c.get(site_url(SLUG, "/echo"),
                     headers={"x-webvpn-user": "admin"}).json()

    assert body["webvpn_user"] == "alice", "上游看到的身份必须来自网关，而不是客户端"
    ts = body["webvpn_ts"]
    expect = hmac_hex(s.identity_key, f"alice|alice|2|{SLUG}|{ts}")
    assert body["webvpn_sig"] == expect, "签名必须能被持有同一密钥的上游独立验证"
    assert abs(int(ts) - int(time.time())) < 60


def test_identity_headers_disabled_without_key(app, client):
    """没配密钥时不注入任何身份头：网关不该假装自己能证明身份。"""
    assert app.state.s.identity_key is None
    login(client)
    enter(client, SLUG)
    body = client.get(site_url(SLUG, "/echo")).json()
    assert "x-webvpn-user" not in body and body["webvpn_user"] == ""


# --------------------------------------------------------------------------- #
# R8. 大响应流式转发
# --------------------------------------------------------------------------- #
def test_binary_response_is_streamed(app, client):
    login(client)
    enter(client, SLUG)
    got = client.get(site_url(SLUG, "/logo.png"))
    assert got.status_code == 200
    assert got.content == b"\x89PNG\r\n\x1a\n"

    from webvpn import db
    conn = db.connect(app.state.s.db_path)
    try:
        reasons = [r["reason"] for r in conn.execute(
            "SELECT reason FROM audit_log WHERE action='http' AND slug=? ORDER BY seq",
            (SLUG,)).fetchall()]
    finally:
        conn.close()
    assert "streamed" in reasons, reasons


def test_oversized_response_is_refused_before_body(app, client):
    """已知长度超限时必须在响应头之前拒绝：否则用户拿到的是一个损坏的下载文件。"""
    login(client)
    enter(client, SLUG)
    got = client.get(site_url(SLUG, "/huge"))
    assert got.status_code == 502


# --------------------------------------------------------------------------- #
# R7. 外部跳转留痕（不代管）
# --------------------------------------------------------------------------- #
def test_external_redirect_is_not_proxied_but_logged(app, client):
    login(client)
    enter(client, SLUG)
    got = client.get(site_url(SLUG, "/redir-out"), follow_redirects=False)
    assert got.status_code == 302
    assert got.headers["location"] == "https://evil.example.com/steal", \
        "外部地址不能被套上网关前缀，否则网关成了通用代理"
    assert got.headers.get("x-webvpn-external-redirect") == "1"

    from webvpn import db
    conn = db.connect(app.state.s.db_path)
    try:
        row = conn.execute("SELECT detail FROM audit_log WHERE reason='external_redirect'"
                           " ORDER BY seq DESC LIMIT 1").fetchone()
    finally:
        conn.close()
    assert row is not None, "外部跳转必须留痕，否则钓鱼跳转在日志里看不见"
    assert "evil.example.com" in row["detail"]


# --------------------------------------------------------------------------- #
# R9. slug 退役不可复用
# --------------------------------------------------------------------------- #
def test_retired_slug_cannot_be_reused(app):
    from webvpn import db
    s = app.state.s
    conn = db.connect(s.db_path)
    try:
        assert store.disable_site(conn, "s_other001", reason="test") is True
        with pytest.raises(ValueError):
            store.add_site(conn, s, host="new.corp.test", scheme="http", port=80,
                           slug="s_other001")
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# R3. 出口限速
# --------------------------------------------------------------------------- #
def test_session_rate_limit_returns_429(app, client, monkeypatch):
    monkeypatch.setitem(ratelimit.POLICIES, "http_session", (2, 60, 60))
    login(client)
    enter(client, SLUG)
    codes = [client.get(site_url(SLUG, "/page2")).status_code for _ in range(4)]
    assert 429 in codes, codes


# --------------------------------------------------------------------------- #
# S1 加强版：并发下的会话 / Cookie 隔离
# --------------------------------------------------------------------------- #
def test_two_site_sessions_do_not_share_cookies(app, client):
    """两个独立会话访问同一个站点，各自的 Cookie 罐不能串。

    单测层面「串号」很难暴露：它依赖连接池复用与并发交错。这里用两个真实的
    站点会话（各自独立的 vpn_s）交替访问同一上游，并让上游把收到的 Cookie 回显，
    一旦共享 jar 或共享连接上下文，第二个会话就会看到第一个会话的 app_sid。
    """
    from webvpn import db

    login(client)
    enter(client, SLUG)
    client.get(site_url(SLUG, "/setcookie"))       # 会话 A 的罐子里有 app_sid

    s = app.state.s
    conn = db.connect(s.db_path)
    try:
        # 会话 B：模拟另一台设备上的同一个人/另一个账号（独立会话 + 独立站点会话）
        sid_b, sess_b = store.create_session(conn, s, user_id="bob", username="bob",
                                             display_name="李同学", aal=2, amr="pwd",
                                             ip_hash="", ua_hash="")
        # create_session 返回的是「Cookie 值」和「会话行」，站点会话要绑的是后者主键
        token_b = store.create_site_session(conn, s, session_id=sess_b["id"], slug=SLUG)
        # 会话 A 的站点会话 token（从库反查，避免依赖 TestClient 的 Cookie 罐）
        row_a = conn.execute("SELECT token_hash FROM site_sessions WHERE slug=? AND "
                             "revoked_at IS NULL ORDER BY created_at DESC LIMIT 1",
                             (SLUG,)).fetchone()
        assert row_a is not None
    finally:
        conn.close()

    cookie_a = client.cookies.get("vpn_s")
    assert cookie_a

    a_body = client.get(site_url(SLUG, "/echo"),
                        headers={"cookie": f"vpn_s={cookie_a}"}).json()
    b_body = client.get(site_url(SLUG, "/echo"),
                        headers={"cookie": f"vpn_s={token_b}"}).json()

    assert "SECRET-VALUE-123" in a_body["cookie"], "会话 A 应当带上自己的站点 Cookie"
    assert "SECRET-VALUE-123" not in b_body["cookie"], \
        "会话 B 看到了会话 A 的站点 Cookie —— 服务端 Cookie 罐串号了"

    # 并发交错：两个会话各打 15 次，任何一次串号都应被抓到
    errors: list[str] = []

    def hammer(cookie_value: str, tag: str):
        for _ in range(15):
            body = client.get(site_url(SLUG, "/echo"),
                              headers={"cookie": f"vpn_s={cookie_value}"}).json()
            leaked = "SECRET-VALUE-123" in body["cookie"]
            if (tag == "b") == leaked:
                errors.append(f"{tag}:{body['cookie'][:40]}")

    threads = [threading.Thread(target=hammer, args=(cookie_a, "a")),
               threading.Thread(target=hammer, args=(token_b, "b"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors[:5]


def test_site_cookie_does_not_open_other_sites(app, client):
    """站点会话是 host-only 的，换个站点子域必须重新走入口（不能横向移动）。"""
    login(client)
    enter(client, SLUG)
    got = client.get(site_url("s_other001", "/echo"), follow_redirects=False, headers={
        "cookie": f"vpn_s={client.cookies.get('vpn_s')}"})
    assert got.status_code == 303, got.status_code
    assert "/__gw/enter/s_other001" in got.headers["location"]
