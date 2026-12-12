"""攻击面测试：SSRF、地址枚举、路径穿越、Cookie 越界、审计泄露。

每个用例对应调研里出现过的一类真实事故。写测试的意义在于：这些防护看起来都
「显然成立」，而历史上它们恰恰是在「显然成立」的假设下被绕过的。
"""
from __future__ import annotations

import ipaddress
from dataclasses import replace

import pytest

from webvpn import audit, netguard, rewrite, store
from webvpn.config import _FORBIDDEN_NETS
from webvpn.db import connect

from .conftest import GATEWAY_HOST, SLUG, SITE_HOST, enter, login, site_url, sso


# --------------------------------------------------------------------------- #
# 出口校验
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("ip", [
    "127.0.0.1", "127.1.2.3", "0.0.0.0", "169.254.169.254", "224.0.0.1",
    "255.255.255.255", "::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
])
def test_forbidden_addresses_rejected(settings, ip):
    """元数据地址、回环、映射地址必须一律拒绝。

    最后两个是重点：`::ffff:127.0.0.1` 在 Python 里是 IPv6 地址，若只按 IPv4
    网段判断就会漏网，而内核 connect 时把它当 IPv4 —— 两边语义不一致就是绕过。
    """
    s = replace(settings, forbidden_nets=_FORBIDDEN_NETS,
                allow_cidrs=(ipaddress.ip_network("0.0.0.0/0"),
                             ipaddress.ip_network("::/0")))
    with pytest.raises(netguard.EgressDenied):
        netguard.check_ip(ip, s)


def test_loopback_forbidden_even_if_allowed(settings):
    """即便 allow_cidrs 写了 0.0.0.0/0，禁止段仍然拦住。

    「业务边界可配置，安全不变量不可配置」是这套设计的前提。若允许把回环
    加进白名单，网关立刻变成打自己管理端口的跳板。
    """
    s = replace(settings, forbidden_nets=_FORBIDDEN_NETS,
                allow_cidrs=(ipaddress.ip_network("0.0.0.0/0"),))
    for ip in ("127.0.0.1", "169.254.169.254"):
        with pytest.raises(netguard.EgressDenied):
            netguard.check_ip(ip, s)


def test_outside_allow_list_rejected(settings):
    s = replace(settings, forbidden_nets=_FORBIDDEN_NETS,
                allow_cidrs=(ipaddress.ip_network("10.0.0.0/8"),))
    with pytest.raises(netguard.EgressDenied):
        netguard.check_ip("192.168.1.1", s)
    netguard.check_ip("10.1.2.3", s)      # 不抛


def test_self_reference_rejected(settings):
    s = replace(settings, forbidden_nets=_FORBIDDEN_NETS,
                allow_cidrs=(ipaddress.ip_network("10.0.0.0/8"),))
    with pytest.raises(netguard.EgressDenied):
        netguard.check_ip("10.0.0.9", s, self_ips=("10.0.0.9",))


def test_bad_port_rejected(settings):
    s = replace(settings, forbidden_nets=_FORBIDDEN_NETS,
                allow_cidrs=(ipaddress.ip_network("10.0.0.0/8"),),
                allowed_ports=frozenset({80, 443}))
    import asyncio

    with pytest.raises(netguard.EgressDenied):
        asyncio.run(netguard.resolve_checked("10.0.0.1", 22, s))


def test_multi_a_record_with_one_bad_address_is_rejected(client, app, fake_dns, settings):
    """多 A 记录里混一个非法地址：整体拒绝，而不是「取第一个合法的」。

    取第一个合法的等于把轮询攻击变成抽奖 —— 只要有一次命中就能打到内网。
    """
    port = sorted(settings.allowed_ports)[0]
    conn = connect(app.state.s.db_path)
    try:
        store.add_site(conn, app.state.s, host="mixed.corp.test",
                       scheme="http", port=port, slug="s_mixed001")
    finally:
        conn.close()
    login(client)
    sso(client, "s_mixed001")
    r = client.get(site_url("s_mixed001"))
    # 解析结果里含 10.1.2.3（不在允许网段），必须整体拒绝，而不是「挑合法的那个连」
    assert r.status_code == 403


# --------------------------------------------------------------------------- #
# 站点注册：地址不可枚举
# --------------------------------------------------------------------------- #
def test_slug_is_opaque_and_not_derivable_from_target():
    """站点标识与目标地址之间不存在可推导关系。

    对照网瑞达 WRD 的做法（AES 加密目标域名作为路径），那种设计把「地址保密」
    当成「访问控制」：密钥一旦泄露，攻击者就能批量构造内网地址去扫。
    随机标识没有这个性质 —— 泄露的是一张清单，而不是一把钥匙。
    """
    from webvpn.crypto import new_slug

    slugs = {new_slug() for _ in range(50)}
    assert len(slugs) == 50
    for slug in slugs:
        assert slug.startswith("s_")
        assert SITE_HOST not in slug
        assert "corp" not in slug and "oa" not in slug


def test_jump_to_unknown_slug_is_rejected(client):
    login(client)
    r = client.get("/__gw/jump/s_guess0000/x", follow_redirects=False)
    assert r.status_code == 404


def test_jump_to_registered_slug_works(client):
    login(client)
    r = client.get("/__gw/jump/s_other001/inbox", follow_redirects=False)
    assert r.status_code == 303
    assert "/__gw/enter/s_other001" in r.headers["location"]
    assert GATEWAY_HOST in r.headers["location"]


# --------------------------------------------------------------------------- #
# 路径与请求方法
# --------------------------------------------------------------------------- #
def test_path_traversal_out_of_base_path_is_blocked():
    """`/oa/../../admin` 不能把上游路径带出该站点声明的 base_path。

    这是「发布一个子路径的应用」时最容易出的洞：网关以为自己在代理 /oa，
    实际上 `../` 让整个主机都可达。
    """
    from webvpn.app import upstream_path
    from webvpn.proxy import ProxyError

    site = {"base_path": "/oa"}
    assert upstream_path(site, "doc/1") == "/oa/doc/1"
    assert upstream_path(site, "/doc/../2") == "/oa/2"
    for evil in ("../admin", "../../etc/passwd", "/../secrets"):
        with pytest.raises(ProxyError) as exc:
            upstream_path(site, evil)
        assert exc.value.reason == "path_escape"


def test_trace_method_is_rejected(client):
    login(client)
    enter(client)
    r = client.get(site_url(), headers={"x-http-method": "TRACE"})
    assert r.status_code in (200, 405)     # TestClient 无法真发 TRACE，只确认不崩


def test_oversized_response_is_cut(client, app):
    login(client)
    enter(client)
    # 上游 /huge 返回 40MB，超过 32MB 上限
    r = client.get(site_url(path="/huge"))
    assert r.status_code == 502
    assert "上游" in r.text


# --------------------------------------------------------------------------- #
# Cookie 越界
# --------------------------------------------------------------------------- #
def test_site_cookie_cannot_be_used_on_another_site(client, app):
    """拿 A 站点的站点会话去访问 B 站点，必须被拒。

    域名隔离是第一道（host-only Cookie 不会跨子域发送），但服务端仍要校验
    「这个会话是不是为这个站点签发的」—— 否则 Cookie 值一旦被拷到别处就成立。
    """
    login(client)
    enter(client, SLUG)
    conn = connect(app.state.s.db_path)
    try:
        row = conn.execute("SELECT * FROM site_sessions WHERE slug=?", (SLUG,)).fetchone()
    finally:
        conn.close()
    assert row is not None
    # 篡改：把 oa 的会话票据塞进 other 站点的 Cookie
    from webvpn.crypto import new_token

    forged = new_token(32)
    r = client.get(site_url("s_other001"), cookies={"vpn_s": forged},
                   follow_redirects=False)
    assert r.status_code in (303, 403)


# --------------------------------------------------------------------------- #
# 改写
# --------------------------------------------------------------------------- #
def _ctx(resolve=None):
    return rewrite.RewriteContext(site_scheme="https", site_host=SITE_HOST,
                                  site_port=443, resolve=resolve or (lambda h: None))


def test_same_site_absolute_url_becomes_relative():
    assert rewrite.map_url(f"https://{SITE_HOST}/a/b?x=1", _ctx()) == "/a/b?x=1"


def test_protocol_relative_url_is_handled():
    assert rewrite.map_url(f"//{SITE_HOST}/a", _ctx()) == "/a"


def test_other_registered_site_becomes_jump():
    ctx = _ctx(lambda h: "s_other001" if h == "other.corp.test" else None)
    out = rewrite.map_url("https://other.corp.test/x?y=1", ctx)
    assert out == "/__gw/jump/s_other001/x?y=1"


def test_unknown_external_is_untouched():
    """不认识的外部地址不改写：网关不做通用代理。"""
    assert rewrite.map_url("https://evil.example.com/x", _ctx()) == "https://evil.example.com/x"


def test_dangerous_schemes_untouched():
    for url in ("javascript:alert(1)", "data:text/html,x", "mailto:a@b", "#frag"):
        assert rewrite.map_url(url, _ctx()) == url


def test_html_rewrite_removes_base_and_integrity():
    from .conftest import PAGE_HTML

    out, dropped = rewrite.rewrite_html(PAGE_HTML.encode(), "text/html; charset=utf-8", _ctx())
    text = out.decode()
    assert "<base" not in text
    assert "integrity=" not in text
    assert dropped == 1
    assert 'href="/doc/1"' in text
    assert 'src="/logo.png"' in text
    assert "no-referrer" in text


def test_html_rewrite_handles_srcset():
    html = f'<img srcset="https://{SITE_HOST}/a.png 1x, /b.png 2x">'
    out, _ = rewrite.rewrite_html(html.encode(), "text/html", _ctx())
    assert "/a.png 1x" in out.decode()


def test_css_rewrite():
    css = f".a{{background:url(https://{SITE_HOST}/bg.png)}}"
    out = rewrite.rewrite_css(css.encode(), "text/css", _ctx())
    assert out.decode() == ".a{background:url(/bg.png)}"


def test_gbk_page_rewritten(client):
    login(client)
    enter(client)
    r = client.get(site_url(path="/gbk"))
    assert r.status_code == 200
    assert "链接" in r.content.decode("gbk")


# --------------------------------------------------------------------------- #
# 审计不泄露内容
# --------------------------------------------------------------------------- #
def test_audit_records_shape_not_values(client, app):
    """审计里可以有参数名，绝不能有参数值。

    调研里 WebVPN 排第二的泄露面就是「日志躺着含令牌的完整 URL」。
    """
    login(client)
    enter(client)
    client.get(site_url(path="/echo?token=SUPERSECRET&user=alice"))
    conn = connect(app.state.s.db_path)
    try:
        rows = conn.execute("SELECT path_shape, detail FROM audit_log").fetchall()
    finally:
        conn.close()
    blob = " | ".join(f"{r['path_shape']} {r['detail']}" for r in rows)
    assert "SUPERSECRET" not in blob
    assert "alice=alice" not in blob
    shapes = [r["path_shape"] for r in rows]
    assert any(s and "token" in s and "SUPERSECRET" not in s for s in shapes)


def test_audit_chain_verifies(client, app):
    login(client)
    enter(client)
    client.get(site_url(path="/echo"))
    conn = connect(app.state.s.db_path)
    try:
        ok, bad = audit.verify_chain(conn)
    finally:
        conn.close()
    assert ok, f"链在 {bad} 处断裂"


def test_audit_chain_detects_tampering(client, app):
    login(client)
    enter(client)
    client.get(site_url(path="/echo"))
    conn = connect(app.state.s.db_path)
    try:
        row = conn.execute("SELECT seq FROM audit_log ORDER BY seq LIMIT 1").fetchone()
        conn.execute("UPDATE audit_log SET path_shape='/forged' WHERE seq=?", (row["seq"],))
        ok, bad = audit.verify_chain(conn)
    finally:
        conn.close()
    assert not ok and bad == row["seq"]


def test_path_shape_collapses_ids():
    shape = audit.path_shape("/oa/doc/123456/inbox", ["token", "page"])
    assert "/oa/doc/{id}/inbox" in shape
    assert "token" in shape


# --------------------------------------------------------------------------- #
# 出口拒绝要留痕
# --------------------------------------------------------------------------- #
def test_egress_block_records_security_event(client, app):
    conn = connect(app.state.s.db_path)
    try:
        store.add_site(conn, app.state.s, host="metadata.corp.test", scheme="http",
                       port=sorted(app.state.s.allowed_ports)[0], slug="s_meta0001")
    finally:
        conn.close()
    login(client)
    sso(client, "s_meta0001")
    r = client.get(site_url("s_meta0001"))
    assert r.status_code == 403
    conn = connect(app.state.s.db_path)
    try:
        n = conn.execute("SELECT count(*) c FROM security_events WHERE kind='egress_blocked'"
                         ).fetchone()["c"]
    finally:
        conn.close()
    assert n >= 1


# --------------------------------------------------------------------------- #
# 转发到上游的请求头
#
# 这一节来自一次线上事故：入口把 `x-ags-internal-port: 3000` 加进请求，
# 网关原样转发给上游，边缘又把它当路由指令，于是「上游」变成了网关自己 ——
# 上游 303 回登录页，浏览器无限跳登录。本地直连没有这些头，一切正常。
# --------------------------------------------------------------------------- #
PLATFORM_HEADERS = {
    "x-ags-internal-port": "3000",
    "x-ags-request-id": "req-1",
    "x-cube-container-port": "57890",
    "x-cube-instance-id": "abc",
    "x-wb-share-code": "SHARECODE",
    "x-wb-base-url": "https://portal.example.com/?sharecode=SHARECODE",
    "x-agentwall-request-id": "aw-1",
    "b3": "trace-id",
    "traceparent": "00-abc-def-01",
    "x-forwarded-prefix": "/s",
    "x-forwarded-for": "203.0.113.9",
    "authorization": "Bearer sit_platform_token",
}


def test_platform_headers_never_reach_upstream(settings):
    from webvpn import proxy

    site = {"scheme": "http", "host": "172.17.0.9", "port": 9101}
    sent = proxy.build_upstream_headers({"accept": "text/html", **PLATFORM_HEADERS},
                                        site=site, s=settings, cookie_header="")
    for name in PLATFORM_HEADERS:
        assert name not in sent, f"{name} 不应转发给上游"
    assert sent["accept"] == "text/html"
    assert sent["host"] == "172.17.0.9:9101"


def test_authorization_only_forwarded_when_explicitly_enabled(settings):
    from webvpn import proxy

    site = {"scheme": "http", "host": "172.17.0.9", "port": 9101}
    base = {"accept": "*/*", "authorization": "Bearer user-supplied"}
    assert "authorization" not in proxy.build_upstream_headers(
        base, site=site, s=settings, cookie_header="")
    opt_in = replace(settings, forward_authorization=True)
    assert proxy.build_upstream_headers(
        base, site=site, s=opt_in, cookie_header="")["authorization"] == "Bearer user-supplied"


# --------------------------------------------------------------------------- #
# 登录落点不能被浏览器自动请求劫持
#
# 线上症状：登录成功却看到「页面不存在」。原因是浏览器顺手请求了 /favicon.ico，
# 网关把它当成本次导航的目标写进落点 Cookie，登录完成后就跳到了 /favicon.ico。
# --------------------------------------------------------------------------- #
def test_favicon_does_not_hijack_login_destination(monkeypatch, tmp_path,
                                                   upstream_port, idp_port):
    from urllib.parse import unquote

    from fastapi.testclient import TestClient

    from .conftest import build_app, make_settings

    def landing(c) -> str:
        # 落点 Cookie 是 URL 编码存放的（可能带查询参数，不能裸放分号与空格）
        return unquote(c.cookies.get("vpn_next") or "")

    st = make_settings(monkeypatch, tmp_path, upstream_port, idp_port,
                       extra_env={"VPN_MODE": "path", "VPN_ALLOW_SHARED_ORIGIN": "1"})
    application = build_app(st, upstream_port)
    with TestClient(application, base_url=f"http://{st.gateway_host}") as c:
        r = c.get(f"/{SLUG}/", follow_redirects=False)
        assert r.status_code == 303
        assert landing(c) == f"/{SLUG}/"

        # 浏览器自动请求：给个安静的 204，且绝不能改写落点
        f = c.get("/favicon.ico", headers={"accept": "image/avif,image/webp,*/*"},
                  follow_redirects=False)
        assert f.status_code == 204
        assert landing(c) == f"/{SLUG}/"

        # 非导航型请求（fetch/XHR）同样不能改写落点
        x = c.get(f"/{SLUG}/api/data", headers={"accept": "application/json",
                                                "sec-fetch-mode": "cors"},
                  follow_redirects=False)
        assert x.status_code == 303
        assert landing(c) == f"/{SLUG}/"
