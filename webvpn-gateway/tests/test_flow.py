"""主流程：登录、进入站点、代理、Cookie 罐、跨站跳转。"""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from .conftest import GATEWAY_HOST, SLUG, SITE_HOST, enter, login, site_url


def test_unauthenticated_redirects_to_idp(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303
    loc = r.headers["location"]
    assert "/cas/login" in loc
    q = parse_qs(urlsplit(loc).query)
    assert q["service"][0] == f"http://{GATEWAY_HOST}/__cas/callback"


def test_login_creates_session_and_shows_portal(client):
    login(client)
    page = client.get("/").text
    assert "WebVPN 门户" in page
    assert "办公系统" in page


def test_enter_site_then_proxy(client):
    login(client)
    enter(client)
    r = client.get(site_url())
    assert r.status_code == 200
    assert "OA" in r.text


def test_site_requires_its_own_session(client):
    """有网关会话但没有站点会话时，必须重新走一次入口票据，不能直接放行。"""
    login(client)
    r = client.get(site_url(), follow_redirects=False)
    assert r.status_code == 303
    assert "/__gw/enter/" in r.headers["location"]


def test_upstream_cookies_never_reach_browser(client):
    """被代理站点的 Cookie 必须留在服务端，浏览器一个都看不到。"""
    login(client)
    enter(client)
    r = client.get(site_url(path="/setcookie"))
    assert r.status_code == 200
    raw = " | ".join(v for k, v in r.headers.items() if k.lower() == "set-cookie")
    assert "SECRET-VALUE-123" not in raw
    # 网关自己的 Cookie 里也不该出现它
    assert all("SECRET-VALUE-123" not in c.value for c in client.cookies.jar)


def test_jar_replays_cookie_to_upstream(client):
    """服务端罐子在下一次请求时把 Cookie 注回上游。"""
    login(client)
    enter(client)
    client.get(site_url(path="/setcookie"))
    echo = client.get(site_url(path="/echo")).json()
    assert "app_sid=SECRET-VALUE-123" in echo["cookie"]


def test_cookie_jar_is_per_site(client):
    """A 站点的 Cookie 不会带给 B 站点。"""
    login(client)
    enter(client, SLUG)
    client.get(site_url(SLUG, "/setcookie"))
    enter(client, "s_other001")
    echo = client.get(site_url("s_other001", "/echo")).json()
    assert "SECRET-VALUE-123" not in echo["cookie"]


def test_host_header_is_rewritten_to_target(client):
    login(client)
    enter(client)
    echo = client.get(site_url(path="/echo")).json()
    assert echo["host"].startswith(SITE_HOST)


def test_client_xff_is_stripped(client):
    """客户端自带的 X-Forwarded-For 必须被剥离，否则上游的 IP 判定可被伪造。"""
    login(client)
    enter(client)
    r = client.get(site_url(path="/echo"), headers={"x-forwarded-for": "1.2.3.4"})
    assert r.status_code == 200, r.text[:300]
    assert r.json()["xff"] == ""


def test_redirect_to_same_site_is_rewritten(client):
    login(client)
    enter(client)
    r = client.get(site_url(path="/redir"), follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"].startswith("/")


def test_redirect_to_unknown_external_is_left_alone(client):
    """未知外部地址不做代管：网关不是开放代理。"""
    login(client)
    enter(client)
    r = client.get(site_url(path="/redir-out"), follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "https://evil.example.com/steal"


def test_post_body_forwarded(client):
    login(client)
    enter(client)
    r = client.post(site_url(path="/submit"), content=b"a=1&b=2")
    assert r.status_code == 200
    assert r.json()["len"] == 7


def test_higher_aal_site_rejects_low_aal_session(client):
    """AAL3 站点对 AAL2 会话必须拒绝，而不是「先让人进去再说」。"""
    login(client)
    r = client.get("/__gw/enter/s_vault001", follow_redirects=False)
    assert r.status_code == 303
    assert "/cas/login" in r.headers["location"]
    assert "renew" in r.headers["location"]


def test_aal_loop_guard(client):
    """重新认证后仍不足时必须停下并说明，不能无限重定向。"""
    login(client)
    r = client.get("/__gw/enter/s_vault001?renew=1", follow_redirects=False)
    assert r.status_code == 403
    assert "认证强度不足" in r.text
