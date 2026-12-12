"""来源头被反向代理改写时的 CSRF 行为。

线上入口把 `Origin` 改写成字面量 `null`（同时保留浏览器原生的 `Sec-Fetch-Site`）。
旧逻辑把 `null` 当成「来自 null 这个域」，一律拒绝 —— 症状是所有 POST 都 403，
登录页只显示「页面已过期，请重新输入」，而双提交令牌其实完全对得上。
这组用例锁住两件事：正常用户不被误伤，跨站提交仍然进不来。
"""
from __future__ import annotations

import re

from .conftest import PASSWORD


def _login_page(client):
    page = client.get("/login")
    assert page.status_code == 200
    return page


def _token_of(client) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', _login_page(client).text)
    assert m, "登录页没有下发 CSRF 令牌"
    return m.group(1)


def _post(client, *, token: str, headers: dict, password: str = PASSWORD):
    return client.post(
        "/login",
        data={"csrf_token": token, "username": "alice", "password": password, "ctx": ""},
        headers=headers, follow_redirects=False)


def _logged_in(resp) -> bool:
    return resp.status_code == 303 and "uaa_sid" in resp.cookies


def test_origin_null_with_same_origin_fetch_is_accepted(client):
    """代理把 Origin 写成 null：仍然按「来源缺失」处理，交给 Sec-Fetch-Site。"""
    r = _post(client, token=_token_of(client),
              headers={"origin": "null", "sec-fetch-site": "same-origin"})
    assert _logged_in(r), r.text[:300]


def test_origin_null_without_sec_fetch_still_works(client):
    """两个头都被抹掉时只剩双提交令牌 —— 这是业界基线，线上必须可用。"""
    r = _post(client, token=_token_of(client), headers={"origin": "null"})
    assert _logged_in(r), r.text[:300]


def test_cross_site_submit_is_rejected(client):
    """沙箱 iframe 也能造出 `Origin: null`，所以 Sec-Fetch-Site 必须仍然拦得住。"""
    r = _post(client, token=_token_of(client),
              headers={"origin": "null", "sec-fetch-site": "cross-site"})
    assert r.status_code == 403
    assert "页面已过期" in r.text
    assert "uaa_sid" not in r.cookies


def test_same_site_submit_is_rejected(client):
    """同站不同子域能写普通 Cookie，没有理由为它开后门。"""
    r = _post(client, token=_token_of(client),
              headers={"origin": "null", "sec-fetch-site": "same-site"})
    assert "页面已过期" in r.text


def test_untrusted_origin_is_rejected(client):
    r = _post(client, token=_token_of(client),
              headers={"origin": "https://evil.example", "sec-fetch-site": "same-origin"})
    assert "页面已过期" in r.text
    assert "uaa_sid" not in r.cookies


def test_untrusted_referer_without_origin_is_rejected(client):
    r = _post(client, token=_token_of(client),
              headers={"referer": "https://evil.example/login"})
    assert "页面已过期" in r.text


def test_trusted_origin_is_accepted(client):
    r = _post(client, token=_token_of(client),
              headers={"origin": "http://localhost:8000", "sec-fetch-site": "same-origin"})
    assert _logged_in(r), r.text[:300]


def test_token_mismatch_is_still_rejected(client):
    """来源没问题但令牌不对：必须拒绝，否则双提交这一层等于没有。"""
    _token_of(client)
    r = _post(client, token="not-the-cookie-value",
              headers={"origin": "null", "sec-fetch-site": "same-origin"})
    assert "页面已过期" in r.text
    assert "uaa_sid" not in r.cookies


def test_login_page_shows_configured_host_not_proxy_host(client):
    """域名提示取自配置：入口把 Host 改成 127.0.0.1 时不能照抄。"""
    page = client.get("/login", headers={"host": "127.0.0.1"})
    assert "localhost:8000" in page.text
    assert "127.0.0.1" not in page.text.split("请核对")[1].split("</strong>")[0]
