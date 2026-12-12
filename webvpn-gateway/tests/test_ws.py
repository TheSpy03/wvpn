"""WebSocket 通路的行为与边界。

这一组用例的价值在于：WebSocket 是最容易「绕过 HTTP 那套校验」的入口 ——
它不走 dispatch，鉴权只发生一次，而且很多人写网关时会忘了给它加同样的判断。
每条用例如实对应一个必须成立的判断。
"""
from __future__ import annotations

import time

import pytest

from .conftest import login, site_url, sso


def ws_url(slug: str, path: str = "/ws") -> str:
    """TestClient 按 URL 的 scheme 决定走 HTTP 还是 WS，必须显式用 ws://。"""
    return site_url(slug, path).replace("http://", "ws://")


def test_ws_echo_through_gateway(app, client):
    login(client)
    sso(client, "s_test0001")
    with client.websocket_connect(ws_url("s_test0001")) as ws:
        ws.send_text("hello")
        assert ws.receive_text() == "echo:hello"
        ws.send_text("第二句")
        assert ws.receive_text() == "echo:第二句"


def test_ws_requires_site_session(app, client):
    """没有站点会话就不该能建立长连接 —— 否则 WebSocket 成了免登录通道。"""
    login(client)
    # 故意不进站点（没有 vpn_s），直接连
    with pytest.raises(Exception):
        with client.websocket_connect(ws_url("s_test0001")):
            pass


def test_ws_rejects_anonymous(app, client):
    with pytest.raises(Exception):
        with client.websocket_connect(ws_url("s_test0001")):
            pass


def test_ws_aal_insufficient_is_rejected(app, client):
    """AAL 不足的站点不能靠「换个协议」绕过去。"""
    login(client)
    sso(client, "s_vault001")   # 该站点要求 AAL3，登录只有 AAL2
    with pytest.raises(Exception):
        with client.websocket_connect(ws_url("s_vault001")):
            pass


def test_ws_records_open_and_close(app, client):
    from webvpn import db

    login(client)
    sso(client, "s_test0001")
    with client.websocket_connect(ws_url("s_test0001")) as ws:
        ws.send_text("x")
        ws.receive_text()

    # 关闭审计由网关侧的任务在连接结束后写，与被测进程存在毫秒级竞争，
    # 这里容忍最多 2 秒（真实部署里它是异步收尾，不影响告警时效）。
    conn = db.connect(app.state.s.db_path)
    reasons: list[str] = []
    try:
        for _ in range(40):
            reasons = [r["reason"] for r in conn.execute(
                "SELECT reason FROM audit_log WHERE action='ws' ORDER BY seq").fetchall()]
            if len(reasons) >= 2:
                break
            time.sleep(0.05)
    finally:
        conn.close()
    assert "open" in reasons, reasons
    assert any(r in ("client_disconnect", "closed", "upstream_closed") for r in reasons), reasons


def test_ws_works_in_path_mode(monkeypatch, tmp_path, upstream_port, idp_port):
    """路径模式下长连接必须可用。

    这一条是补回来的回归：路径模式把站点放在 apex 域内，HTTP 数据面直接用网关会话，
    而 WS 分支当时仍只认站点 Cookie —— 结果是「网页正常、实时功能全 403」，
    两台机器都看不出原因的故障。会话来源必须与 HTTP 完全一致。
    """
    from fastapi.testclient import TestClient

    from .conftest import GATEWAY_HOST, SLUG, build_app, login, make_settings

    settings = make_settings(monkeypatch, tmp_path, upstream_port, idp_port,
                             extra_env={"VPN_MODE": "path"})
    application = build_app(settings, upstream_port)
    with TestClient(application, base_url=f"http://{GATEWAY_HOST}") as client:
        login(client)
        got = client.get(f"/{SLUG}/", follow_redirects=False)
        assert got.status_code == 200, got.text[:200]

        url = f"ws://{GATEWAY_HOST}/{SLUG}/ws"
        with client.websocket_connect(url) as ws:
            ws.send_text("hi")
            assert ws.receive_text() == "echo:hi"


def test_ws_in_path_mode_rejects_anonymous(monkeypatch, tmp_path, upstream_port, idp_port):
    from fastapi.testclient import TestClient

    from .conftest import GATEWAY_HOST, SLUG, build_app, make_settings

    settings = make_settings(monkeypatch, tmp_path, upstream_port, idp_port,
                             extra_env={"VPN_MODE": "path"})
    application = build_app(settings, upstream_port)
    with TestClient(application, base_url=f"http://{GATEWAY_HOST}") as client:
        with pytest.raises(Exception):
            with client.websocket_connect(f"ws://{GATEWAY_HOST}/{SLUG}/ws"):
                pass
