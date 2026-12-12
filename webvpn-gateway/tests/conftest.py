"""测试基座：真实的上游应用 + 假的统一认证 + 被测网关。

为什么不用 MockTransport：网关最关键的安全属性是「校验后的 IP 就是实际连接的
IP」。用 mock 掉传输层，这条属性就永远测不到。所以这里真的起两个 HTTP 服务，
真的走一遍 TCP。
"""
from __future__ import annotations

import threading
import time
from dataclasses import replace

import pytest
import uvicorn
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.testclient import TestClient

from webvpn.app import create_app
from webvpn.config import load_settings

GATEWAY_HOST = "vpn.test"
SITE_HOST = "oa.corp.test"
SLUG = "s_test0001"
CAS_SERVICE = f"http://{GATEWAY_HOST}/__cas/callback"
TICKET = "ST-goodticket"
PAGE_HTML = f"""<!doctype html><html><head><title>OA</title>
<base href="https://elsewhere.example.com/">
<link rel="stylesheet" href="https://{SITE_HOST}/static/app.css">
<script src="https://{SITE_HOST}/static/app.js" integrity="sha256-abc"></script>
</head><body>
<a href="https://{SITE_HOST}/doc/1">内部文档</a>
<a href="/inbox?x=1&y=2">收件箱</a>
<a href="https://other.corp.test/x">另一个站点</a>
<a href="https://www.example.com/out">外部</a>
<img src="//{SITE_HOST}/logo.png">
<img srcset="https://{SITE_HOST}/a.png 1x, /b.png 2x">
<div style="background:url(https://{SITE_HOST}/bg.png)">x</div>
<form action="https://{SITE_HOST}/submit"><input name="q"></form>
</body></html>"""


def _free_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


# IdP 绑在 127.0.0.2、上游绑在 127.0.0.1：两者必须分开。
# 网关会把「IdP 的地址」列入自指环禁止段，若 IdP 与上游同 IP，
# 代理上游就会被当成「代理到自己」而拒绝 —— 这恰好说明自指环检查是生效的。
IDP_BIND = "127.0.0.2"


def _serve(app, port: int, host: str = "127.0.0.1"):
    server = uvicorn.Server(uvicorn.Config(app, host=host, port=port,
                                           log_level="error", access_log=False))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(200):
        if server.started:
            return server
        time.sleep(0.02)
    raise RuntimeError("测试服务启动超时")


# --------------------------------------------------------------------------- #
# 上游应用
# --------------------------------------------------------------------------- #
def make_upstream() -> FastAPI:
    app = FastAPI()

    @app.get("/")
    def index():
        from fastapi.responses import Response

        return Response(PAGE_HTML, media_type="text/html; charset=utf-8")

    @app.get("/logo.png")
    def logo():
        from fastapi.responses import Response

        return Response(b"\x89PNG\r\n\x1a\n", media_type="image/png")

    @app.get("/static/app.css")
    def css():
        from fastapi.responses import Response

        return Response(f".a{{background:url(https://{SITE_HOST}/bg.png)}}".encode(),
                        media_type="text/css")

    @app.get("/static/app.js")
    def js():
        from fastapi.responses import Response

        return Response(b"console.log(1)", media_type="application/javascript")

    @app.get("/setcookie")
    def setcookie():
        resp = PlainTextResponse("ok")
        resp.set_cookie("app_sid", "SECRET-VALUE-123", path="/", httponly=True)
        resp.set_cookie("pref", "zh", path="/")
        return resp

    @app.get("/echo")
    def echo(request: Request):
        return JSONResponse({
            "cookie": request.headers.get("cookie", ""),
            "host": request.headers.get("host", ""),
            "xff": request.headers.get("x-forwarded-for", ""),
            "origin": request.headers.get("origin", ""),
            "referer": request.headers.get("referer", ""),
            "webvpn_user": request.headers.get("x-webvpn-user", ""),
            "webvpn_sig": request.headers.get("x-webvpn-sig", ""),
            "webvpn_ts": request.headers.get("x-webvpn-ts", ""),
        })

    @app.get("/redir")
    def redir():
        return RedirectResponse(f"https://{SITE_HOST}/page2", status_code=302)

    @app.get("/redir-out")
    def redir_out():
        return RedirectResponse("https://evil.example.com/steal", status_code=302)

    @app.post("/submit")
    async def submit(request: Request):
        body = await request.body()
        return JSONResponse({"len": len(body)})

    @app.get("/gbk")
    def gbk():
        from fastapi.responses import Response

        page = f'<html><body><a href="https://{SITE_HOST}/x">链接</a></body></html>'
        return Response(page.encode("gbk"), media_type="text/html; charset=gbk")

    @app.get("/huge")
    def huge():
        from fastapi.responses import Response

        return Response(b"x" * (40 * 1024 * 1024), media_type="application/octet-stream")

    @app.get("/page2")
    def page2():
        return PlainTextResponse("page2")

    @app.websocket("/ws")
    async def ws_echo(ws: WebSocket):
        """联调用的回声服务：把收到的文本原样加前缀发回。"""
        await ws.accept(subprotocol=(ws.scope.get("subprotocols") or [None])[0])
        try:
            while True:
                msg = await ws.receive_text()
                await ws.send_text("echo:" + msg)
        except WebSocketDisconnect:
            return

    return app


# --------------------------------------------------------------------------- #
# 假统一认证
# --------------------------------------------------------------------------- #
def make_idp() -> FastAPI:
    app = FastAPI()
    seen: dict[str, str] = {}

    @app.get("/cas/login")
    def cas_login(service: str = "", renew: str = ""):
        if service != CAS_SERVICE:
            # 与真实的注册制 IdP 行为一致：未注册的 service 直接拒绝
            return PlainTextResponse("service 未注册", status_code=400)
        seen["ticket"] = TICKET
        return RedirectResponse(f"{service}?ticket={TICKET}", status_code=303)

    @app.get("/cas/serviceValidate")
    def validate(service: str = "", ticket: str = ""):
        ok = (service == CAS_SERVICE and ticket == TICKET)
        body = ("<cas:serviceResponse xmlns:cas='http://www.yale.edu/tp/cas'>"
                + ("<cas:authenticationSuccess><cas:user>alice</cas:user>"
                   "<cas:attributes><cas:displayName>张同学</cas:displayName>"
                   "<cas:aal>2</cas:aal><cas:amr>pwd,totp</cas:amr>"
                   "<cas:clientId>webvpn</cas:clientId></cas:attributes>"
                   "</cas:authenticationSuccess>" if ok else
                   "<cas:authenticationFailure code='INVALID_TICKET'>bad</cas:authenticationFailure>")
                + "</cas:serviceResponse>")
        return PlainTextResponse(body, media_type="application/xml")

    @app.get("/cas/echo-service")
    def echo_service():
        return JSONResponse({"expected": CAS_SERVICE})

    return app


# --------------------------------------------------------------------------- #
# 夹具
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="session")
def upstream_port():
    port = _free_port()
    _serve(make_upstream(), port)
    return port


@pytest.fixture(scope="session")
def idp_port():
    port = _free_port()
    _serve(make_idp(), port, host=IDP_BIND)
    return port


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch, upstream_port):
    """把「域名 → 地址」替换成固定结果。

    只是替掉解析这一步，地址仍然要过 netguard.check_ip —— 所以 169.254.169.254
    之类的目标照样会被拒（见 test_security.py 的 egress 用例）。
    """
    from webvpn import netguard

    mapping = {
        SITE_HOST: ["127.0.0.1"],
        "other.corp.test": ["127.0.0.1"],
        "vault.corp.test": ["127.0.0.1"],
        "metadata.corp.test": ["169.254.169.254"],
        "loopback.corp.test": ["127.0.0.1"],
        # 多 A 记录里混一个非法地址：必须整体拒绝
        "mixed.corp.test": ["127.0.0.1", "10.1.2.3"],
    }

    async def resolver(host, port):
        return mapping.get(host, ["127.0.0.1"])

    monkeypatch.setattr(netguard, "RESOLVER", resolver)
    yield mapping


def make_settings(monkeypatch, tmp_path, upstream_port: int, idp_port: int,
                  extra_env: dict[str, str] | None = None):
    """按测试环境构造 Settings。抽成函数是为了让个别用例（如身份头）能加自己的环境变量，
    而不必复制一整套夹具配置 —— 复制的配置一旦漂移，测试就开始测错东西。"""
    monkeypatch.setenv("VPN_ENV", "test")
    monkeypatch.setenv("VPN_HOST", GATEWAY_HOST)
    monkeypatch.setenv("VPN_SCHEME", "http")
    monkeypatch.setenv("VPN_MODE", "subdomain")
    monkeypatch.setenv("VPN_DB_PATH", str(tmp_path / "vpn.db"))
    monkeypatch.setenv("VPN_COOKIE_SECURE", "false")
    monkeypatch.setenv("VPN_ALLOW_CIDRS", "127.0.0.1/32")
    monkeypatch.setenv("VPN_ALLOWED_PORTS", f"{upstream_port}")
    monkeypatch.setenv("VPN_IDP_ISSUER", f"http://{IDP_BIND}:{idp_port}")
    monkeypatch.setenv("VPN_CAS_SERVICE", CAS_SERVICE)
    monkeypatch.setenv("VPN_CAS_VALIDATE_URL",
                       f"http://{IDP_BIND}:{idp_port}/cas/serviceValidate")
    for key, value in (extra_env or {}).items():
        monkeypatch.setenv(key, value)
    s = load_settings()
    # 仅测试：允许回环，好让上游跑在本机。生产配置里 127.0.0.0/8 属于硬编码禁止段，
    # 即便 VPN_ALLOW_CIDRS 写了也拦得住（见 test_netguard.py 的对照用例）。
    return replace(s, forbidden_nets=())


def build_app(settings, upstream_port: int):
    """建应用并注册演示站点（与 app 夹具同一套数据）。"""
    from webvpn import store
    from webvpn.db import connect

    application = create_app(settings)
    conn = connect(settings.db_path)
    try:
        for host, slug, label, aal in (
            (SITE_HOST, SLUG, "办公系统", 1),
            ("other.corp.test", "s_other001", "另一个", 1),
            ("vault.corp.test", "s_vault001", "涉密", 3),
        ):
            store.add_site(conn, settings, host=host, scheme="http", port=upstream_port,
                           label=label, aal_min=aal, slug=slug)
    finally:
        conn.close()
    return application


@pytest.fixture()
def settings(tmp_path, monkeypatch, upstream_port, idp_port):
    return make_settings(monkeypatch, tmp_path, upstream_port, idp_port)


@pytest.fixture()
def app(settings, upstream_port):
    return build_app(settings, upstream_port)


@pytest.fixture()
def client(app):
    with TestClient(app, base_url=f"http://{GATEWAY_HOST}") as c:
        yield c


# --------------------------------------------------------------------------- #
# 辅助
# --------------------------------------------------------------------------- #
def site_url(slug: str = SLUG, path: str = "/") -> str:
    """站点子域的绝对地址。

    必须用绝对 URL 而不是改 Host 头：TestClient 的 Cookie 罐按 URL 的 host 归档，
    只有真实的不同 host 才能验证「站点 Cookie 不会串到别的站点」。
    这也和浏览器行为一致 —— `__Host-` 前缀的 Cookie 是 host-only 的。
    """
    return f"http://{slug}.{GATEWAY_HOST}{path}"


def login(client) -> None:
    """走完整登录：跳 IdP → 回调带 ticket → 建立会话。

    IdP 是另一个进程里的真实服务，不能用同一个 TestClient 去访问
    （ASGI 传输会把请求全部交给被测应用），所以这里用独立客户端。
    """
    import httpx

    r = client.get("/", follow_redirects=False)
    if r.status_code == 200:
        return
    assert r.status_code == 303, r.text
    loc = r.headers["location"]
    assert "/cas/login" in loc, loc
    with httpx.Client(follow_redirects=False, trust_env=False, timeout=8.0) as hc:
        rr = hc.get(loc)
    assert rr.status_code == 303, rr.text
    r3 = client.get(rr.headers["location"], follow_redirects=False)
    assert r3.status_code == 303, r3.text
    assert client.get("/").status_code == 200, "登录后应能看到门户"


def sso(client, slug: str = SLUG) -> None:
    """只完成「入口票据 → 站点会话」，不断言站点是否真的能代理。

    用于那些「进入应当成功、但访问应当被拒」的站点（元数据地址、混合解析等）。
    """
    r = client.get(f"/__gw/enter/{slug}", follow_redirects=False)
    assert r.status_code == 303, r.text
    r2 = client.get(r.headers["location"], follow_redirects=False)
    assert r2.status_code == 303, r2.text


def enter(client, slug: str = SLUG) -> None:
    """从门户进入站点，并确认站点首页可访问。"""
    sso(client, slug)
    got = client.get(site_url(slug))
    assert got.status_code == 200, got.text[:300]
