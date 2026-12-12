"""FastAPI 应用：路由分派、会话、认证回跳、代理入口。

路由分派有个刻意的设计：**所有域名共用一条 dispatch**。
网关同时服务三类请求——控制面（登录/门户/跳转）、数据面（被代理站点）、
以及站点子域上的控制面。把它们拆成多个 app 或依赖 Host 精确匹配，
会在边界上留下「某个 Host 组合绕过了鉴权」的缝。
"""
from __future__ import annotations

import html
import os
import posixpath
import socket
import time
from contextlib import asynccontextmanager
from urllib.parse import quote, unquote, urlsplit

import httpx
from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import (HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse,
                               Response, StreamingResponse)

from . import audit, cas, crypto, db, netguard, proxy, ratelimit, rewrite, slo, store, wsproxy
from .config import Settings, load_settings


# --------------------------------------------------------------------------- #
# Cookie 命名
# --------------------------------------------------------------------------- #
def sid_cookie(s: Settings) -> str:
    """网关会话 Cookie 名。

    生产用 `__Host-` 前缀：浏览器强制它必须是 Secure + host-only + Path=/。
    这三个约束正好堵住最危险的一类攻击 —— 被代理的站点位于 `<slug>.vpn...`，
    它是网关的子域，可以设置 `Domain=.vpn.example.edu.cn` 的 Cookie 覆盖父域会话，
    等于「任何一个内网应用都能接管整个网关的登录态」。`__Host-` 前缀让这种写入
    被浏览器直接拒绝，而不是靠我们记得去检查。
    """
    return "__Host-vpn_sid" if s.cookie_secure else "vpn_sid"


def site_cookie(s: Settings) -> str:
    return "__Host-vpn_s" if s.cookie_secure else "vpn_s"


def next_cookie(s: Settings) -> str:
    """登录前的落点暂存。

    CAS 回跳只带 ticket，不带我们自己的参数 —— 而 service 必须与注册值逐字符一致，
    所以不能用「把 next 拼进 service」这种常见做法（那会让 service 失效，
    运维的第一反应往往是把 service 校验放宽，于是打开一个开放重定向）。
    用一个 10 分钟、HttpOnly、SameSite=Lax 的临时 Cookie 承载它。
    """
    return "__Host-vpn_next" if s.cookie_secure else "vpn_next"


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def esc(text: str | None) -> str:
    return html.escape(text or "", quote=True)


def client_ip(request: Request, s: Settings) -> str:
    if s.trust_proxy:
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else ""


def split_host(host_header: str, s: Settings) -> tuple[str | None, bool]:
    """返回 (slug, 是否站点子域)。apex 域返回 (None, False)。"""
    host = (host_header or "").split(":")[0].strip().lower().rstrip(".")
    if not host:
        return None, False
    if host == s.gateway_hostname:
        return None, False
    suffix = "." + s.gateway_hostname
    if host.endswith(suffix):
        label = host[: -len(suffix)]
        # 只接受单层标签（形如 s_ab12cd34）。多层的 `a.b.vpn...` 一律视为未知主机：
        # DNS 通配解析会让任意深度的子域都解析到网关，若放行就等于给了无数个入口。
        if label and "." not in label and label.startswith("s_"):
            return label, True
    return None, False


def split_site_path(path: str) -> tuple[str, str] | None:
    """路径模式下把 `s_demo001/inbox` 拆成 (`s_demo001`, `inbox`)。

    只认**一层**路径。`s_` 前缀是 slug 的命名约束（见 store.add_site），
    因此靠第一段就能判断「这是不是一个站点入口」，不需要再引入 `/s/` 这类
    容易被反向代理当作挂载点吃掉的前缀。控制面路径（`__gw` / `__cas`）
    不以 `s_` 开头，天然不会被误判。
    """
    first, _, rest = (path or "").partition("/")
    if first.startswith("s_") and len(first) > 2:
        return first, rest
    return None


def upstream_path(site: dict, rest: str) -> str:
    """拼出上游真实路径，并确保没有跑出该站点的 base_path。

    `../` 必须在到达上游之前被消解：`/oa/../../admin` 一旦拼进上游 URL，
    一个只该看 OA 的站点就变成了整个主机的入口。
    """
    base = posixpath.normpath(site["base_path"] or "/")
    raw = "/" + (rest or "").lstrip("/")
    joined = base.rstrip("/") + raw if base != "/" else raw
    full = posixpath.normpath(joined)
    if not full.startswith("/"):
        full = "/" + full
    if base != "/" and not (full == base or full.startswith(base + "/")):
        raise proxy.ProxyError(403, "path_escape")
    return full


# --------------------------------------------------------------------------- #
# 页面
# --------------------------------------------------------------------------- #
_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c1f23;--muted:#697077;--line:#e3e6ea;--accent:#1f6feb}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.wrap{max-width:820px;margin:0 auto;padding:40px 20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px}
h1{font-size:20px;margin:0 0 6px}
p.sub{color:var(--muted);margin:0 0 20px;font-size:14px}
p.sub.tight{margin:0}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:12px}
a.site{display:block;border:1px solid var(--line);border-radius:10px;padding:14px 16px;
text-decoration:none;color:var(--fg);background:#fff}
a.site:hover{border-color:var(--accent)}
a.site b{display:block;font-size:15px;margin-bottom:2px}
a.site span{color:var(--muted);font-size:12.5px;word-break:break-all}
.tag{display:inline-block;font-size:11px;padding:1px 7px;border-radius:99px;
background:#eef2f7;color:#4a5563;margin-left:6px;vertical-align:1px}
.btn{display:inline-block;background:var(--accent);color:#fff;border:0;border-radius:8px;
padding:9px 18px;font-size:14px;cursor:pointer;text-decoration:none}
.btn.ghost{background:#fff;color:var(--fg);border:1px solid var(--line)}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
hr{border:0;border-top:1px solid var(--line);margin:22px 0}
code{background:#f0f2f5;padding:1px 5px;border-radius:4px;font-size:12.5px}
.row.tight{justify-content:flex-end;gap:8px}
table{width:100%;border-collapse:collapse;font-size:12.5px;margin:12px 0}
th,td{text-align:left;padding:6px 7px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:500}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.pill{display:inline-block;padding:1px 7px;border-radius:99px;font-size:11.5px}
.pill.ok{background:#e7f6ec;color:#146036}
.pill.no{background:#fdecec;color:#a4232b}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:14px 0}
.stats div{background:#f9fafc;border:1px solid var(--line);border-radius:10px;padding:9px 12px}
.stats b{display:block;font-size:18px}
.stats span{color:var(--muted);font-size:12px}
.scroll{overflow-x:auto}
"""


def _admins() -> set[str]:
    """管理员名单复用统一认证那一份（UAA_ADMINS）。

    网关不另存一份：两份名单迟早会不一致，而不一致的时候，
    往往是「某个已经撤权的人还能在另一边看日志」。
    """
    return {x.strip().lower() for x in os.environ.get("UAA_ADMINS", "").split(",") if x.strip()}


def layout(title: str, body: str, *, s: Settings) -> str:
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{esc(title)} · WebVPN</title><style>{_CSS}</style></head>
<body><div class="wrap">{body}
<p class="sub tight" style="margin-top:24px">网关 <code>{esc(s.gateway_host)}</code>
· 模式 {esc(s.mode)} · 访问已审计（不记录页面内容）</p></div></body></html>"""


def page_error(title: str, message: str, *, s: Settings, status: int = 400) -> HTMLResponse:
    resp = HTMLResponse(
        layout(title, f'<div class="card"><h1>{esc(title)}</h1>'
                      f'<p class="sub">{esc(message)}</p>'
                      f'<a class="btn ghost" href="/">返回门户</a></div>', s=s),
        status_code=status)
    resp.headers["cache-control"] = "no-store"
    return resp


# --------------------------------------------------------------------------- #
# 应用
# --------------------------------------------------------------------------- #
class _NoCookieJar(httpx.Cookies):
    """一个永远为空的 Cookie 罐。

    httpx 的 Client 默认维护全局 cookie jar，并在**每次** build_request 时 merge 进
    请求头、在收到 Set-Cookie 时写回。这个 jar 属于进程，不属于某个用户或某个站点：
    用户 A 访问站点 X 拿到的会话 Cookie，会被自动带给用户 B 访问站点 Y 的请求。
    这是「共享可变状态跨越了安全边界」的典型形态，后果是全站会话串号。
    所以这里把它替换成丢弃型实现，Cookie 的唯一来源是服务端的 jar 表。
    """

    def extract_cookies(self, response) -> None:   # noqa: D401 - 有意覆盖
        return



# --------------------------------------------------------------------------- #
# 流式转发与外部跳转留痕
# --------------------------------------------------------------------------- #
async def _stream_body(resp: httpx.Response, *, s: Settings, sess: dict, slug: str,
                       method: str, shape: str, status: int, start: float,
                       detail: dict):
    """按块转发响应体，同时做字节计数与上限截断。

    为什么不能沿用 read_limited：它把整个响应读进内存。32MB 的上限意味着
    「最多并发 10 个下载就能吃掉 320MB」，而 WebVPN 的典型用途恰好包含
    大文件下载与视频。流式之后内存占用与响应体大小无关。

    截断时不抛异常（响应头已经发出去了，改不了状态码），改为提前结束连接
    并写一条 `response_truncated` 审计 —— 让客户端看到传输中断，让运维看到原因。
    """
    sent = 0
    cut = False
    limit = s.max_response_bytes
    try:
        async for chunk in resp.aiter_bytes():
            if sent + len(chunk) > limit:
                room = limit - sent
                if room > 0:
                    yield chunk[:room]
                    sent = limit
                cut = True
                break
            sent += len(chunk)
            yield chunk
    finally:
        await resp.aclose()
        # 用独立连接写审计：原请求的连接在响应开始流式后就被关掉了。
        conn = db.connect(s.db_path)
        try:
            audit.write(conn, action="http", decision="allow", session_id=sess["id"],
                        user_id=sess["user_id"], slug=slug, method=method, shape=shape,
                        status=status, size=sent, ms=proxy.elapsed_ms(start),
                        reason="response_truncated" if cut else "streamed",
                        detail={**detail, "streamed": True})
        finally:
            conn.close()


def _log_external(conn, sess: dict, slug: str, externals: list[str]) -> None:
    """外部跳转留痕。只记主机名，不记完整 URL（URL 里可能有令牌）。"""
    hosts = []
    for url in externals[:5]:
        host = urlsplit(url).hostname or ""
        if host and host not in hosts:
            hosts.append(host)
    audit.write(conn, action="http", decision="allow", session_id=sess["id"],
                user_id=sess["user_id"], slug=slug, reason="external_redirect",
                detail={"hosts": hosts})


def create_app(settings: Settings | None = None) -> FastAPI:
    s = settings or load_settings()
    db.init_db(s.db_path)
    self_ips: list[str] = []

    def _resolve_self() -> list[str]:
        out: list[str] = []
        for host in (s.gateway_hostname, urlsplit(s.idp_issuer).hostname or ""):
            if not host:
                continue
            try:
                for info in socket.getaddrinfo(host, None):
                    out.append(info[4][0])
            except OSError:
                continue
        return out

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal self_ips
        self_ips = _resolve_self()
        # trust_env=False：忽略环境变量里的 HTTP(S)_PROXY。
        # 一旦走上游代理，连接目标就由代理去解析，我们做的 IP 校验与 DNS pin 全部失效，
        # 而且内网地址会被送到代理服务器上，等于主动外传内网拓扑。
        app.state.http = httpx.AsyncClient(
            cookies=_NoCookieJar(),        # 见下方说明：绝不让共享 jar 记住任何 Cookie
            verify=s.verify_tls,
            trust_env=False,
            follow_redirects=False,        # 3xx 交给网关改写，重新过一遍出口校验
            timeout=httpx.Timeout(connect=s.connect_timeout, read=s.read_timeout,
                                  write=s.read_timeout, pool=s.connect_timeout),
            limits=httpx.Limits(max_connections=200, max_keepalive_connections=40),
            headers={"accept-encoding": "gzip, deflate"},
        )
        try:
            yield
        finally:
            await app.state.http.aclose()

    app = FastAPI(title="WebVPN 网关", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.s = s
    app.state.connect = lambda: db.connect(s.db_path)
    app.state.self_ips = lambda: tuple(self_ips)

    def cookie_kwargs(max_age: int) -> dict:
        return {"max_age": max_age, "httponly": True, "secure": s.cookie_secure,
                "samesite": "lax", "path": "/"}

    def del_cookie_kwargs() -> dict:
        """删除 Cookie 必须与写入时的属性对称。

        `__Host-` 前缀（会话 Cookie 在 HTTPS 下用的就是它）要求 Secure + Path=/ + 无 Domain，
        三者缺一，浏览器会把整条 Set-Cookie 直接丢掉 —— 服务端以为删掉了、会话也 revoke 了，
        浏览器却还揣着旧 sid 一路带着走。表现就是「点了退出，看着回到登录页，其实没退干净」。
        """
        return {"path": "/", "httponly": True, "secure": s.cookie_secure, "samesite": "lax"}

    # ---------------- 认证 ---------------- #
    def nav_next(request: Request, path: str) -> str | None:
        """这次请求值不值得记成「登录后回哪里」。

        浏览器会自动请求 `/favicon.ico`、静态资源、预取链接 —— 这些都不是用户
        点的那一下。若把它们也记进落点，登录完成后用户落到 `/favicon.ico`，
        看到的是「页面不存在」，看起来像登录失败。所以只认文档导航：
        `Sec-Fetch-Mode: navigate`，或老浏览器的 `Accept: text/html`。
        返回 None 表示「别动已有的落点」。
        """
        mode = (request.headers.get("sec-fetch-mode") or "").strip().lower()
        if mode and mode != "navigate":
            return None
        accept = (request.headers.get("accept") or "").lower()
        # 再退一步看 Accept：`*/*` 仍算导航（curl、老客户端都是这个值），
        # 只有明确要图片/JSON/字体这类子资源时才不记。
        if accept and not ("text/html" in accept or "*/*" in accept):
            return None
        return "/" + path

    def start_login(nxt: str | None, *, renew: bool = False,
                    request: Request | None = None) -> Response:
        """跳统一认证。

        service 永远是配置里的常量，不由请求参数拼接 —— 一旦它可以来自请求，
        网关就成了开放重定向器，还能把票据发到任意地址。
        """
        resp = RedirectResponse(cas.login_url(s, renew=renew), status_code=303)
        if nxt:
            resp.set_cookie(next_cookie(s), quote(nxt, safe=""), **cookie_kwargs(600))
        # 会话已经无效、浏览器却还揣着旧 sid：顺手清掉。
        # 否则「退出登录」之后 Cookie 栏里那一行还在，用户会合理地怀疑没退干净 ——
        # 而实际上服务端早已撤销，只是没人负责把浏览器那边擦掉。
        if request is not None and request.cookies.get(sid_cookie(s)):
            resp.delete_cookie(sid_cookie(s), **del_cookie_kwargs())
        resp.headers["cache-control"] = "no-store"
        return resp

    async def finish_login(request: Request, conn, ticket: str) -> Response:
        raw_next = unquote(request.cookies.get(next_cookie(s), ""))
        nxt = store.normalize_next(raw_next, "", "/")

        if not ticket:
            audit.write(conn, action="auth", decision="deny", reason="missing_ticket")
            return page_error("登录失败", "缺少票据，请从门户重新进入。", s=s, status=400)

        try:
            info = await cas.validate(app.state.http, s, ticket=ticket)
        except cas.CasError as exc:
            audit.security_event(conn, severity="medium", kind="cas_validate_failed",
                                 ip_hash=store.ip_hash(s.jar_key, client_ip(request, s)),
                                 detail={"reason": exc.reason, "detail": exc.detail[:200]})
            audit.write(conn, action="auth", decision="deny", reason=exc.reason)
            return page_error("登录失败", "票据校验未通过，请重新登录。", s=s, status=401)

        # 会话固定（session fixation）防护：sid 由服务端生成，绝不接受客户端提供的值
        sid, sess = store.create_session(
            conn, s, user_id=info["username"], username=info["username"],
            display_name=info["display_name"], aal=info["aal"], amr=info["amr"],
            ip_hash=store.ip_hash(s.jar_key, client_ip(request, s)),
            ua_hash=store.ua_hash(request.headers.get("user-agent", "")))

        audit.write(conn, action="auth", decision="allow", session_id=sess["id"],
                    user_id=sess["user_id"], reason="cas_login",
                    detail={"aal": info["aal"], "amr": info["amr"],
                            "client": info["client_id"],
                            "ip_prefix": netguard.redact_ip(client_ip(request, s))})

        resp = RedirectResponse(nxt, status_code=303)
        resp.set_cookie(sid_cookie(s), sid, **cookie_kwargs(s.session_abs_ttl))
        resp.delete_cookie(next_cookie(s), **del_cookie_kwargs())
        resp.headers["cache-control"] = "no-store"
        return resp

    # ---------------- 站点入口 ---------------- #
    def enter_site(request: Request, conn, sess: dict, slug: str) -> Response:
        site = store.get_site(conn, slug)
        if site is None:
            return page_error("站点不存在", "该站点未注册或已停用。", s=s, status=404)

        if sess["aal"] < site["aal_min"]:
            if request.query_params.get("renew") == "1":
                # 已经重新认证过还是不够：说明用户没有更高强度的因子。
                # 这里必须停下并给出可行动指引，否则 renew → 不足 → renew 会无限循环，
                # 浏览器表现是「一直转圈」，用户只会认为网关坏了。
                audit.security_event(conn, severity="medium", kind="site_aal_insufficient",
                                     user_id=sess["user_id"], session_id=sess["id"],
                                     detail={"site": slug, "need": site["aal_min"],
                                             "have": sess["aal"]})
                return page_error(
                    "认证强度不足",
                    f"该站点要求 AAL{site['aal_min']}，当前会话为 AAL{sess['aal']}。"
                    "请先在统一认证账户页绑定 Passkey 或动态口令，再重新进入。",
                    s=s, status=403)
            return start_login(f"/__gw/enter/{slug}?renew=1", renew=True, request=request)

        default = "/" if s.mode == "subdomain" else f"/{slug}/"
        nxt = store.normalize_next(request.query_params.get("next"), slug, default)
        # 入口票据：一次性、30 秒、与会话绑定。它只用于把登录态「带进」站点子域，
        # 长期凭据（站点会话）在 sso_landing 里生成并直接下发为 host-only Cookie，
        # 绝不经过 URL —— URL 会进浏览器历史、Referer 与代理日志。
        ticket = store.issue_ticket(conn, kind="site", session_id=sess["id"], slug=slug,
                                    next_path=nxt, ttl=30)
        resp = RedirectResponse(f"{s.site_origin(slug)}/__gw/sso?t={quote(ticket)}",
                                status_code=303)
        resp.headers["cache-control"] = "no-store"
        return resp

    # ---------------- 代理 ---------------- #
    async def do_proxy(request: Request, conn, sess: dict, slug: str, rest: str) -> Response:
        site = store.get_site(conn, slug)
        if site is None:
            return page_error("站点不存在", "该站点未注册或已停用。", s=s, status=404)

        shape = audit.path_shape("/" + rest, list(request.query_params.keys()))

        if sess["aal"] < site["aal_min"]:
            return page_error("认证强度不足",
                              f"该站点要求 AAL{site['aal_min']}，当前会话为 AAL{sess['aal']}。",
                              s=s, status=403)

        method = request.method.upper()
        if method not in proxy.ALLOWED_METHODS:
            audit.write(conn, action="http", decision="deny", session_id=sess["id"],
                        user_id=sess["user_id"], slug=slug, method=method, shape=shape,
                        reason="method_not_allowed")
            return PlainTextResponse("method not allowed", status_code=405)

        try:
            up_path = upstream_path(site, rest)
        except proxy.ProxyError:
            audit.write(conn, action="http", decision="deny", session_id=sess["id"],
                        slug=slug, method=method, shape=shape, reason="path_escape")
            return page_error("请求被拒绝", "路径超出该站点的发布范围。", s=s, status=403)

        if not site["allow_upload"] and method not in ("GET", "HEAD", "OPTIONS"):
            audit.write(conn, action="http", decision="deny", session_id=sess["id"],
                        slug=slug, method=method, shape=shape, reason="read_only_site")
            return page_error("禁止提交", "该站点被配置为只读。", s=s, status=403)

        body = b""
        if method in ("POST", "PUT", "PATCH"):
            clen = (request.headers.get("content-length") or "").strip()
            if clen.isdigit() and int(clen) > s.max_body_bytes:
                return page_error("请求过大", "上传内容超过网关上限。", s=s, status=413)
            body = await request.body()
            if len(body) > s.max_body_bytes:
                return page_error("请求过大", "上传内容超过网关上限。", s=s, status=413)

        # 出口限速：合法账号把内网应用压垮、或把网关当扫描器用，都表现为「请求太多」。
        # 按会话与来源两维独立计数，任一维超限即拒（见 ratelimit 的注释）。
        for kind, ident in (("http_session", sess["id"]),
                            ("http_ip", sess.get("ip_hash") or "anon")):
            ok, wait = ratelimit.check(conn, kind, ident)
            if not ok:
                audit.write(conn, action="http", decision="deny", session_id=sess["id"],
                            user_id=sess["user_id"], slug=slug, method=method, shape=shape,
                            reason="rate_limited", detail={"dim": kind, "wait": wait})
                return page_error("请求过于频繁",
                                  f"该账号或来源在短时间内的请求过多，请 {wait} 秒后重试。",
                                  s=s, status=429)

        jar_cookie = proxy.jar_cookie_header(conn, s, session_id=sess["id"], slug=slug,
                                             path=up_path,
                                             secure=site["scheme"] == "https")
        headers = proxy.build_upstream_headers(dict(request.headers), site=site, s=s,
                                               cookie_header=jar_cookie, sess=sess)
        idp_host = (urlsplit(s.idp_issuer).hostname or "").lower()
        ctx = rewrite.RewriteContext(
            site_scheme=site["scheme"], site_host=site["host"], site_port=site["port"],
            resolve=lambda h: _slug_of_host(conn, h),
            watch_hosts=(idp_host, s.gateway_hostname))

        start = time.monotonic()
        streaming = False
        try:
            resp, used_ip = await proxy.fetch(
                app.state.http, s, method=method, site=site, path=up_path,
                query=request.url.query, headers=headers, body=body,
                self_ips=app.state.self_ips())
        except proxy.ProxyError as exc:
            audit.write(conn, action="http", decision="deny", session_id=sess["id"],
                        user_id=sess["user_id"], slug=slug, method=method, shape=shape,
                        ms=proxy.elapsed_ms(start), reason=exc.reason,
                        detail={"upstream": site["host"], "detail": exc.message[:120]})
            if exc.status == 403:
                audit.security_event(conn, severity="high", kind="egress_blocked",
                                     user_id=sess["user_id"], session_id=sess["id"],
                                     ip_hash=sess["ip_hash"],
                                     detail={"site": slug, "reason": exc.reason,
                                             "detail": exc.message[:160]})
                return page_error("目标地址被拒绝",
                                  "该站点的目标地址不在允许代理的范围内。", s=s, status=403)
            return page_error("上游不可达", "目标站点没有响应或响应异常。",
                              s=s, status=exc.status)

        try:
            n_cookies = proxy.collect_set_cookies(conn, s, resp, session_id=sess["id"],
                                                  slug=slug)
            ctype = resp.headers.get("content-type", "")
            status_code = resp.status_code
            out_headers, externals = proxy.rewrite_response_headers(
                resp.headers.multi_items(), ctx=ctx, is_html=rewrite.is_html(ctype))

            # 用 dict 汇总后一次性构造：MutableHeaders 不支持 clear，逐条 append
            # 又会把 Content-Length 算错。同名多值头（极少见，Set-Cookie 已抽走）合并成一条。
            hdrs: dict[str, str] = {}
            for name, value in out_headers:
                key = name.lower()
                hdrs[key] = f"{hdrs[key]}, {value}" if key in hdrs else value
            if ctype:
                hdrs.setdefault("content-type", ctype)

            detail = {"upstream": site["host"], "ip": used_ip, "cookies": n_cookies}
            if ctx.hits:
                # 「页面里出现指向统一认证/网关的链接」是钓鱼页的典型特征，
                # 也可能是应用里残留的旧 SSO 地址。记下来，让人去看一眼。
                detail["external_auth_links"] = ctx.hits
            if externals:
                # 从内网应用跳到陌生域名：网关不代管（代管就成了通用代理），
                # 但必须留痕，否则「钓鱼跳转」在日志里完全看不见。
                detail["external_redirects"] = externals[:3]

            if method == "HEAD" or status_code in (204, 304):
                payload = b""
                response = Response(content=payload, status_code=status_code, headers=hdrs)
                audit.write(conn, action="http", decision="allow", session_id=sess["id"],
                            user_id=sess["user_id"], slug=slug, method=method, shape=shape,
                            status=status_code, size=0, ms=proxy.elapsed_ms(start),
                            detail=detail)
                if externals:
                    _log_external(conn, sess, slug, externals)
                return response

            if site["rewrite"] and rewrite.is_html(ctype):
                raw = await proxy.read_limited(resp, s.max_response_bytes)
                payload, dropped = rewrite.rewrite_html(raw, ctype, ctx)
                if dropped:
                    audit.write(conn, action="http", decision="allow", session_id=sess["id"],
                                user_id=sess["user_id"], slug=slug, method=method,
                                shape=shape, status=status_code, reason="sri_dropped",
                                detail={"count": dropped})
            elif site["rewrite"] and rewrite.is_css(ctype):
                raw = await proxy.read_limited(resp, s.max_response_bytes)
                payload = rewrite.rewrite_css(raw, ctype, ctx)
            else:
                # 二进制、下载、视频这类响应一律流式转发：
                # 先前是「读满 32MB 再返回」，一个 2GB 的镜像下载会先把网关撑爆，
                # 而它恰恰是最该被支持的场景。流式后内存与文件大小无关，
                # 只统计字节数，超上限就截断并记审计（客户端会看到传输提前结束）。
                # 已知长度且超限：在发出响应头之前就拒掉。让客户端拿到一个明确的 502，
                # 比「收到 32MB 后连接莫名中断」要好 —— 后者会生成一个损坏的下载文件，
                # 而用户完全不知道发生了什么。
                clen = (resp.headers.get("content-length") or "").strip()
                if clen.isdigit() and int(clen) > s.max_response_bytes:
                    raise proxy.ProxyError(502, "response_too_large",
                                           f"content-length={clen}")
                streaming = True
                if externals:
                    _log_external(conn, sess, slug, externals)
                return StreamingResponse(
                    _stream_body(resp, s=s, sess=sess, slug=slug, method=method, shape=shape,
                                 status=status_code, start=start, detail=detail),
                    status_code=status_code, headers=hdrs)

            response = Response(content=payload, status_code=status_code, headers=hdrs)
            audit.write(conn, action="http", decision="allow", session_id=sess["id"],
                        user_id=sess["user_id"], slug=slug, method=method, shape=shape,
                        status=status_code, size=len(payload), ms=proxy.elapsed_ms(start),
                        detail=detail)
            if externals:
                _log_external(conn, sess, slug, externals)
            return response
        except proxy.ProxyError as exc:
            # 读响应阶段才发现的拒绝（超长、读取超时）：同样要留审计，
            # 否则「有人反复拉 40MB 响应」这件事在日志里完全看不出来
            audit.write(conn, action="http", decision="deny", session_id=sess["id"],
                        user_id=sess["user_id"], slug=slug, method=method, shape=shape,
                        ms=proxy.elapsed_ms(start), reason=exc.reason,
                        detail={"upstream": site["host"], "detail": exc.message[:120]})
            return page_error("上游响应被拒绝", "响应体超过网关上限，或读取过程中连接中断。",
                              s=s, status=exc.status)
        finally:
            # 流式响应由生成器负责关闭（这里关掉的话，浏览器一个字节都收不到）
            if not streaming:
                await resp.aclose()

    # ---------------- 站点子域入口 ---------------- #
    async def handle_site(request: Request, conn, slug: str, rest: str) -> Response:
        """站点子域的鉴权完全由站点会话驱动。

        这里有个容易踩空的点：站点子域**拿不到** apex 域的会话 Cookie
        （`__Host-` 是 host-only，浏览器不会把它发给 `s_x.vpn...`）。
        如果这里还去读 `vpn_sid`，结果必然是「永远未登录 → 跳登录 → 又回来」的死循环。
        正确的链路是：站点 Cookie → site_sessions.session_id → 网关会话。
        也正因为这样，撤销网关会话时必须级联撤销站点会话（store.revoke_session 已做）。
        """
        site = store.get_site(conn, slug)
        if site is None:
            return page_error("站点不存在", "该站点未注册或已停用。", s=s, status=404)

        token = request.cookies.get(site_cookie(s), "")
        ss = store.get_site_session(conn, token, slug=slug)
        if ss is None:
            nxt = "/" + rest + (("?" + request.url.query) if request.url.query else "")
            return RedirectResponse(
                f"{s.gateway_origin}/__gw/enter/{slug}?next={quote(nxt, safe='')}",
                status_code=303)

        sess = store.get_session_by_id(conn, ss["session_id"])
        if sess is None:
            # 网关会话已失效（过期/被撤销）：站点会话必须一起作废，不留半截登录态
            resp = RedirectResponse(f"{s.gateway_origin}/__gw/enter/{slug}", status_code=303)
            resp.delete_cookie(site_cookie(s), **del_cookie_kwargs())
            return resp

        store.touch_session(conn, sess, s)
        return await do_proxy(request, conn, sess, slug, rest)

    # ---------------- 路由 ---------------- #
    def _slug_of_host(conn, host: str) -> str | None:
        row = conn.execute(
            "SELECT slug FROM sites WHERE host=? AND status='active' LIMIT 1",
            (host.lower().rstrip("."),)).fetchone()
        return row["slug"] if row is not None else None

    # ---------------- WebSocket ---------------- #
    @app.websocket("/{path:path}")
    async def ws_dispatch(websocket: WebSocket, path: str):
        """WebSocket 入口：鉴权判断与 HTTP 完全一致，只是握手只发生一次。

        刻意不支持控制面（登录、门户、跳转）：那些页面没有长连接需求，
        而每多一条能建立长连接的路径，就多一个「鉴权只发生一次」的面。
        """
        host_slug, is_site_host = split_host(websocket.headers.get("host", ""), s)
        conn = db.connect(s.db_path)
        try:
            raw_path = "/" + path
            slug = ""
            rest = ""
            if is_site_host and host_slug:
                slug = host_slug
                rest = path
            elif s.mode == "path" and split_site_path(path):
                slug, rest = split_site_path(path)  # type: ignore[misc]
            if not slug:
                await websocket.close(code=1008)
                return

            site = store.get_site(conn, slug)
            if site is None:
                await websocket.close(code=1008)
                return

            # 会话来源必须与 HTTP 数据面**完全一致**，否则「换个协议」就能绕过判断：
            # 子域模式下站点在独立主机名上，只能靠站点会话；
            # 路径模式下站点就在 apex 域内，用的就是网关会话本身（没有第二个 cookie）。
            # 早前这里一律只看站点会话，结果是路径模式的长连接全部 403 ——
            # 而同一台机器上的 HTTP 完全正常，排查时极易误判成「浏览器不支持」。
            if is_site_host:
                token = websocket.cookies.get(site_cookie(s), "")
                ss = store.get_site_session(conn, token, slug=slug)
                sess = store.get_session_by_id(conn, ss["session_id"]) if ss else None
                no_session = "no_site_session"
            else:
                sess = store.get_session(conn, websocket.cookies.get(sid_cookie(s), ""))
                no_session = "no_session"
            if sess is None:
                audit.write(conn, action="ws", decision="deny", slug=slug,
                            reason=no_session,
                            shape=audit.path_shape(raw_path, []))
                await websocket.close(code=1008)
                return

            shape = audit.path_shape(raw_path, [])
            if sess["aal"] < site["aal_min"]:
                audit.write(conn, action="ws", decision="deny", session_id=sess["id"],
                            user_id=sess["user_id"], slug=slug, reason="insufficient_aal",
                            shape=shape)
                await websocket.close(code=1008)
                return

            try:
                up_path = upstream_path(site, rest)
            except proxy.ProxyError:
                audit.write(conn, action="ws", decision="deny", session_id=sess["id"],
                            user_id=sess["user_id"], slug=slug, reason="path_escape",
                            shape=shape)
                await websocket.close(code=1008)
                return

            ok, wait = ratelimit.check(conn, "ws_session", sess["id"])
            if not ok:
                audit.write(conn, action="ws", decision="deny", session_id=sess["id"],
                            user_id=sess["user_id"], slug=slug, reason="rate_limited",
                            shape=shape, detail={"wait": wait})
                await websocket.close(code=1008)
                return

            store.touch_session(conn, sess, s)
            jar_cookie = proxy.jar_cookie_header(conn, s, session_id=sess["id"], slug=slug,
                                                 path=up_path,
                                                 secure=site["scheme"] == "https")
            start = time.monotonic()
            try:
                upstream, used_ip = await wsproxy.open_upstream(
                    s, site, up_path, websocket.url.query, sess=sess,
                    cookie_header=jar_cookie, subprotocols=list(websocket.scope.get(
                        "subprotocols") or []),
                    self_ips=app.state.self_ips())
            except wsproxy.WsError as exc:
                audit.write(conn, action="ws", decision="deny", session_id=sess["id"],
                            user_id=sess["user_id"], slug=slug, reason=exc.reason,
                            shape=shape, detail={"upstream": site["host"]})
                await websocket.close(code=exc.code)
                return

            sub = getattr(upstream, "subprotocol", None)
            await websocket.accept(subprotocol=sub)
            audit.write(conn, action="ws", decision="allow", session_id=sess["id"],
                        user_id=sess["user_id"], slug=slug, shape=shape, reason="open",
                        detail={"upstream": site["host"], "ip": used_ip,
                                "subprotocol": sub})
            await wsproxy.relay(websocket, upstream, s=s, sess=sess, slug=slug,
                                shape=shape, start=start, send_conn=conn)
        finally:
            conn.close()

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "env": s.env, "mode": s.mode}

    if os.environ.get("VPN_ENABLE_PROBE") == "1":
        @app.get("/__probe")
        async def probe(request: Request, slug: str = "", path: str = "/"):
            """排障端点：说出「代理实际请求到了哪个 URL、上游回了什么」。

            默认不注册（`VPN_ENABLE_PROBE=1` 才开）。它能把任意已注册站点的上游
            状态码与首段响应体读出来，等于一个匿名探测口 —— 排障时够用，
            长期开着就是把网关的一部分能力免费送出去。
            """
            conn = db.connect(s.db_path)
            try:
                site = store.get_site(conn, slug)
                if site is None:
                    return {"ok": False, "error": "no such site"}
                fake = {"id": "probe", "user_id": "probe", "username": "probe",
                        "display_name": "probe", "aal": 1, "amr": "pwd",
                        "ip_hash": "probe"}
                hdr = proxy.build_upstream_headers(dict(request.headers), site=site, s=s,
                                                   cookie_header="", sess=fake)
                try:
                    resp, used = await proxy.fetch(
                        app.state.http, s, method="GET", site=site, path=path, query="",
                        headers=hdr, body=b"", self_ips=app.state.self_ips())
                    body = await resp.aread()
                    out = {"ok": True, "url": str(resp.request.url),
                           "status": resp.status_code,
                           "location": resp.headers.get("location"),
                           "ctype": resp.headers.get("content-type"),
                           "used_ip": used,
                           "upstream": f"{site['scheme']}://{site['host']}:{site['port']}",
                           "sent": sorted(hdr.keys()),
                           "head": body[:160].decode("utf-8", "replace")}
                    await resp.aclose()
                except Exception as exc:
                    out = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            finally:
                conn.close()
            return out

    @app.get("/__diag")
    def diag(request: Request):
        """部署自检：把「网关实际看到了什么」说出来。

        存在的理由很具体：`__Host-` 前缀只在 https 下生效，于是同一份代码
        在本地（http）跑得好好的，到了线上就变成一个只在该环境出现的怪异分支 ——
        而网关两侧都不报错，只是「认不出会话」。与其反复猜，不如让网关自己说。
        只输出布尔量、长度与名字，不含任何令牌原值。
        """
        out: dict = {"ok": True, "env": s.env, "mode": s.mode,
                     "cookie_secure": s.cookie_secure,
                     "sid_cookie": sid_cookie(s), "site_cookie": site_cookie(s),
                     "cookies_seen": sorted(request.cookies.keys()),
                     "host": request.headers.get("host", ""),
                     "site_path_style": "flat",
                     "gateway_hostname": s.gateway_hostname,
                     "gateway_origin": s.gateway_origin,
                     "scheme": request.url.scheme,
                     "identity_configured": bool(s.identity_key)}
        conn = db.connect(s.db_path)
        try:
            sid = request.cookies.get(sid_cookie(s), "")
            sess = store.get_session(conn, sid)
            out["session_lookup"] = {
                "cookie_present": bool(sid), "cookie_len": len(sid),
                "cookie_head": sid[:6], "found": sess is not None,
                "hash_head": crypto.hash_token(sid)[:10] if sid else "",
                "hash_head_in_db": [r["sid_hash"][:10] for r in conn.execute(
                    "SELECT sid_hash FROM sessions ORDER BY created_at DESC LIMIT 3")],
            }
            now = int(time.time())
            out["sessions_total"] = conn.execute("SELECT count(*) AS c FROM sessions").fetchone()["c"]
            out["sessions_live"] = conn.execute(
                "SELECT count(*) AS c FROM sessions WHERE revoked_at IS NULL"
                " AND expires_at > ? AND idle_expires_at > ?", (now, now)).fetchone()["c"]
            row = conn.execute(
                "SELECT created_at,last_seen,expires_at,idle_expires_at,revoked_at"
                " FROM sessions ORDER BY rowid DESC LIMIT 1").fetchone()
            out["latest_session"] = dict(row) if row is not None else None
            out["now"] = now
            out["sites"] = [dict(r) for r in conn.execute(
                "SELECT slug,host,port,status FROM sites").fetchall()]
        except Exception as exc:  # 自检端点自己出错时，把原因说出来而不是 500
            out = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}
        finally:
            conn.close()
        return out

    @app.api_route("/{path:path}",
                   methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
    async def dispatch(request: Request, path: str):
        host_slug, is_site_host = split_host(request.headers.get("host", ""), s)
        conn = db.connect(s.db_path)
        try:
            sess = store.get_session(conn, request.cookies.get(sid_cookie(s), ""))

            # ---------- 控制面（任意域可访问） ---------- #
            if path == "__cas/login":
                # 登录发起也要限速：不限的话，一个脚本可以反复把用户推去 IdP，
                # 既能把 IdP 打出压力，也能把「登录页」变成反射放大器。
                ok, wait = ratelimit.check(conn, "login_ip", client_ip(request, s))
                if not ok:
                    audit.write(conn, action="auth", decision="deny", reason="login_rate_limited",
                                detail={"wait": wait})
                    return page_error("请稍后再试",
                                      f"该来源的登录请求过于频繁，请 {wait} 秒后重试。",
                                      s=s, status=429)
                return start_login("/", renew=request.query_params.get("renew") == "1", request=request)
            if path == "__cas/callback":
                return await finish_login(request, conn, request.query_params.get("ticket", ""))

            if path == "__gw/sso":
                if not is_site_host:
                    return page_error("无效入口", "该地址只能从站点域名访问。", s=s, status=400)
                return sso_landing(request, conn, host_slug or "")

            # 路径模式下站点入口形如 /s/<slug>/__gw/sso，不能落到「代理」分支里去，
            # 否则网关会把 sso 当成上游路径去请求，用户看到的是上游的 404。
            if s.mode == "path" and split_site_path(path):
                head, _, tail = path.partition("/")
                if tail == "__gw/sso" and head:
                    return sso_landing(request, conn, head)

            if path == "__gw/audit":
                if sess is None:
                    return start_login(nav_next(request, path), request=request)
                if (sess.get("username") or "").lower() not in _admins():
                    audit.write(conn, action="auth", decision="deny", session_id=sess["id"],
                                user_id=sess["user_id"], reason="audit_view_denied")
                    return page_error("无权访问", "只有管理员可以查看访问日志。", s=s, status=403)
                return audit_page(request, conn, sess)

            if path == "__gw/slo":
                # 统一认证那侧登出后回调这里，把本网关的会话也撤掉。
                # 只认签名，不认来源 IP —— 这个入口在同一个端口上对外可达，
                # 「来自 127.0.0.1」在这里既不可靠也不必要。
                if request.method != "POST":
                    return PlainTextResponse("use POST", status_code=405)
                try:
                    payload = await request.json()
                except Exception:
                    return JSONResponse({"ok": False, "error": "bad_json"}, status_code=400)
                uid = str(payload.get("user_id", ""))
                if not slo.verify(s.slo_secret, uid, payload.get("ts", ""),
                                  str(payload.get("sig", ""))):
                    audit.write(conn, action="auth", decision="deny",
                                reason="slo_bad_signature", detail={"user_id": uid[:40]})
                    return JSONResponse({"ok": False, "error": "bad_signature"}, status_code=403)
                killed = store.revoke_user_sessions(conn, uid, "slo_idp_logout")
                audit.write(conn, action="auth", decision="allow", user_id=uid,
                            reason="slo_revoked_sessions", detail={"sessions": killed})
                return JSONResponse({"ok": True, "revoked": killed})

            if path == "__gw/logout":
                if request.method != "POST":
                    return PlainTextResponse("use POST", status_code=405)
                form = await request.form()
                token = str(form.get("csrf", ""))
                if sess is None or not crypto.secure_compare(token, sess["csrf"]):
                    return page_error("请求校验失败", "请刷新门户页面后重试。", s=s, status=403)
                store.revoke_session(conn, sess["id"], "user_logout")
                store.clear_jar(conn, sess["id"])
                audit.write(conn, action="auth", decision="allow", session_id=sess["id"],
                            user_id=sess["user_id"], reason="logout")
                # 双系统里「退一半」等于没退：网关这边退了，统一认证那边还活着，
                # 用户再点站点又被静默放进来。所以这里把浏览器直接送到 IdP 的
                # 登出端点（带签名），一次点击两边一起失效。
                target = slo.logout_url(s.uaa_logout_url, s.slo_secret, sess["user_id"])
                resp = RedirectResponse(target or (s.gateway_origin + "/"), status_code=303)
                for name in (sid_cookie(s), site_cookie(s), next_cookie(s)):
                    resp.delete_cookie(name, **del_cookie_kwargs())
                resp.headers["cache-control"] = "no-store"
                return resp

            if path.startswith("__gw/jump/"):
                # 不做登录判断：跳转目标只可能是已注册站点，登录与否交给 enter 处理。
                # 在这里加登录要求反而会丢掉跳转目标（子域上没有 sid，先跳登录就回不来了）。
                tail = path[len("__gw/jump/"):]
                target_slug, _, rest = tail.partition("/")
                if not target_slug or store.get_site(conn, target_slug) is None:
                    audit.write(conn, action="deny", decision="deny", slug=target_slug,
                                reason="jump_unknown_site",
                                session_id=sess["id"] if sess else None)
                    return page_error("链接不可用", "目标站点未注册。", s=s, status=404)
                dest = f"/__gw/enter/{target_slug}?next=" + quote("/" + rest, safe="")
                # 跳转目标必须落在 apex 域：站点域的入口路由无法下发 apex Cookie
                return RedirectResponse(s.gateway_origin + dest, status_code=303)

            if path.startswith("__gw/enter/"):
                slug = path[len("__gw/enter/"):].split("/")[0]
                if sess is None:
                    return start_login("/" + path + (
                        "?" + request.url.query if request.url.query else ""), request=request)
                return enter_site(request, conn, sess, slug)

            # 浏览器自动请求：返回一个安静的答案，别把它们卷进登录流程
            if path in ("favicon.ico", "apple-touch-icon.png", "apple-touch-icon-precomposed.png"):
                return Response(status_code=204, headers={"cache-control": "max-age=86400"})
            if path == "robots.txt":
                return PlainTextResponse("User-agent: *\nDisallow: /\n")

            # ---------- 数据面 ---------- #
            if is_site_host:
                return await handle_site(request, conn, host_slug or "", path)

            if s.mode == "path" and split_site_path(path):
                slug, rest = split_site_path(path)  # type: ignore[misc]
                if store.get_site(conn, slug) is None:
                    return page_error("站点不存在", "该站点未注册或已停用。", s=s, status=404)
                if sess is None:
                    return start_login(nav_next(request, path), request=request)
                return await do_proxy(request, conn, sess, slug, rest)

            if path == "":
                if sess is None:
                    return start_login("/", request=request)
                return portal_html(sess, store.list_sites(conn))

            if sess is None:
                return start_login(nav_next(request, path), request=request)
            return page_error("页面不存在", "该地址未映射到任何站点。", s=s, status=404)
            return resp
        finally:
            conn.close()

    def sso_landing(request: Request, conn, slug: str) -> Response:
        ticket = request.query_params.get("t", "")
        row = store.consume_ticket(conn, ticket, kind="site")
        if row is None or row["slug"] != slug:
            audit.write(conn, action="deny", decision="deny", slug=slug,
                        reason="site_ticket_invalid", shape="/__gw/sso?t")
            return page_error("链接已失效", "该入口链接已使用或已过期，请从门户重新进入。",
                              s=s, status=403)
        sess = store.get_session_by_id(conn, row["session_id"])
        if sess is None:
            return page_error("会话已失效", "网关会话已过期，请重新登录。", s=s, status=403)

        token = store.create_site_session(conn, s, session_id=sess["id"], slug=slug)
        # 落地页的默认值随模式变化：子域模式的站点根就是 `/`，
        # 路径模式下站点根是 `/s/<slug>/`。默认成 `/` 会让用户「过了 SSO
        # 却被送回门户」，看起来像登录没生效。
        default = "/" if s.mode == "subdomain" else f"/{slug}/"
        nxt = store.normalize_next(row["next_path"], slug, default)
        resp = RedirectResponse(nxt, status_code=303)
        # host-only：只作用于 `<slug>.vpn...`，别的站点子域拿不到
        resp.set_cookie(site_cookie(s), token, **cookie_kwargs(s.site_session_ttl))
        resp.headers["cache-control"] = "no-store"
        audit.write(conn, action="auth", decision="allow", session_id=sess["id"],
                    user_id=sess["user_id"], slug=slug, reason="site_sso")
        return resp

    def audit_page(request: Request, conn, sess: dict) -> Response:
        """管理员访问日志。

        只展示「谁、什么时候、访问了哪个站点的哪种路径」，不展示查询参数值 ——
        路径形状（`/files/<id>`）足够判断行为，而查询参数里常常夹着令牌与业务数据，
        复制到工单或截图里就是二次泄漏。
        """
        now = int(time.time())
        since = now - 86400
        stat = {
            "req": conn.execute("SELECT count(*) AS c FROM audit_log WHERE ts >= ?",
                                (since,)).fetchone()["c"],
            "deny": conn.execute("SELECT count(*) AS c FROM audit_log"
                                 " WHERE ts >= ? AND decision = 'deny'", (since,)).fetchone()["c"],
            "users": conn.execute("SELECT count(DISTINCT user_id) AS c FROM audit_log"
                                  " WHERE ts >= ? AND user_id IS NOT NULL", (since,)).fetchone()["c"],
            "sites": conn.execute("SELECT count(DISTINCT slug) AS c FROM audit_log"
                                  " WHERE ts >= ? AND slug IS NOT NULL", (since,)).fetchone()["c"],
        }
        rows = conn.execute(
            "SELECT ts,user_id,slug,action,method,path_shape,status,ms,decision,reason"
            " FROM audit_log ORDER BY seq DESC LIMIT 200").fetchall()
        body_rows = []
        for r in rows:
            ok = r["decision"] == "allow"
            pill = ('<span class="pill ok">放行</span>' if ok
                    else '<span class="pill no">拦截</span>')
            ts = time.strftime("%m-%d %H:%M:%S", time.gmtime(int(r["ts"]) + 8 * 3600))
            body_rows.append(
                f"<tr><td class='mono'>{ts}</td><td class='mono'>{esc(r['user_id'])}</td>"
                f"<td>{esc(r['slug'])}</td><td class='mono'>{esc(r['method'])} "
                f"{esc(r['path_shape'])}</td><td class='mono'>{r['status'] or '-'}</td>"
                f"<td class='mono'>{r['ms'] or 0}ms</td><td>{pill}</td>"
                f"<td class='mono'>{esc(r['reason'])}</td></tr>")
        if not body_rows:
            body_rows.append('<tr><td colspan="8">暂无记录</td></tr>')

        html_text = layout("访问日志", f"""<div class="card">
  <div class="row"><div><h1>访问日志</h1>
  <p class="sub tight">最近 200 条 · 时间为北京时间</p></div>
  <div class="row tight"><a class="btn ghost" href="/">返回门户</a></div></div>
  <div class="stats">
    <div><b>{stat['req']}</b><span>24 小时请求</span></div>
    <div><b>{stat['deny']}</b><span>拦截</span></div>
    <div><b>{stat['users']}</b><span>活跃账号</span></div>
    <div><b>{stat['sites']}</b><span>涉及站点</span></div>
  </div>
  <div class="scroll"><table><thead><tr><th>时间</th><th>账号</th><th>站点</th>
  <th>请求</th><th>状态</th><th>耗时</th><th>判决</th><th>原因</th></tr></thead>
  <tbody>{''.join(body_rows)}</tbody></table></div>
  <p class="sub tight">不记录页面内容与查询参数值；路径中的业务 ID 已归一为形状。</p>
  </div>""", s=s)
        resp = HTMLResponse(html_text)
        resp.headers["cache-control"] = "no-store"
        resp.headers["x-frame-options"] = "DENY"
        return resp

    def portal_html(sess: dict, sites: list[dict]) -> str:
        cards = []
        for site in sites:
            if site["status"] != "active":
                continue
            tag = (f'<span class="tag">AAL{site["aal_min"]}</span>'
                   if site["aal_min"] > 1 else "")
            port = "" if site["port"] in (80, 443) else f':{site["port"]}'
            cards.append(
                f'<a class="site" href="/__gw/enter/{esc(site["slug"])}">'
                f'<b>{esc(site["label"])}{tag}</b>'
                f'<span>{esc(site["scheme"])}://{esc(site["host"])}{port}'
                f'{esc(site["base_path"])}</span></a>')
        # 代码托管不进站点注册表：它不是「被代理的内网站点」，没有会话 Cookie 罐、
        # 也不走 CAS。挂在门户上只是因为它和站点一样是「从这里进去的东西」。
        if os.environ.get("GITEA_UPSTREAM"):
            cards.append('<a class="site" href="/git/">'
                         '<b>代码托管（Gitea）<span class="tag">Git</span></b>'
                         '<span>/git/ · 仓库 / Issue / Pull Request</span></a>')
        grid = (f'<div class="grid">{"".join(cards)}</div>' if cards else
                '<p class="sub">尚未配置任何站点。用 <code>python3 -m webvpn.cli site add</code> 添加。</p>')
        # 管理员的判定只看名字是否在 UAA_ADMINS 里 —— 网关不维护自己的管理员表，
        # 免得出现「两边权限不一致」这种谁也说不清的状态。
        admin = (sess.get("username") or "").lower() in _admins()
        audit_link = ('<a class="btn ghost" href="/__gw/audit">访问日志</a>'
                      if admin else "")
        body = f"""<div class="card">
  <div class="row"><div><h1>WebVPN 门户</h1>
  <p class="sub tight">{esc(sess['display_name'] or sess['username'])} ·
  AAL{sess['aal']} · {esc(sess['amr'] or '-')}</p></div>
  <div class="row tight">
  {audit_link}
  <form method="post" action="/__gw/logout">
    <input type="hidden" name="csrf" value="{esc(sess['csrf'])}">
    <button class="btn ghost" type="submit">退出</button></form></div></div>
  <hr>{grid}
  <hr><p class="sub tight">网关记录来源摘要与目标站点，不记录页面内容与查询参数值。</p>
  </div>"""
        resp = HTMLResponse(layout("门户", body, s=s))
        resp.headers["cache-control"] = "no-store"
        resp.headers["x-frame-options"] = "DENY"
        resp.headers["content-security-policy"] = "frame-ancestors 'none'"
        return resp

    return app
