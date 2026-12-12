"""上游转发：一次请求从「用户点了一下」到「字节回到浏览器」的完整路径。

顺序是有讲究的，任何一步提前或推后都会留下漏洞：

    方法/端口校验 → 解析并校验出口 IP → 用该 IP 建连（域名只用于 Host/SNI）
    → 注入服务端 Cookie 罐 → 读响应（限长）→ 抽走 Set-Cookie → 改写 Location
    → 改写 HTML/CSS → 覆盖安全响应头

其中「用已校验的 IP 建连」是 SSRF 防护的实质。只要域名还在连接阶段被二次解析，
前面所有校验都只是建议。
"""
from __future__ import annotations

import time

import httpx

from . import netguard, rewrite, store
from .config import Settings

# 允许转发的方法。TRACE 会回显请求（含 Cookie）；CONNECT 会让网关退化成一个
# 通用隧道 —— 那等于把「应用层可达」重新变回「网络层可达」。
ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})

HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length",
    "cookie", "cookie2", "set-cookie",
})

# 客户端自带的来源信息一律剥离：上游若信任 X-Forwarded-For，客户端就能伪造
# 任意来源 IP，从而绕过基于 IP 的访问控制或把攻击溯源指向别人。
SPOOFABLE = frozenset({
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-prefix",
    "x-real-ip",
    "forwarded", "true-client-ip", "cf-connecting-ip", "x-client-ip",
})

# 托管平台与边缘节点注入的头：描述的是「这个请求怎么被送到网关的」，与上游应用无关。
#
# 必须剥离，理由不是洁癖，而是两个真实后果：
#   1) 泄漏凭据。平台会在 `authorization` 里塞自己的访问令牌、在 `x-wb-share-code`
#      里塞入口凭据 —— 它们被原样转发给内网应用，等于把网关的通行证交给了上游。
#   2) 被边缘再次当成路由指令。`x-ags-internal-port: 3000` 会让请求重新回到网关
#      自己的端口，形成「网关代理自己」的闭环：上游 303 回登录页，浏览器无限跳登录，
#      而网关日志里只看到一条正常的 200/303 —— 这类故障靠读代码是找不到的。
INFRA_PREFIXES = ("x-ags-", "x-cube-", "x-wb-", "x-agentwall-", "x-stgw-",
                  "x-vtoa-", "x-b3-")
INFRA_EXACT = frozenset({
    "b3", "traceparent", "tracestate", "x-client-proto", "x-client-proto-ver",
    "x-client-ip", "x-original-host", "cdn-loop",
})

# 上游下发的这些头必须丢掉：它们会把浏览器带去别处、或让我们的改写失效
STRIP_RESPONSE = frozenset({
    "content-security-policy", "content-security-policy-report-only",
    "public-key-pins", "public-key-pins-report-only", "expect-ct",
    "clear-site-data", "alt-svc", "nel", "report-to", "reporting-endpoints",
    "strict-transport-security", "server-timing", "x-aspnet-version",
    "x-powered-by", "via",
})

SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "SAMEORIGIN",
    # 只做两件不会破坏兼容性的事：禁止被第三方框架嵌入（防点击劫持），
    # 禁止 object/embed（插件是绕过同源策略的老路）。
    # 不写 default-src：老系统普遍依赖内联脚本与外部 CDN，收紧了页面直接白屏，
    # 而白屏的后果是用户要求关掉网关 —— 安全措施把用户推向更不安全的路径。
    "content-security-policy": "frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
}


class ProxyError(Exception):
    def __init__(self, status: int, reason: str, message: str = ""):
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.message = message


# 网关自己注入的身份头前缀。客户端带来的同名头一律丢弃：
# 否则「网关注入身份」这件事会变成「客户端自己声明身份」，
# 比不注入更危险 —— 上游会以为这是网关担保的。
IDENTITY_PREFIX = "x-webvpn-"


def identity_headers(s: Settings, *, sess: dict, site: dict) -> dict:
    """给上游的「谁在访问」证明。

    解决的问题：网关是反向代理，上游看到的源 IP 永远是网关自己。
    若上游按「源 IP 在白名单内」放行，等于任何登录用户都能访问全部内容 ——
    这是 SELF_REVIEW 里 R6 记录的问题，靠认证头而不是 IP 才能解。

    形式是 HMAC(key, 身份字段)，带时间戳。上游只需持有同一个 key 就能离线校验，
    不需要回调网关（避免把网关做成每次请求都要问的瓶颈与单点）。
    """
    if not s.identity_key:
        return {}
    import time as _t

    from .crypto import hmac_hex

    ts = str(int(_t.time()))
    username = sess.get("username", "")
    user_id = sess.get("user_id", "")
    aal = str(sess.get("aal", 1))
    slug = site["slug"]
    sig = hmac_hex(s.identity_key, f"{username}|{user_id}|{aal}|{slug}|{ts}")
    return {
        "x-webvpn-user": username,
        "x-webvpn-user-id": user_id,
        "x-webvpn-aal": aal,
        "x-webvpn-site": slug,
        "x-webvpn-ts": ts,
        "x-webvpn-sig": sig,
    }


def build_upstream_headers(request_headers: dict, *, site: dict, s: Settings,
                           cookie_header: str, sess: dict | None = None) -> dict:
    out: dict[str, str] = {}
    for name, value in request_headers.items():
        low = name.lower()
        if low in HOP_BY_HOP or low in SPOOFABLE or low in INFRA_EXACT \
                or low.startswith(IDENTITY_PREFIX) or low.startswith(INFRA_PREFIXES):
            continue
        if low == "authorization":
            # 默认不透传。线上入口会在这一头上放**平台自己的**访问令牌，
            # 原样转发等于把网关背后的凭据交给每一个被代理的应用；
            # 而「用户为某个应用单独配的凭据」是少数场景，需要显式打开开关。
            if s.forward_authorization:
                out[name] = value
            continue
        out[name] = value

    out["host"] = site["host"] if site["port"] in (80, 443) else f"{site['host']}:{site['port']}"
    out["user-agent"] = s.user_agent
    if cookie_header:
        out["cookie"] = cookie_header
    if sess is not None:
        out.update(identity_headers(s, sess=sess, site=site))

    # Referer/Origin 换回上游视角：上游的防盗链与 CSRF 校验认的是自己的域名，
    # 带着 vpn 域名过去会被拒，表现为「登录后立刻退登」这类难查的故障。
    up_origin = f"{site['scheme']}://{out['host']}"
    if "referer" in {k.lower() for k in out}:
        for k in list(out):
            if k.lower() == "referer":
                ref = out.pop(k)
                tail = ref.split("://", 1)[1] if "://" in ref else ""
                tail = tail[tail.find("/"):] if "/" in tail else "/"
                out["referer"] = up_origin + tail
    for k in list(out):
        if k.lower() == "origin":
            out.pop(k)
            out["origin"] = up_origin
    return out


def rewrite_response_headers(headers, *, ctx: rewrite.RewriteContext,
                             is_html: bool) -> tuple[list[tuple[str, str]], list[str]]:
    """返回 (响应头, 被原样放行的外部跳转目标)。

    外部跳转不代管：把任意地址套上网关前缀，网关就成了通用代理，攻击者构造
    一个链接就能借它的出口访问任意外部地址。但也不能当没看见 ——
    从「已登录的内网应用」跳到陌生域名，是钓鱼的典型形态，必须留痕。
    """
    out: list[tuple[str, str]] = []
    external: list[str] = []
    for name, value in headers:
        low = name.lower()
        if low in STRIP_RESPONSE or low in ("set-cookie", "content-length", "content-encoding"):
            continue
        if low == "location":
            mapped = rewrite.absolutize_location(value, ctx)
            if mapped == value and "://" in value:
                external.append(value)
            out.append((name, mapped))
            continue
        if low == "access-control-allow-origin" and value == "*":
            # 通配的 CORS 头配合我们注入的凭据会变成「任意站点可读」
            continue
        out.append((name, value))
    for name, value in SECURITY_HEADERS.items():
        out.append((name, value))
    if is_html:
        # 带会话的页面不进缓存：共享终端的下一位用户按「后退」就能看到上一位的页面
        out.append(("cache-control", "no-store, must-revalidate"))
    if external:
        # 给浏览器侧/网关运营一个可观测信号（不拦，因为拦了会破坏真实的外部跳转业务）
        out.append(("x-webvpn-external-redirect", "1"))
    return out, external


async def fetch(client: httpx.AsyncClient, s: Settings, *, method: str, site: dict,
                path: str, query: str, headers: dict, body: bytes,
                self_ips: tuple[str, ...]) -> tuple[httpx.Response, str]:
    """发起上游请求，返回 (response, 实际连接的 IP)。

    调用方必须 `await resp.aclose()`。
    """
    if method not in ALLOWED_METHODS:
        raise ProxyError(405, "method_not_allowed")
    if len(body) > s.max_body_bytes:
        raise ProxyError(413, "body_too_large")

    try:
        ip, family = await netguard.resolve_checked(site["host"], site["port"], s,
                                                   self_ips=self_ips)
    except netguard.EgressDenied as exc:
        raise ProxyError(403, exc.reason, exc.detail) from exc

    host_literal = f"[{ip}]" if family == 6 else ip
    url = f"{site['scheme']}://{host_literal}:{site['port']}{path}"
    if query:
        url += "?" + query

    # URL 里放的是 IP，Host 头与 SNI 用原域名：连接目标由校验结果决定，
    # 域名只用来告诉上游「你想访问谁」以及校验证书。
    extensions = {"sni_hostname": site["host"]} if site["scheme"] == "https" else {}
    # 直接构造 Request，而不是 client.build_request：
    # build_request 会把客户端自带的 cookie jar merge 进请求头。那个 jar 是所有用户、
    # 所有站点共用的，上游只要下发一次 Set-Cookie，就会被自动带给下一个用户 ——
    # 一个进程级的跨用户 Cookie 泄露。网关的 Cookie 只应来自服务端罐子。
    req = httpx.Request(method, url, headers=headers,
                        content=body if body else None, extensions=extensions)
    try:
        resp = await client.send(req, stream=True)
    except httpx.ConnectTimeout as exc:
        raise ProxyError(504, "upstream_connect_timeout") from exc
    except httpx.ReadTimeout as exc:
        raise ProxyError(504, "upstream_read_timeout") from exc
    except httpx.HTTPError as exc:
        raise ProxyError(502, "upstream_error", type(exc).__name__) from exc
    return resp, ip


async def read_limited(resp: httpx.Response, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in resp.aiter_bytes():
        total += len(chunk)
        if total > limit:
            raise ProxyError(502, "response_too_large")
        chunks.append(chunk)
    return b"".join(chunks)


def collect_set_cookies(conn, s: Settings, response: httpx.Response, *,
                        session_id: str, slug: str) -> int:
    n = 0
    for header in response.headers.get_list("set-cookie"):
        if store.put_set_cookie(conn, s, session_id=session_id, slug=slug, header=header):
            n += 1
    return n


def jar_cookie_header(conn, s: Settings, *, session_id: str, slug: str, path: str,
                      secure: bool) -> str:
    return store.cookies_for(conn, s, session_id=session_id, slug=slug,
                             path=path, secure=secure)


def elapsed_ms(start: float) -> int:
    return int((time.monotonic() - start) * 1000)
