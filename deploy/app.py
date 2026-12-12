"""线上单端口组合应用：统一认证挂在 /idp，网关挂在其余路径。

    https://<域名>/idp/...        → UAA（登录、授权、CAS、账号中心）
    https://<域名>/<slug>/...     → WebVPN 网关（path 模式站点入口）
    https://<域名>/__cas/...      → 网关的 CAS 回调与登录发起
    https://<域名>/               → 网关门户

两者在同一个进程里，是因为线上只给一个端口；它们彼此仍是**通过 HTTP 通信的两个系统**
（网关注册 CAS service、回调、调 serviceValidate 都是真实请求），没有走任何捷径。
这一点很重要：如果为了省事让网关直接调 UAA 的函数，联调就失去了意义。
"""
from __future__ import annotations

import os
from contextlib import AsyncExitStack
from urllib.parse import urlsplit

from . import prefix as px


class _RewritingSend:
    """包装 send：改写 UAA 出口里的绝对地址。

    只碰两类东西：`Location` 响应头，以及 text/html、javascript 响应体。
    其它一切都原样透传 —— 少改一点，就少一类「不知道为什么坏」的问题。
    """

    def __init__(self, send, *, prefix: str, own_hosts: tuple[str, ...], method: str = "GET"):
        self._send = send
        self._prefix = prefix
        self._own = own_hosts
        self._method = method.upper()
        self._mode = ""          # "" | "html" | "js"
        self._chunks: list[bytes] = []

    def _fix_headers(self, headers):
        out = []
        low = {k.lower(): v for k, v in headers}
        for key, value in headers:
            if key.lower() == b"location":
                value = px.rewrite_location(
                    value.decode("latin-1"), prefix=self._prefix,
                    own_hosts=self._own).encode("latin-1")
            out.append((key, value))
        return out, low

    async def __call__(self, message):
        kind = message["type"]
        if kind == "http.response.start":
            headers, low = self._fix_headers(message["headers"])
            ctype = low.get(b"content-type", b"").decode("latin-1").lower()
            encoded = low.get(b"content-encoding", b"")
            clen = low.get(b"content-length", b"")
            size = int(clen) if clen.isdigit() else None
            if "text/html" in ctype:
                self._mode = "html"
            elif "javascript" in ctype:
                self._mode = "js"
            if encoded or (size is not None and size > px.MAX_REWRITE_BYTES) \
                    or self._method == "HEAD":
                # 压缩过的、大到不像页面的、HEAD：不改写，也不缓冲
                self._mode = ""
            if self._mode:
                # 改写会让 body 变长（每处地址多 4 个字节），而 Content-Length 在响应头
                # 发出时就已经定死。留着它，协议层会以「content longer than
                # Content-Length」为由直接掐断连接 —— 页面空白，日志里只有一行 500。
                # 去掉它，交给 chunked 重新分帧。
                headers = [(k, v) for k, v in headers if k.lower() != b"content-length"]
            self._chunks = []
            await self._send({**message, "headers": headers})
            return

        if kind != "http.response.body":
            await self._send(message)
            return

        if not self._mode:
            await self._send(message)
            return

        self._chunks.append(message.get("body", b""))
        if message.get("more_body"):
            return
        body = b"".join(self._chunks)
        self._chunks = []
        if self._mode == "html":
            body = px.rewrite_html(body, prefix=self._prefix)
        else:
            body = px.rewrite_js(body, prefix=self._prefix)
        # 长度变了：不修正 Content-Length 会让浏览器截断页面（少几个字节就少了闭合标签）
        await self._send({"type": "http.response.body", "body": body,
                          "more_body": False})


class CombinedApp:
    def __init__(self, uaa_app, gateway_app, *, prefix: str = px.PREFIX, gitea=None):
        self.uaa = uaa_app
        self.gateway = gateway_app
        self.gitea = gitea
        self.prefix = prefix
        self.own_hosts: tuple[str, ...] = ()

    def _match(self, path: str) -> bool:
        return path == self.prefix or path.startswith(self.prefix + "/")

    async def __call__(self, scope, receive, send):
        kind = scope.get("type")
        if kind == "lifespan":
            await self._lifespan(scope, receive, send)
            return
        if kind == "websocket":
            # UAA 没有长连接端点，全部交给网关（网关自己会做站点会话校验）
            await self.gateway(scope, receive, send)
            return

        # 清空 root_path，这一步是必需的而不是防御性的。
        #
        # 线上入口（openresty）转发时会带 `X-Forwarded-Prefix`，而 uvicorn 默认
        # `proxy_headers=True` 且信任来自 127.0.0.1 的该头 —— 它会把这个前缀写进
        # scope["root_path"]。Starlette 随后用「path 减 root_path」匹配路由，于是：
        #     /s/s_demo001/       →  /          （落进门户，看起来像「登录没生效」）
        #     /s/s_demo001/inbox  →  /inbox     （落进「页面不存在」）
        # 而本地直连没有这个头，一切正常 —— 典型的「只在该环境复现」。
        # 我们的分流基于完整路径，必须让 path 保持原样。
        if scope.get("root_path"):
            scope = {**scope, "root_path": ""}

        path = scope.get("path") or "/"

        # 代码托管（/git）排在网关前面：路径模式下网关会把 /git 当成一个站点 slug，
        # 交给它只会得到「该地址未映射到任何站点」。先分流，网关就永远看不到这个前缀。
        if self.gitea is not None and self.gitea.owns(path):
            await self.gitea(scope, receive, send)
            return

        if self._match(path):
            inner = dict(scope)
            inner["path"] = path[len(self.prefix):] or "/"
            # 刻意**不**设 root_path。设成 /idp 之后，Starlette 的 Mount 会把它再拼上
            # 一段（/idp/static），而 StaticFiles 是用「path 减 root_path」来定位文件的，
            # 两者一旦对不上就去读 static/static/app.css —— 表现为所有 CSS/JS 404，
            # 页面变成无样式的纯文本，但登录功能一切正常，很容易被当成样式问题。
            inner.pop("root_path", None)
            raw = scope.get("raw_path") or path.encode()
            inner["raw_path"] = raw.decode("latin-1")[len(self.prefix):].encode("latin-1") \
                if raw.startswith(self.prefix.encode()) else inner["path"].encode()
            await self.uaa(inner, receive,
                           _RewritingSend(send, prefix=self.prefix, own_hosts=self.own_hosts,
                                          method=scope.get("method", "GET")))
            return
        await self.gateway(scope, receive, send)

    async def _lifespan(self, scope, receive, send):
        """两个子应用的 startup/shutdown 都要跑到。

        漏掉 UAA 的那一半，dummy 哈希就不会预热，第一个失败登录会比后续慢一倍 ——
        正好是我们要消除的那个时间差。
        """
        async with AsyncExitStack() as stack:
            for app in (self.uaa, self.gateway, self.gitea):
                if app is None:
                    continue
                ctx = getattr(getattr(app, "router", None), "lifespan_context", None)
                if ctx is not None:
                    await stack.enter_async_context(ctx(app))
                else:
                    # 代理类应用没有 Starlette 的 router，直接走它自己的 lifespan
                    await stack.enter_async_context(_lifespan_of(app))
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return


class _lifespan_of:
    """给没有 router 的 ASGI 应用套一个可进入的上下文。"""

    def __init__(self, application):
        self.application = application

    async def __aenter__(self):
        import asyncio

        queue_in: asyncio.Queue = asyncio.Queue()
        queue_out: asyncio.Queue = asyncio.Queue()
        self._task = asyncio.create_task(self.application(
            {"type": "lifespan"}, queue_in.get, queue_out.put))
        await queue_in.put({"type": "lifespan.startup"})
        await queue_out.get()
        return self.application

    async def __aexit__(self, *exc):
        pass


def app() -> CombinedApp:
    problems = px.self_check(px.PREFIX)
    if problems:
        raise RuntimeError("部署适配层自检失败：\n  - " + "\n  - ".join(problems))

    from uaa.app import create_app as create_uaa
    from uaa.config import load_settings as load_uaa_settings
    from webvpn.app import create_app as create_gateway
    from webvpn.config import load_settings as load_gateway_settings

    uaa_settings = load_uaa_settings()
    gateway_settings = load_gateway_settings()

    gitea = None
    gitea_upstream = os.environ.get("GITEA_UPSTREAM", "").strip()
    if gitea_upstream:
        from .gitea_proxy import GiteaProxy

        gitea = GiteaProxy(upstream=gitea_upstream, prefix="/git",
                           public_origin=os.environ.get("PUBLIC_ORIGIN", ""))

    combined = CombinedApp(create_uaa(uaa_settings), create_gateway(gateway_settings),
                           gitea=gitea)
    hosts = []
    for origin in (uaa_settings.issuer, *uaa_settings.trusted_origins):
        host = (urlsplit(origin).hostname or "").lower()
        if host and host not in hosts:
            hosts.append(host)
    combined.own_hosts = tuple(hosts)
    combined.public_origin = os.environ.get("PUBLIC_ORIGIN", "")
    return combined
