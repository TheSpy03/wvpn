"""把 Gitea 挂到同一个端口的 `/git` 下。

## 为什么要代理而不是直接暴露 3001

线上只开放一个端口，而且入口带着访问凭据（sharecode）—— 多开一个端口等于绕过
这层凭据。所以 Gitea 只监听 127.0.0.1:3001，对外由本文件转发。

## 为什么不需要改写响应内容

Gitea 原生支持子路径部署：`ROOT_URL = https://host/git/` 之后，它生成的
所有链接（克隆地址、静态资源、API、重定向 Location）自带 `/git` 前缀。
所以这里只要**把前缀剥掉**再转发，回来时原样送回 —— 不需要像 UAA 那样重写 HTML。

唯一的例外是 `Set-Cookie` 的 `Path`：Gitea 默认发 `Path=/`，那样它的登录
Cookie 会出现在 `/idp`、`/s_demo001` 上。虽然名字不冲突，但没有理由让一个
应用的 Cookie 跟着每个请求跑到别的系统去，所以统一改成 `Path=/git`。
"""
from __future__ import annotations

import httpx

HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host",
})

#: 客户端 → Gitea 的请求体上限（git push 会带包文件，8 MiB 只是防呆）
MAX_BODY = 64 * 1024 * 1024


class GiteaProxy:
    def __init__(self, upstream: str = "http://127.0.0.1:3001", prefix: str = "/git",
                 public_origin: str = "", timeout: float = 120.0):
        self.upstream = upstream.rstrip("/")
        self.prefix = prefix
        self.public_origin = public_origin.rstrip("/")
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(timeout, connect=10.0),
                                         follow_redirects=False, trust_env=False)

    def owns(self, path: str) -> bool:
        return path == self.prefix or path.startswith(self.prefix + "/")

    async def aclose(self) -> None:
        await self._client.aclose()

    def _fix_location(self, value: str) -> str:
        # Gitea 用 ROOT_URL 生成绝对地址，一般已经是 https://host/git/...
        # 但出错页/内部跳转可能漏出上游地址，那种情况必须换掉 —— 否则浏览器
        # 会去连 127.0.0.1:3001，用户看到的是「无法访问此网站」。
        for bad in (self.upstream, self.upstream.replace("http://", "https://")):
            if value.startswith(bad):
                return self.public_origin + self.prefix + value[len(bad):].split(self.prefix, 1)[-1]
        return value

    def _fix_set_cookie(self, value: str) -> str:
        parts = [p.strip() for p in value.split(";")]
        out = [parts[0]]
        replaced = False
        for p in parts[1:]:
            low = p.lower()
            if low.startswith("path="):
                out.append(f"Path={self.prefix}/")
                replaced = True
            elif low.startswith("domain="):
                continue          # 上游写的 Domain 在这里没有意义，去掉更安全
            else:
                out.append(p)
        if not replaced:
            out.append(f"Path={self.prefix}/")
        return "; ".join(out)

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await self.aclose()
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            # WebSocket：Gitea 只用它做通知推送。缺少它不影响 clone/push/浏览，
            # 这里如实拒绝，而不是假装升级成功然后一直挂着。
            await send({"type": "websocket.close", "code": 1011})
            return

        path = scope.get("path") or "/"
        inner = path[len(self.prefix):] or "/"
        query = (scope.get("query_string") or b"").decode("latin-1")
        url = f"{self.upstream}{inner}" + (f"?{query}" if query else "")

        headers = []
        for key, value in scope.get("headers") or []:
            name = key.decode("latin-1")
            if name.lower() in HOP_BY_HOP:
                continue
            headers.append((name, value.decode("latin-1")))
        # 入口会注入一堆平台头（x-ags-*、authorization 等），一并剥掉：
        # 上一轮网关就是因为把它们转给了上游，被边缘当成「内部回环」路由。
        headers = [(k, v) for k, v in headers
                   if not k.lower().startswith(("x-ags-", "x-cube-", "x-wb-", "x-agentwall-",
                                                "x-forwarded-prefix", "x-real-ip",
                                                "authorization"))]

        body = bytearray()
        while True:
            message = await receive()
            body.extend(message.get("body", b""))
            if len(body) > MAX_BODY:
                await send({"type": "http.response.start", "status": 413,
                            "headers": [(b"content-type", b"text/plain; charset=utf-8")]})
                await send({"type": "http.response.body",
                            "body": "请求体过大，已拒绝".encode()})
                return
            if not message.get("more_body"):
                break

        request = self._client.build_request(scope.get("method", "GET"), url,
                                             headers=headers, content=bytes(body))
        try:
            response = await self._client.send(request, stream=True)
        except Exception as exc:  # noqa: BLE001
            message = f"代码托管服务暂时不可用（{type(exc).__name__}）".encode()
            await send({"type": "http.response.start", "status": 502,
                        "headers": [(b"content-type", b"text/plain; charset=utf-8"),
                                    (b"content-length", str(len(message)).encode())]})
            await send({"type": "http.response.body", "body": message})
            return

        out_headers = []
        for name, value in response.headers.raw:
            low = name.decode("latin-1").lower()
            text = value.decode("latin-1")
            if low in HOP_BY_HOP or low == "content-length":
                continue
            if low == "location":
                text = self._fix_location(text)
            elif low == "set-cookie":
                text = self._fix_set_cookie(text)
            out_headers.append((name, text.encode("latin-1")))

        await send({"type": "http.response.start", "status": response.status_code,
                    "headers": out_headers})
        try:
            async for chunk in response.aiter_raw():
                if chunk:
                    await send({"type": "http.response.body", "body": chunk,
                                "more_body": True})
        finally:
            await response.aclose()
        await send({"type": "http.response.body", "body": b"", "more_body": False})
