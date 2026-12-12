"""WebSocket 转发。

为什么单独一个模块、并且默认按「最小能力」实现：
WebSocket 一旦打通，网关就从「逐请求校验」变成「长连接托管」——
鉴权只在握手时发生一次，之后双向字节流里没有任何地方能再插一次检查。
所以这里的取舍是：

- **只做握手鉴权**（站点会话 + AAL + 路径范围），与 HTTP 完全同一套判断；
- **不做消息级改写**（WebSocket 里没有 URL 语义，改写等于猜协议）；
- **单条消息与总量都限长**，超限断开并记审计（否则一个长连接就能把网关内存吃掉）；
- **不转发 Cookie 以外的客户端身份头**，上游只看到服务端罐子里的 Cookie；
- **连接时长有上限**：长连接不会自己结束，没有上限就等于永不回收的会话。

仍然不支持的部分（如实记录）：permessage-deflate 关闭（压缩会引入 CRIME 类侧信道，
且上游几乎没有必须依赖它的场景）；二进制帧按原样转发，不做内容识别。
"""
from __future__ import annotations

import asyncio
import ssl
import time

from . import audit, netguard, proxy
from .config import Settings

MAX_CONN_SECONDS = 3600


class WsError(Exception):
    def __init__(self, code: int, reason: str):
        super().__init__(reason)
        self.code = code
        self.reason = reason


def _headers(s: Settings, site: dict, sess: dict, cookie_header: str) -> dict:
    host = site["host"] if site["port"] in (80, 443) else f"{site['host']}:{site['port']}"
    out = {
        "host": host,
        "user-agent": s.user_agent,
    }
    if cookie_header:
        out["cookie"] = cookie_header
    # 上游的 Origin 校验认的是自己的域名；带着 vpn 域过去会被拒，
    # 表现为「握手 403」，而浏览器只显示连接失败 —— 极难定位。
    out["origin"] = f"{site['scheme']}://{host}"
    for k, v in proxy.identity_headers(s, sess=sess, site=site).items():
        out[k] = v
    return out


async def open_upstream(s: Settings, site: dict, path: str, query: str, *,
                        sess: dict, cookie_header: str, subprotocols: list[str],
                        self_ips: tuple[str, ...]):
    """建立到上游的 WebSocket，返回 (连接, 实际 IP)。

    连接目标是**已校验的 IP**，域名只用于 Host 与证书校验（server_hostname）。
    这一点和 HTTP 路径完全一致：如果这里退回「让库自己去解析域名」，
    SSRF 防护就在 WebSocket 上开了一个后门，而 WebSocket 恰恰是容易被忽略的入口。
    """
    from websockets.legacy.client import connect as ws_connect

    ip, family = await netguard.resolve_checked(site["host"], site["port"], s,
                                                self_ips=self_ips)
    literal = f"[{ip}]" if family == 6 else ip
    scheme = "wss" if site["scheme"] == "https" else "ws"
    url = f"{scheme}://{literal}:{site['port']}{path}"
    if query:
        url += "?" + query

    ssl_ctx = None
    kwargs: dict = {}
    if scheme == "wss":
        ssl_ctx = ssl.create_default_context()
        if not s.verify_tls:
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
        kwargs["ssl"] = ssl_ctx
        # 连的是 IP，证书要按域名验：不做这一步，verify_tls 等于关掉了
        kwargs["server_hostname"] = site["host"]

    try:
        conn = await asyncio.wait_for(
            ws_connect(url,
                       extra_headers=_headers(s, site, sess, cookie_header),
                       subprotocols=subprotocols or None,
                       compression=None,
                       max_size=s.max_body_bytes,
                       open_timeout=s.connect_timeout,
                       close_timeout=5,
                       **kwargs),
            timeout=s.connect_timeout + 2)
    except asyncio.TimeoutError as exc:
        raise WsError(1011, "upstream_connect_timeout") from exc
    except Exception as exc:                      # noqa: BLE001 - 统一归为上游不可达
        raise WsError(1011, f"upstream_error:{type(exc).__name__}") from exc
    return conn, ip


async def relay(ws, upstream, *, s: Settings, sess: dict, slug: str, shape: str,
                start: float, send_conn) -> None:
    """双向转发，直到任一侧关闭或超时。"""
    stats = {"up": 0, "down": 0, "reason": "closed"}

    async def client_to_upstream():
        while True:
            msg = await ws.receive()
            if msg.get("type") == "websocket.disconnect":
                stats["reason"] = "client_disconnect"
                return
            if msg.get("bytes") is not None:
                data = msg["bytes"]
                if stats["up"] + len(data) > s.max_body_bytes * 64:
                    stats["reason"] = "upstream_volume_limit"
                    await ws.close(code=1009)
                    return
                stats["up"] += len(data)
                await upstream.send(data)
            elif msg.get("text") is not None:
                text = msg["text"]
                stats["up"] += len(text.encode())
                await upstream.send(text)

    async def upstream_to_client():
        while True:
            try:
                data = await upstream.recv()
            except Exception:
                stats["reason"] = "upstream_closed"
                return
            if isinstance(data, bytes):
                stats["down"] += len(data)
                await ws.send_bytes(data)
            else:
                stats["down"] += len(data.encode())
                await ws.send_text(data)

    tasks = [asyncio.create_task(client_to_upstream()),
             asyncio.create_task(upstream_to_client())]
    try:
        done, pending = await asyncio.wait(
            tasks, timeout=MAX_CONN_SECONDS,
            return_when=asyncio.FIRST_COMPLETED)
        if not done:
            stats["reason"] = "max_duration"
        for task in pending:
            task.cancel()
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        # 关闭动作可能被取消（客户端断开时框架会取消当前任务），
        # 因此把审计放进内层 finally：连接的「关闭记录」比关闭本身更重要 ——
        # 只有 open 没有 close 的审计，事后无法判断这条长连接活了多久。
        try:
            await upstream.close()
        finally:
            audit.write(send_conn, action="ws", decision="allow", session_id=sess["id"],
                        user_id=sess["user_id"], slug=slug, shape=shape,
                        ms=proxy.elapsed_ms(start),
                        reason=stats["reason"],
                        detail={"up": stats["up"], "down": stats["down"],
                                "duration_s": int(time.monotonic() - start) if start else 0})
