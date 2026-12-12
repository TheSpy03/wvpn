"""跨系统单点登出（Single Logout）的签名与小回调。

两套系统各自持有自己的会话 Cookie：统一认证有 `__Host-uaa_sid`，WebVPN 网关有
`__Host-vpn_sid`。它们互不相识，于是出现两种「退不掉」：

1. 在统一认证点退出 → 网关的 `vpn_sid` 还在，回到站点直接又进去了；
2. 在门户点退出 → 统一认证的会话还在，网关重新要票时 CAS 静默放行，等于没退。

两边各补一条通道，方向相反、语义相同：**一方确认登出后，用共享密钥签名通知另一方**。
签名不是为了保密（user_id 本身不敏感），而是为了让「撤销别人会话」这个动作
必须有密钥才能发起 —— 把接口开在公网也不至于被人拿来踢人下线。

密钥是 base64url 编码的种子，解码后再参与 HMAC。这一点踩过坑：一端拿编码后的
字符串当密钥、另一端拿解码后的字节，两边算出来永远不一致，而报错信息只会说
「签名不匹配」，非常难查。所以签名口径写在这里，两侧都从这份实现对表。
"""
from __future__ import annotations

import hashlib
import hmac
import time

# 时间窗：允许两端时钟有 5 分钟偏差。太严会让 NTP 稍偏的机器整片失败，
# 太宽则等于给了攻击者一个长期可用的重放窗口。
WINDOW = 300


def _canonical(user_id: str, ts: str) -> bytes:
    return f"{user_id}|{ts}".encode()


def sign(secret: bytes, user_id: str, ts: str | int) -> str:
    return hmac.new(secret, _canonical(user_id, str(ts)), hashlib.sha256).hexdigest()


def verify(secret: bytes, user_id: str, ts: str | int, sig: str, *, now: int | None = None) -> bool:
    if not secret or not user_id or not sig:
        return False
    try:
        stamp = int(ts)
    except (TypeError, ValueError):
        return False
    current = int(time.time()) if now is None else now
    if abs(current - stamp) > WINDOW:
        return False
    return hmac.compare_digest(sign(secret, user_id, stamp), sig)


def notify_vpn(settings, account: str, *, timeout: float = 10.0) -> tuple[bool, str]:
    """告诉网关：`account` 在统一认证这边已经登出了，把他那边的会话也撤掉。

    `account` 是**账号名**（CAS 里流通的那个标识），不是本系统的 `usr_` 内部 ID。
    两边对同一个人的称呼必须一致，否则请求到了、验签过了，撤销却是 0 条。

    失败**不能**影响登出本身 —— 用户点退出，本地会话必须立刻失效，
    远端通知是尽力而为。但失败要留痕（返回值交给调用方写审计），
    否则「某天开始所有人都退不干净」会变成一件查不出来的事。
    """
    url = getattr(settings, "vpn_slo_url", "")
    secret = getattr(settings, "slo_secret", None)
    if not url or not secret:
        return False, "not_configured"
    ts = str(int(time.time()))
    payload = {"user_id": account, "ts": ts, "sig": sign(secret, account, ts)}
    try:
        import httpx

        with httpx.Client(timeout=timeout) as client:
            resp = client.post(url, json=payload)
        if resp.status_code != 200:
            return False, f"http_{resp.status_code}"
        return True, "ok"
    except Exception as exc:  # noqa: BLE001 —— 网络层的任何异常都只降级为「没通知到」
        return False, f"{type(exc).__name__}: {exc}"[:120]
