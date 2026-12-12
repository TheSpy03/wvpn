"""与统一身份认证之间的单点登出签名。

算法与 `uaa-portal/uaa/slo.py` 必须逐字节一致：`hex(HMAC-SHA256(secret, "user_id|ts"))`，
`secret` 是 base64url 解码后的**字节**，不是编码后的字符串。

不共享代码是刻意的 —— 两个仓库要能各自独立部署。代价是算法成为一份口头约定，
所以这里把口径写死在一个地方，改动时两边一起改；`tests/test_slo.py` 用固定的
向量把它钉住，改错一边就会被测出来。
"""
from __future__ import annotations

import hashlib
import hmac
import time

WINDOW = 300


def sign(secret: bytes, user_id: str, ts: str | int) -> str:
    return hmac.new(secret, f"{user_id}|{ts}".encode(), hashlib.sha256).hexdigest()


def verify(secret: bytes | None, user_id: str, ts: str | int, sig: str, *,
           now: int | None = None) -> bool:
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


def logout_url(base: str, secret: bytes | None, user_id: str) -> str:
    """拼出「跳到统一认证完成登出」的地址；未配置时退回空串。"""
    if not base or not secret:
        return ""
    ts = str(int(time.time()))
    sep = "&" if "?" in base else "?"
    from urllib.parse import urlencode

    return f"{base}{sep}" + urlencode({"uid": user_id, "ts": ts,
                                       "sig": sign(secret, user_id, ts)})
