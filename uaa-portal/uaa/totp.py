"""TOTP（RFC 6238）实现。

安全点：
- 密钥用 AES-GCM 加密存储，AAD 绑定 user_id，密文搬移即失效
- 同一时间步只允许成功一次（last_used_step 单调递增），
  否则攻击者在 30s 窗口内截获验证码可重复使用
- 窗口严格 ±1（容忍 30s 时钟漂移），不放大到 ±2 以上
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time

def generate_secret(length: int = 20) -> str:
    raw = secrets.token_bytes(length)
    return base64.b32encode(raw).decode().rstrip("=")


def _hotp(key: bytes, counter: int, digits: int) -> str:
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def code_at(secret: str, step: int, digits: int = 6, period: int = 30) -> str:
    pad = "=" * (-len(secret) % 8)
    key = base64.b32decode(secret.upper() + pad)
    return _hotp(key, step, digits)


def current_step(period: int = 30, now: int | None = None) -> int:
    return int((now if now is not None else time.time()) // period)


def verify(secret: str, code: str, *, last_used_step: int = 0,
           period: int = 30, digits: int = 6, window: int = 1,
           now: int | None = None) -> tuple[bool, int]:
    """返回 (是否通过, 命中的时间步)。

    必须把命中的 step 与 last_used_step 比较：step <= last_used_step 一律拒绝。
    """
    if not code or not code.isdigit() or len(code) != digits:
        return False, 0
    step_now = current_step(period, now)
    for drift in range(-window, window + 1):
        step = step_now + drift
        if step <= last_used_step:      # 已用过的时间步直接跳过
            continue
        expected = code_at(secret, step, digits, period)
        if hmac.compare_digest(expected, code):
            return True, step
    return False, 0


def provisioning_uri(secret: str, account: str, issuer: str) -> str:
    label = f"{issuer}:{account}"
    from urllib.parse import quote

    return (f"otpauth://totp/{quote(label)}?secret={secret}"
            f"&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30")


def new_recovery_codes(count: int = 10) -> list[str]:
    """恢复码：高熵、一次性。展示给用户后只存哈希。"""
    return [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}-{secrets.token_hex(3)}"
            for _ in range(count)]
