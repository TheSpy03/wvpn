"""密码学小工具：只提供网关需要的四个原语。"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def hash_token(token: str) -> str:
    """凭据类值（会话、票据、站点会话）统一哈希后入库。

    用无盐 SHA-256 而非 argon2：这些值是 256 bit 随机串，不存在字典攻击面，
    而且每次请求都要校验，KDF 会把网关自己拖死。密码才需要慢哈希。
    """
    return sha256_hex("vpn-token:" + token)


def secure_compare(a: str, b: str) -> bool:
    """常量时间比较。CSRF 之类的短值用 == 比较会泄露前缀匹配长度。"""
    return hmac.compare_digest(a.encode(), b.encode())


def hmac_hex(key: bytes, msg: str) -> str:
    return hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def new_slug() -> str:
    """站点标识：不透明、不可枚举。

    刻意不采用「加密后的目标地址」方案（网瑞达 WRD 那类做法）。原因写在这里，
    因为它是整个设计的支点：
    - 加密地址 = 保密性。密钥一旦泄露（源码硬编码、内存 dump、配置外泄），
      整套地址空间立刻变成可构造、可批量扫描的目标。
    - 随机标识 = 不存在可推导关系。即使数据库泄露，攻击者拿到的是一张清单，
      而不是一把能打开任意地址的钥匙 —— 而清单泄露至少是「已知事件」，
      可推导性泄露是「永久能力」。
    """
    return "s_" + secrets.token_hex(6)


def aead_encrypt(key: bytes, plaintext: str, *, aad: str = "") -> str:
    """AES-256-GCM，绑定 AAD。

    绑定 AAD 的意义：Cookie 值密文被从 A 行挪到 B 行时会认证失败。
    没有 AAD 时，攻击者若能写库（SQL 注入、备份恢复），可以直接把别人的
    会话 Cookie 复制到自己名下，加密完全失效。
    """
    nonce = os.urandom(12)
    blob = AESGCM(key).encrypt(nonce, plaintext.encode(), aad.encode())
    import base64

    return base64.urlsafe_b64encode(nonce + blob).decode().rstrip("=")


def aead_decrypt(key: bytes, token: str, *, aad: str = "") -> str:
    import base64

    raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    nonce, blob = raw[:12], raw[12:]
    return AESGCM(key).decrypt(nonce, blob, aad.encode()).decode()
