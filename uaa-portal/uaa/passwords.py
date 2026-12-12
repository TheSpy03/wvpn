"""口令存储与策略。

为什么不是「直接 argon2(password)」：
- 加 pepper（HMAC 前置）后，攻击者即使拿到整个数据库也无法离线爆破 ——
  pepper 在 KMS/环境变量里，不在库里。这是「防内鬼 + 防拖库」的最后一道墙。
- pepper 有版本号（pwd_pepper_kid），支持轮换而不强迫全员改密。
- 校验使用恒时比较；用户不存在时也执行一次等价的 dummy 计算，
  使「账号不存在」与「密码错误」在响应时间上不可区分。
"""
from __future__ import annotations

import hmac
import re
import secrets
import unicodedata

from argon2 import extract_parameters, low_level
from argon2.exceptions import InvalidHashError, VerifyMismatchError, VerificationError

from .config import Settings

# 最小弱口令集（生产应外接 10 万级弱口令库，或用 HIBP k-anonymity 接口）
_WEAK = {
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "1234567890", "qwerty", "qwerty123", "abc123", "111111", "000000", "admin",
    "admin123", "administrator", "letmein", "welcome", "monkey", "dragon",
    "iloveyou", "sunshine", "princess", "football", "baseball", "master",
    "passw0rd", "p@ssw0rd", "qazwsx", "1qaz2wsx", "zxcvbnm", "asdfgh",
    "666666", "888888", "123123", "1q2w3e4r", "qwer1234", "aa123456",
    "woaini", "woaini1314", "5201314", "1314520", "a123456", "123qwe",
}

_PEPPER_MSG = b"uaa-pwd-pepper-v1"


def _prehash(pepper: bytes, password: str) -> bytes:
    # 归一化避免「同形不同码」导致的「密码正确却登不上」
    normalized = unicodedata.normalize("NFKC", password)
    return hmac.new(pepper, _PEPPER_MSG + normalized.encode("utf-8"), "sha256").digest()


def hash_password(s: Settings, password: str) -> str:
    """返回 PHC 字符串（TEXT 入库，便于迁移与人工排障）。

    argon2-cffi 的原生接口收发 bytes，这里统一在边界做编码转换，
    避免「同一列里混着 BLOB 和 TEXT」这种后期极难处理的类型漂移。
    """
    return low_level.hash_secret(
        _prehash(s.pepper, password),
        salt=secrets.token_bytes(16),
        time_cost=s.argon2_time_cost,
        memory_cost=s.argon2_memory_cost,
        parallelism=s.argon2_parallelism,
        hash_len=32,
        type=low_level.Type.ID,
    ).decode()


def _as_str(stored: str | bytes) -> str:
    return stored.decode() if isinstance(stored, bytes) else stored


def _as_bytes(stored: str | bytes) -> bytes:
    return stored.encode() if isinstance(stored, str) else stored


def _params_changed(s: Settings, stored: str) -> bool:
    """按字段比较而非对象相等。

    argon2-cffi 的 Parameters 对象带有额外字段（如 version），直接用 != 比较会
    永远判定「参数已变」，导致每次登录都重算一次哈希 —— 既浪费 CPU，
    又让 pwd_updated_at 失去意义，还会掩盖真正的参数升级。
    """
    try:
        p = extract_parameters(_as_str(stored))
    except Exception:
        return True
    return (p.time_cost, p.memory_cost, p.parallelism, p.hash_len, p.type) != (
        s.argon2_time_cost, s.argon2_memory_cost, s.argon2_parallelism, 32,
        low_level.Type.ID)


def needs_rehash(s: Settings, stored: str, pepper_kid: str | None) -> bool:
    if pepper_kid and pepper_kid != s.pepper_kid:
        return True
    return _params_changed(s, stored)


def verify_password(s: Settings, stored: str | None, password: str) -> bool:
    if not stored:
        dummy_verify(s, password)
        return False
    try:
        # verify_secret 走 cffi，要求 bytes；extract_parameters 走纯 Python，要求 str。
        return low_level.verify_secret(_as_bytes(stored), _prehash(s.pepper, password),
                                       low_level.Type.ID)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# 假哈希缓存：key 是 argon2 成本参数，值是一条与任何真实账号都无关的 PHC 串。
# 用户不存在时拿它走**同一条** verify_secret 路径，使「查无此人」与「密码错误」
# 的计算量、调用栈、异常处理全都一致 —— 用 hash_secret 近似虽然成本相近，
# 但毕竟少了解码与比较两步，在大量采样下仍能测出差异。
_DUMMY: dict[tuple, str] = {}


def _dummy_hash(s: Settings) -> str:
    key = (s.argon2_time_cost, s.argon2_memory_cost, s.argon2_parallelism)
    cached = _DUMMY.get(key)
    if cached is None:
        cached = low_level.hash_secret(
            secrets.token_bytes(32), salt=secrets.token_bytes(16),
            time_cost=s.argon2_time_cost, memory_cost=s.argon2_memory_cost,
            parallelism=s.argon2_parallelism, hash_len=32, type=low_level.Type.ID,
        ).decode()
        _DUMMY[key] = cached
    return cached


def dummy_verify(s: Settings, password: str) -> None:
    """用户不存在时执行等成本计算，抹平响应时间差异（防用户枚举）。"""
    try:
        low_level.verify_secret(_as_bytes(_dummy_hash(s)), _prehash(s.pepper, password),
                                low_level.Type.ID)
    except Exception:
        pass


def password_policy(username: str, password: str, display_name: str = "") -> list[str]:
    """返回问题列表，空列表表示通过。策略取「长度优先 + 禁弱口令 + 禁身份信息」。"""
    problems: list[str] = []
    if len(password) < 12:
        problems.append("长度至少 12 个字符")
    if len(password) > 128:
        problems.append("长度不得超过 128 个字符")
    low = password.lower()
    if low in _WEAK:
        problems.append("该口令在常见弱口令库中")
    if re.fullmatch(r"(.)\1{5,}", password):
        problems.append("不得为重复字符")
    if re.fullmatch(r"\d+", password) or re.fullmatch(r"[a-zA-Z]+", password):
        problems.append("需同时包含字母、数字或符号中的至少两类")
    for token in {username.lower(), display_name.lower()}:
        if token and len(token) >= 3 and token in low:
            problems.append("不得包含账号或姓名")
            break
    if re.search(r"(19|20)\d{2}[01]\d[0-3]\d", password):
        problems.append("不得包含完整生日")
    return problems
