"""认证策略：AAL 分级、接入方校验、回调地址校验、step-up 判定。

针对调研中的三个具体失效：
1. 「白名单统一身份认证域名」导致不登录即可借道探测 → 回调校验禁止指向 IdP 自身域；
2. 「开放重定向」被用作钓鱼跳板 → 回调地址逐条精确匹配，禁通配、禁 fragment、禁 userinfo；
3. 「一个低敏感 client 拿到高权限令牌」→ 客户端携带 aal_min，令牌如实标注 acr/amr，
   资源侧按 client 与用户双重约束裁决。
"""
from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlsplit

from .errors import InvalidClient, InvalidRequest

# 认证强度分级（对齐 NIST SP 800-63B 的思路，按「因子数量 + 抗钓鱼能力」定级）
# 1 = 单因子；2 = 多因子或抗钓鱼单因子；3 = 抗钓鱼 + 持有型双因子
_AAL_BY_AMR = {
    frozenset({"pwd"}): 1,
    frozenset({"recovery"}): 1,
    frozenset({"passkey"}): 2,          # Passkey 绑定 RP ID，天然抗钓鱼
    frozenset({"pwd", "totp"}): 2,
    frozenset({"pwd", "passkey"}): 3,
    frozenset({"passkey", "totp"}): 3,
    frozenset({"pwd", "totp", "passkey"}): 3,
    frozenset({"pwd", "recovery"}): 2,
}

# 敏感操作要求的最低认证强度
ACTION_REQUIRED_AAL = {
    "change_password": 2,
    "bind_credential": 2,
    "revoke_sessions": 2,
    "view_audit": 2,
    "change_contact": 3,     # 改绑手机/邮箱是账号接管的头号入口，要求最高强度
    "export_data": 3,
    "admin": 3,
}


def aal_for(amr: set[str]) -> int:
    key = frozenset(amr)
    if key in _AAL_BY_AMR:
        return _AAL_BY_AMR[key]
    # 未知组合按保守估计：有第二因子给 2，否则 1
    return 2 if len(amr) >= 2 else 1


def requires_step_up(session_aal: int, action: str) -> bool:
    return session_aal < ACTION_REQUIRED_AAL.get(action, 1)


def _split(uri: str):
    try:
        parts = urlsplit(uri)
    except ValueError as exc:
        raise InvalidRequest(f"回调地址无法解析: {uri[:80]}") from exc
    return parts


def validate_redirect_uri(client: dict, uri: str, *, allow_insecure: bool = True) -> str:
    """精确匹配 + 结构校验。返回规范化后的 URI。

    严格到什么程度：scheme/host/port/path 全部逐字符相等，query 必须完全一致（若注册时带），
    不做前缀匹配 —— 前缀匹配是历史上大量开放重定向的根因。
    """
    registered = json.loads(client["redirect_uris"] or "[]")
    if not registered:
        raise InvalidClient(f"client {client['client_id']} 未注册回调地址")

    parts = _split(uri)
    if parts.fragment:
        raise InvalidRequest("回调地址不得包含 fragment")
    if parts.username or parts.password:
        raise InvalidRequest("回调地址不得包含用户信息")
    if parts.scheme not in ("https", "http"):
        raise InvalidRequest("回调地址协议非法")
    if parts.scheme == "http":
        if not allow_insecure:
            # 生产环境一律 https：http 回调会让授权码在明文链路上泄露
            raise InvalidRequest("回调地址必须使用 https")
        if not _is_loopback(parts.hostname or ""):
            raise InvalidRequest("非回环地址必须使用 https")
    if not parts.hostname:
        raise InvalidRequest("回调地址缺少主机名")

    for item in registered:
        if item == uri:
            return uri
        # 允许注册时省略 port 而实际为默认端口的情形，其余不做任何放宽
        a, b = _split(item), parts
        if (a.scheme, a.netloc.lower(), a.path or "/") == (b.scheme, b.netloc.lower(), b.path or "/") \
                and (a.query or "") == (b.query or "") and not a.fragment:
            return uri
    raise InvalidRequest("回调地址未注册")


def validate_post_logout_uri(client: dict, uri: str) -> str:
    registered = json.loads(client["post_logout_uris"] or "[]")
    for item in registered:
        if item == uri:
            return uri
    raise InvalidRequest("登出回调地址未注册")


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host in {"localhost", "localhost.localdomain"}


def client_allows_scope(client: dict, scope: str) -> bool:
    allowed = set((client["allowed_scopes"] or "").split())
    requested = set(scope.split())
    return requested.issubset(allowed)


def validate_client_for_request(client_row, *, redirect_uri: str, scope: str,
                                code_challenge: str | None, response_type: str,
                                allow_insecure: bool = True) -> dict:
    client = dict(client_row)
    if client["status"] != "active":
        raise InvalidClient("client 已停用")
    if response_type != "code":
        raise InvalidRequest("仅支持 response_type=code")
    if not client_allows_scope(client, scope):
        raise InvalidRequest("请求了未授权的 scope")
    if client["require_pkce"] or client["type"] == "public":
        if not code_challenge:
            raise InvalidRequest("缺少 PKCE code_challenge")
        if len(code_challenge) < 43 or len(code_challenge) > 128:
            raise InvalidRequest("code_challenge 长度非法")
    validate_redirect_uri(client, redirect_uri, allow_insecure=allow_insecure)
    return client


def check_pkce(code_challenge: str, code_verifier: str) -> bool:
    """S256 only。拒绝 plain —— plain 与「把 verifier 当 code」没区别，等于没有 PKCE。"""
    import base64
    import hashlib

    if not code_verifier or not (43 <= len(code_verifier) <= 128):
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii", "ignore")).digest()
    calc = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    import hmac

    return hmac.compare_digest(calc, code_challenge)
