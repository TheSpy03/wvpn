"""CAS 客户端。

只有两个动作：跳过去登录、拿 ticket 回来校验。但每个动作都有必须做对的细节，
做错任何一个，CAS 集成就退化成「只要拿到一个字符串就能登录」。
"""
from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from urllib.parse import quote, urlencode

import httpx

from .config import Settings

_NS = "{http://www.yale.edu/tp/cas}"


class CasError(Exception):
    def __init__(self, reason: str, *, detail: str = ""):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def login_url(s: Settings, *, renew: bool = False, gateway: str | None = None) -> str:
    """构造跳转地址。

    service 必须是**逐字符与 IdP 注册值一致**的那个常量，绝不由请求参数拼接。
    一旦 service 可以来自请求，网关就成了开放重定向器，而且能把 ticket
    发到任意地址 —— 这正是 CAS 类系统最常见的失陷方式。
    """
    params = {"service": s.cas_service}
    if renew:
        # renew 强制 IdP 重新认证，用于「敏感站点要求更高强度」的场景
        params["renew"] = "true"
    if gateway:
        # 只作为 IdP 登录后回跳的提示，IdP 可以不认；不参与 service 判定
        params["gw"] = gateway
    return f"{s.idp_issuer}/cas/login?{urlencode(params)}"


def _text(node) -> str:
    return (node.text or "").strip() if node is not None else ""


def parse_success(xml_text: str) -> dict:
    """解析 serviceValidate 响应。

    防护要点：
    - 先拒绝任何 DOCTYPE/ENTITY。Python 的 ElementTree 默认不展开外部实体，
      但「默认安全」依赖实现细节，直接拒收更可靠。
    - 只认 `authenticationSuccess`。把「有 user 节点」当作成功的实现，
      会在 IdP 返回 failure + 回显参数时误判。
    """
    head = xml_text[:2000].lower()
    if "<!doctype" in head or "<!entity" in head:
        raise CasError("响应包含 DTD/实体声明")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise CasError("响应不是合法 XML", detail=str(exc)) from exc

    success = root.find(f"{_NS}authenticationSuccess")
    if success is None:
        fail = root.find(f"{_NS}authenticationFailure")
        code = fail.get("code") if fail is not None else "UNKNOWN"
        raise CasError("校验未通过", detail=f"{code}: {_text(fail)[:120]}")

    user = _text(success.find(f"{_NS}user"))
    if not user:
        raise CasError("响应缺少 user")
    attrs = success.find(f"{_NS}attributes")

    def attr(name: str, default: str = "") -> str:
        if attrs is None:
            return default
        return _text(attrs.find(f"{_NS}{name}")) or default

    try:
        aal = int(attr("aal", "1"))
    except ValueError:
        aal = 1
    return {
        "username": user,
        "display_name": attr("displayName", user),
        "aal": max(1, min(3, aal)),
        "amr": attr("amr", ""),
        "client_id": attr("clientId", ""),
    }


async def validate(client: httpx.AsyncClient, s: Settings, *, ticket: str) -> dict:
    """校验票据。

    service 用本地常量而不是请求里带回来的值：否则攻击者可以拿一张
    「发给 A 的票」来换「B 的身份」，或在票据校验阶段把 service 换成自己的域名。
    """
    if not ticket.startswith("ST-") or len(ticket) > 512:
        raise CasError("票据格式非法")
    try:
        resp = await client.get(
            s.cas_validate_url,
            params={"service": s.cas_service, "ticket": ticket},
            timeout=httpx.Timeout(8.0),
        )
    except httpx.HTTPError as exc:
        raise CasError("无法连接统一认证", detail=type(exc).__name__) from exc
    if resp.status_code != 200:
        raise CasError("统一认证返回异常状态", detail=str(resp.status_code))
    return parse_success(resp.text)


def now() -> int:
    return int(time.time())


def quote_path(value: str) -> str:
    return quote(value, safe="/")
