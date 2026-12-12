"""CAS 协议侧的 service 治理：规范化、注册、自域拒绝。

这个模块只做三件事，但每一件都对应一类真实事故：

1. **规范化**：把 service 收敛成唯一形态再比较。CAS 的 service 是「回跳地址」，
   必须在字节层面完全一致，任何模糊匹配（前缀 / 子串 / 通配）都会变成开放重定向。
2. **注册制**：只有显式登记的 service 才能换票据，注册动作有审计。
3. **自域拒绝**：任何指向统一认证自身域名的 service 一律拒绝——即便被误注册。
   这是调研里「不登录也能借 WebVPN 探测 CAS」事故的唯一有效防线，因为该事故的
   根因不是代码写错，而是"把 IdP 加进白名单"在当时看起来完全合理。
"""
from __future__ import annotations

import html
import ipaddress
import re
import time
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit

from .errors import InvalidRequest

# service 里禁止出现的东西：控制字符、反斜杠、编码斜杠。
# 这些是 URL 解析器差异的经典来源（不同实现对 `/\`、`%2f` 的处理不一致），
# 而 CAS 的校验方与发起方往往是两套代码。
_FORBIDDEN_PATH = re.compile(r"[\x00-\x1f\x7f\\]|%2f|%5c", re.I)


def _check_path(path: str) -> None:
    """拒绝一切「不同组件会归一化成不同结果」的路径写法。

    为什么必须拒绝而不是先归一化再比较：`/cb/../admin` 在 nginx、Python urlsplit、
    浏览器三处的结果可能不同。只要存在两套解析结果，「注册的是 A、实际访问的是 B」
    就成立。这里选择直接拒绝——正常接入方的回跳地址不会长这样，
    而攻击者的回跳地址一定长这样。
    """
    if _FORBIDDEN_PATH.search(path):
        raise InvalidRequest("service 路径包含被禁止的字符")
    decoded = unquote(path)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
        raise InvalidRequest("service 路径包含控制字符")
    # 末尾斜杠是合法差异（/cb 与 /cb/ 是不同 URL），去掉末尾空段后再检查空段
    body = path[:-1] if path.endswith("/") and path != "/" else path
    for seg in body.split("/")[1:]:
        if seg in (".", ".."):
            raise InvalidRequest("service 路径不允许包含 . 或 .. 段")
        if seg == "":
            raise InvalidRequest("service 路径不允许包含空段（连续斜杠）")


def normalize_service(service: str) -> str:
    """把 service 归一化为 `<scheme>://<host>[:port]<path>[?query]`。

    - 只收紧不放宽：host 小写、去默认端口、空 path 补 `/`、剥离 `ticket` 参数。
    - 拒绝 userinfo：`https://cas.example.edu.cn@evil.com/` 这类写法在很多
      URL 解析器里 host 是 evil.com，而肉眼看到的是 cas.example.edu.cn。
    - 拒绝 fragment：fragment 不参与服务端比较，但会误导审计与用户。
    """
    if not service or len(service) > 2048:
        raise InvalidRequest("service 长度非法")
    parts = urlsplit(service)
    if parts.scheme not in ("http", "https"):
        raise InvalidRequest("service 必须是 http/https 绝对地址")
    if parts.username or parts.password:
        raise InvalidRequest("service 不允许包含用户信息")
    if parts.fragment:
        raise InvalidRequest("service 不允许包含 fragment")

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise InvalidRequest("service 缺少主机名")
    try:
        # IDN 统一转 punycode，避免「同名不同码」导致白名单被绕过
        host = host.encode("idna").decode("ascii") if not host.isascii() else host
    except UnicodeError as exc:
        raise InvalidRequest("service 主机名非法") from exc

    path = parts.path or "/"
    if not path.startswith("/"):
        raise InvalidRequest("service 路径非法")
    _check_path(path)

    port = parts.port
    scheme = parts.scheme.lower()
    if port and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        hostport = f"{host}:{port}"
    else:
        hostport = host

    # 剥离 ticket：IdP 会把 ticket 追加到 service 上，校验方带回来时必须能被识别
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
             if k.lower() != "ticket"]
    qs = ("?" + urlencode(query)) if query else ""
    return f"{scheme}://{hostport}{path}{qs}"


def host_of(service: str) -> str:
    try:
        return (urlsplit(service).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _host_is_self(host: str, self_hosts: tuple[str, ...]) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        # 直接写 IdP 的 IP 也算自域：域名白名单挡不住 IP 直连
        return host in set(self_hosts)
    except ValueError:
        pass
    return any(host == h or host.endswith("." + h) for h in self_hosts)


def is_self_service(service: str, self_hosts: tuple[str, ...],
                    path_prefix: str = "") -> bool:
    """service 是否指向统一认证自身（含其子域）。

    `path_prefix` 是 IdP 自身的路径空间（根部署时为空）。当它非空时，
    「同域不同路径」不再算自域 —— 因为那可能是同一反代后面的另一个系统。
    路径按**段**匹配（`/idp` 不覆盖 `/idp-evil`），且遇到编码、反斜杠、
    点段一律按自域拒绝：无法可靠判断归属时，选择拒绝而不是放行。
    """
    host = host_of(service)
    if not _host_is_self(host, self_hosts):
        return False
    if not path_prefix:
        return True
    try:
        path = urlsplit(service).path or "/"
    except ValueError:
        return True
    if "%" in path or "\\" in path:
        return True
    if any(seg in (".", "..") for seg in path.split("/")):
        return True
    return path == path_prefix or path.startswith(path_prefix + "/")


def check_service(service: str) -> str:
    """校验结构并返回归一化结果；不通过则抛 InvalidRequest。"""
    return normalize_service(service)


# --------------------------------------------------------------------------- #
# 注册（写入侧同样拒绝自域）
# --------------------------------------------------------------------------- #
def register(conn, s, *, service: str, client_id: str, label: str = "",
             aal_min: int = 1, created_by: str = "cli") -> str:
    if s.is_prod and not service.lower().startswith("https://"):
        raise InvalidRequest("生产环境的 service 必须使用 https")
    url = normalize_service(service)
    if is_self_service(url, s.self_hosts, s.self_path):
        raise InvalidRequest(
            f"拒绝注册：{host_of(url)} 落在统一认证自身的端点路径上。"
            "把 IdP 注册成接入方会让网关成为探测统一认证的跳板。")
    if conn.execute("SELECT 1 FROM clients WHERE client_id=?", (client_id,)).fetchone() is None:
        raise InvalidRequest(f"client 不存在：{client_id}")
    now = int(time.time())
    conn.execute(
        "INSERT INTO cas_services(service_url,client_id,label,aal_min,status,created_at,created_by)"
        " VALUES (?,?,?,?,'active',?,?)"
        " ON CONFLICT(service_url) DO UPDATE SET client_id=excluded.client_id,"
        " label=excluded.label, aal_min=excluded.aal_min, status='active'",
        (url, client_id, label, aal_min, now, created_by))
    return url


def lookup(conn, s, service: str) -> dict | None:
    """返回 {client_id, aal_min, service_url} 或 None。"""
    url = normalize_service(service)
    if is_self_service(url, s.self_hosts, s.self_path):
        # 即使数据库里存在（历史误配 / 被篡改），也一律拒绝
        return None
    if s.is_prod and not url.lower().startswith("https://"):
        # 生产环境 http 回跳等于把票据明文放在链路上。注册侧已拦，这里再拦一次：
        # 库被直连篡改时，只靠写入侧校验是挡不住的。
        return None
    row = conn.execute(
        "SELECT * FROM cas_services WHERE service_url=? AND status='active'", (url,)).fetchone()
    return dict(row) if row is not None else None


def list_all(conn) -> list[dict]:
    rows = conn.execute(
        "SELECT service_url, client_id, label, aal_min, status, created_at"
        " FROM cas_services ORDER BY created_at").fetchall()
    return [dict(r) for r in rows]


def failure_xml(reason: str) -> str:
    return ("<cas:serviceResponse xmlns:cas='http://www.yale.edu/tp/cas'>"
            "<cas:authenticationFailure code='INVALID_TICKET'>"
            f"{html.escape(reason)}</cas:authenticationFailure></cas:serviceResponse>")
