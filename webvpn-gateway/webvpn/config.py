"""网关配置：全部来自环境变量，生产模式下对不安全配置 fail-fast。

一条贯穿全文件的原则：**能"配置放开"的只能是业务边界（代理哪些网段、哪些站点），
不能是安全不变量（元数据地址、自指环、协议降级）**。后者写在 _FORBIDDEN_NETS 里，
不提供任何开关。
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import sys
from dataclasses import dataclass, field


class ConfigError(RuntimeError):
    """配置不安全时在启动阶段直接失败，避免带病上线。"""


def _str(name: str, default: str = "") -> str:
    raw = os.environ.get(name)
    return default if raw is None else raw.strip()


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} 必须是整数，当前值 {raw!r}") from exc


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _cidrs(name: str, default: str) -> tuple:
    out = []
    for part in _str(name, default).split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError as exc:
            raise ConfigError(f"{name} 中的网段非法：{part}") from exc
    return tuple(out)


# 任何情况下都不允许连接的目标。这些地址一旦可达，攻击者不需要打穿任何认证，
# 直接读云主机凭据（169.254.169.254）或打网关自己（127.0.0.1）就够了。
_FORBIDDEN_NETS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8",          # 本网络
    "127.0.0.0/8",        # 回环
    "169.254.0.0/16",     # 链路本地，含 AWS/GCP/Azure 元数据 169.254.169.254
    "224.0.0.0/4",        # 组播
    "240.0.0.0/4",        # 保留 + 广播
    "::1/128",
    "fe80::/10",
    "ff00::/8",
    "::/128",
    "64:ff9b::/96",       # NAT64，可用来把 IPv4 元数据地址映射进 v6
    "2002::/16",          # 6to4，同上
))

DEFAULT_PORTS = "80,443,8080,8443"
DEFAULT_ALLOW = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10"


@dataclass(frozen=True)
class Settings:
    env: str
    db_path: str

    # 网关自身
    gateway_scheme: str
    gateway_host: str                 # 顶级域，如 vpn.example.edu.cn
    mode: str                         # subdomain | path
    cookie_secure: bool
    session_abs_ttl: int
    session_idle_ttl: int
    site_session_ttl: int

    # 统一身份认证
    idp_issuer: str
    cas_service: str                  # 必须与 IdP 侧注册的 service 逐字符一致
    cas_validate_url: str

    # 出口控制
    allow_cidrs: tuple
    allowed_ports: frozenset

    # 代理行为
    connect_timeout: float
    read_timeout: float
    max_body_bytes: int
    max_response_bytes: int
    max_redirects: int
    verify_tls: bool

    jar_key: bytes = b""              # Cookie 罐的 AEAD 密钥，绝不入库
    # 身份头的 HMAC 密钥。为空时不注入身份头（网关不假装自己能证明身份）。
    identity_key: bytes | None = None
    trust_proxy: bool = False
    # 是否把客户端的 Authorization 转发给上游。默认关闭：线上入口会在这一头
    # 放平台自己的令牌，转发出去等于把网关的通行证交给每一个被代理的应用。
    forward_authorization: bool = False
    # 单点登出：与统一身份认证共享的签名密钥，以及「从门户退出时把 IdP 也退掉」的地址。
    # 两者留空则退化为「各退各的」—— 单系统部署时无所谓，双系统部署时必须配上。
    slo_secret: bytes | None = None
    uaa_logout_url: str = ""
    user_agent: str = "WebVPN-Gateway/1.0"
    forbidden_nets: tuple = field(default=_FORBIDDEN_NETS, repr=False)

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"

    @property
    def gateway_hostname(self) -> str:
        """不含端口的主机名，用于 Host 头比较。

        gateway_host 允许带端口（`localhost:8098`），是因为联调环境常常跑在
        非 443 端口上。把它拆成两个属性比到处写 split(":") 更不容易出错。
        """
        return self.gateway_host.split(":")[0]

    @property
    def gateway_origin(self) -> str:
        return f"{self.gateway_scheme}://{self.gateway_host}"

    def site_origin(self, slug: str) -> str:
        if self.mode == "subdomain":
            return f"{self.gateway_scheme}://{slug}.{self.gateway_hostname}"
        # 站点入口只用**一层**路径：`/<slug>/`。
        # 不用 `/s/<slug>/` 的理由很具体：反向代理/网关常按「前两段」处理前缀，
        # 两层写法会被整段吃掉（`/s/s_demo001/inbox` 到应用时变成 `/inbox`），
        # 表现为「站点头页变成门户、站内链接 404」，而本地直连一切正常。
        # slug 本身以 `s_` 开头，一层路径足以判断「这一段是不是站点」。
        return f"{self.gateway_scheme}://{self.gateway_host}/{slug}"

    def site_host(self, slug: str) -> str:
        """站点在浏览器里的主机名（Cookie 作用域判定用）。"""
        if self.mode == "subdomain":
            return f"{slug}.{self.gateway_hostname}"
        return self.gateway_hostname


def _opt_key(raw: str) -> bytes | None:
    """可选密钥：空串表示不启用该功能，非空则必须是合法 base64url。

    与 `_key32` 的区别只在「允许缺省」。缺省时返回 None 而不是随机值 ——
    随机值会让两端签名永远对不上，且每次重启换一个，比不启用更难查。
    """
    if not raw:
        return None
    try:
        return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except Exception as exc:
        raise ConfigError("VPN_SLO_SECRET 不是合法的 base64url") from exc


def _key32(name: str, env: str, seed: str) -> bytes:
    """取 32 字节密钥。

    开发环境缺失时从固定种子派生而不是随机生成：随机生成会导致「重启后
    所有人被登出、所有 Cookie 罐不可解」，一个纯实现细节引发的可用性事故，
    现场极难定位。生产环境则必须显式配置，不接受任何默认值。
    """
    raw = os.environ.get(name)
    if raw:
        try:
            key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        except Exception as exc:
            raise ConfigError(f"{name} 不是合法的 base64url") from exc
        if len(key) != 32:
            raise ConfigError(f"{name} 必须是 32 字节（AES-256）")
        return key
    if env == "prod":
        raise ConfigError(f"生产环境必须显式配置 {name}（32 字节 base64url）")
    print(f"[config][WARN] 未配置 {name}，使用开发派生密钥（仅限非生产环境）",
          file=sys.stderr)
    return hashlib.sha256(f"dev-only::{seed}::{name}".encode()).digest()


def load_settings(*, env: str | None = None, db_path: str | None = None) -> Settings:
    env = (env or _str("VPN_ENV", "dev")).lower()
    db_path = db_path or _str("VPN_DB_PATH", "./webvpn.db")

    scheme = _str("VPN_SCHEME", "https" if env == "prod" else "http").lower()
    host = _str("VPN_HOST", "vpn.example.edu.cn").lower().rstrip(".")
    mode = _str("VPN_MODE", "subdomain").lower()

    if mode not in ("subdomain", "path"):
        raise ConfigError(f"VPN_MODE 只能是 subdomain 或 path，当前 {mode!r}")
    if scheme not in ("http", "https"):
        raise ConfigError("VPN_SCHEME 只能是 http 或 https")

    cookie_secure = _bool("VPN_COOKIE_SECURE", scheme == "https")

    issuer = _str("VPN_IDP_ISSUER", "https://sso.example.edu.cn").rstrip("/")
    cas_service = _str("VPN_CAS_SERVICE", f"{scheme}://{host}/__cas/callback")
    validate_url = _str("VPN_CAS_VALIDATE_URL", f"{issuer}/cas/serviceValidate")

    allow = _cidrs("VPN_ALLOW_CIDRS", DEFAULT_ALLOW)
    ports = frozenset(int(p) for p in _str("VPN_ALLOWED_PORTS", DEFAULT_PORTS).split(",")
                      if p.strip())

    if env == "prod":
        if scheme != "https":
            raise ConfigError("生产环境必须是 https：http 会让会话 Cookie 与票据明文过网")
        if not cookie_secure:
            raise ConfigError("生产环境 Cookie 必须为 Secure")
        if mode == "path" and not _bool("VPN_ALLOW_SHARED_ORIGIN", False):
            # 路径模式把所有被代理站点放在同一个 Origin 下，等于让它们共享
            # Cookie、localStorage 与同源策略 —— 那正是 WebVPN 最经典的横向移动面。
            #
            # 但有些场景确实拿不到泛域名（单域名证书、内网 DNS 不可改）。
            # 这种情况不能靠「把环境改成 dev」来绕过 —— 那会顺手关掉 cookie secure
            # 等一整套检查，代价远超一个开关。所以这里给一个**名字就写明代价**的开关：
            # 打开它等于承认「这几个站点之间没有同源隔离」，并且要在别处补上。
            raise ConfigError(
                "生产环境不支持 path 模式。所有站点共用一个 Origin 会让它们互相读写 "
                "Cookie 与 localStorage，必须使用 subdomain 模式（需泛域名证书与 DNS）。"
                "若确实无法使用泛域名，可显式设置 VPN_ALLOW_SHARED_ORIGIN=1 接受该风险 —— "
                "接受后站点 Cookie 由服务端罐托管（浏览器读不到），但 localStorage / "
                "IndexedDB 仍然共享，因此不要在同一实例上代理互不信任的站点。")
        if not allow:
            raise ConfigError("生产环境必须显式配置 VPN_ALLOW_CIDRS")
        if "python-requests" in _str("VPN_USER_AGENT", "WebVPN-Gateway") and env == "prod":
            print("[config][WARN] 建议自定义 User-Agent，避免被上游按默认 UA 拦截",
                  file=sys.stderr)

    identity_key = None
    if _str("VPN_IDENTITY_KEY"):
        identity_key = _key32("VPN_IDENTITY_KEY", env, db_path)

    return Settings(
        env=env, db_path=db_path,
        gateway_scheme=scheme, gateway_host=host, mode=mode,
        cookie_secure=cookie_secure,
        session_abs_ttl=_int("VPN_SESSION_ABS_TTL", 8 * 3600),
        session_idle_ttl=_int("VPN_SESSION_IDLE_TTL", 30 * 60),
        site_session_ttl=_int("VPN_SITE_SESSION_TTL", 8 * 3600),
        idp_issuer=issuer, cas_service=cas_service, cas_validate_url=validate_url,
        allow_cidrs=allow, allowed_ports=ports,
        connect_timeout=float(_str("VPN_CONNECT_TIMEOUT", "5")),
        read_timeout=float(_str("VPN_READ_TIMEOUT", "30")),
        max_body_bytes=_int("VPN_MAX_BODY", 8 * 1024 * 1024),
        max_response_bytes=_int("VPN_MAX_RESPONSE", 32 * 1024 * 1024),
        max_redirects=_int("VPN_MAX_REDIRECTS", 5),
        verify_tls=_bool("VPN_VERIFY_TLS", True),
        jar_key=_key32("VPN_JAR_KEY", env, db_path),
        identity_key=identity_key,
        trust_proxy=_bool("VPN_TRUST_PROXY", False),
        forward_authorization=_bool("VPN_FORWARD_AUTHORIZATION", False),
        slo_secret=_opt_key(os.environ.get("VPN_SLO_SECRET", "").strip()),
        uaa_logout_url=os.environ.get("VPN_UAA_LOGOUT_URL", "").strip(),
        user_agent=_str("VPN_USER_AGENT", "WebVPN-Gateway/1.0"),
    )
