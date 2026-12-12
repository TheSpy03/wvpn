"""运行配置：全部来自环境变量，生产模式下对弱配置 fail-fast。"""
from __future__ import annotations

import base64
import json
import os
import secrets
import sys
from dataclasses import dataclass
from pathlib import Path


class ConfigError(RuntimeError):
    """配置不安全时在启动阶段直接失败，避免「带病上线」。"""


def b64d(s: str) -> bytes:
    s = s.strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:  # 配置写错不应静默降级
        raise ConfigError(f"{name} 必须是整数，当前值 {raw!r}") from exc


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    env: str
    db_path: str
    issuer: str
    pepper: bytes
    pepper_kid: str
    enc_key: bytes
    enc_kid: str
    sig_keys: list[dict]          # [{"kid":..,"alg":"ES256"|"HS256","key":<obj>}]
    active_sig_kid: str
    cookie_secure: bool
    trusted_origins: tuple[str, ...]

    # 时间参数（秒）
    session_abs_ttl: int = 12 * 3600
    session_idle_ttl: int = 30 * 60
    auth_code_ttl: int = 60
    ticket_ttl: int = 30
    access_token_ttl: int = 900
    refresh_token_ttl: int = 8 * 3600
    id_token_ttl: int = 300
    step_up_window: int = 300
    identity_change_cooling: int = 24 * 3600

    trust_proxy: bool = False
    max_sessions_per_user: int = 5

    # 单点登出：退出时通知 WebVPN 网关撤销它那边的会话。
    # 留空即关闭该联动（单系统部署时不需要）。
    slo_secret: bytes | None = None
    vpn_slo_url: str = ""

    # 查看审计日志要求的认证强度。默认 2（多因子）；演示/内网试用可设 1。
    # 它比写操作（admin，AAL3）低一档的理由：日志是只读的、访问本身留痕，
    # 而把它锁在 AAL3 之后，实际结果是没人能看日志 —— 事故时最缺的恰恰是它。
    view_audit_aal: int = 2
    argon2_time_cost: int = 3
    argon2_memory_cost: int = 65536      # KiB，约 64 MiB
    argon2_parallelism: int = 2

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"

    @property
    def self_hosts(self) -> tuple[str, ...]:
        """本 IdP 自身的全部主机名。

        用于「拒绝把 IdP 自己注册成接入方」——包括 issuer 与所有 trusted_origins。
        任何 service 只要命中这里，无论是否被误注册，一律拒绝。
        """
        from urllib.parse import urlsplit

        hosts: list[str] = []
        for origin in (self.issuer, *self.trusted_origins):
            host = (urlsplit(origin).hostname or "").lower().rstrip(".")
            if host and host not in hosts:
                hosts.append(host)
        return tuple(hosts)

    @property
    def self_path(self) -> str:
        """本 IdP 端点所在的路径前缀；根部署时为空串。

        「自域」的实质是「同一域名上的统一认证路径空间」，而不是「同一个域名」。
        反代把 /idp 交给 IdP、把 / 交给网关时，两者同域 —— 若仍按域名判自域，
        网关就永远无法被注册为接入方（而它与 IdP 是两个独立系统）。
        根部署（issuer 无路径）时本值为空，判定结果与旧逻辑完全一致。
        """
        from urllib.parse import urlsplit

        try:
            return (urlsplit(self.issuer).path or "").rstrip("/")
        except ValueError:
            return ""


_DEV_MARKERS = {"dev-only-change-me", "", None}


def _dev_secret(name: str) -> bytes:
    """开发/测试环境缺少密钥时，生成并持久化到本地文件。

    为什么不能每次启动随机生成：那会导致「重启后所有人密码失效」——
    一个纯粹由实现细节引发的可用性事故，且现场极难定位。
    """
    path = Path(os.environ.get("UAA_DEV_SECRETS", "./keys/dev_secrets.json"))
    data: dict = {}
    if path.exists():
        try:
            data = json.loads(path.read_text())
        except Exception:
            data = {}
    if isinstance(data.get(name), str):
        return b64d(data[name])
    raw = secrets.token_bytes(32)
    data[name] = b64e(raw)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    print(f"[config][WARN] 未配置 {name}，已生成并保存到 {path}（仅限开发环境）",
          file=sys.stderr)
    return raw


def load_settings(*, env: str | None = None, db_path: str | None = None,
                  issuer: str | None = None) -> Settings:
    env = (env or os.environ.get("UAA_ENV", "dev")).lower()
    db_path = db_path or os.environ.get("UAA_DB_PATH", "./uaa.db")
    issuer = (issuer or os.environ.get("UAA_ISSUER", "https://sso.example.edu.cn")).rstrip("/")

    # --- pepper：服务端密钥，绝不进数据库。缺失时开发环境临时生成并高声告警 ---
    pepper_raw = os.environ.get("UAA_PEPPER")
    if pepper_raw in _DEV_MARKERS:
        if env == "prod":
            raise ConfigError("生产环境必须显式配置 UAA_PEPPER（32 字节 base64url）")
        pepper = _dev_secret("UAA_PEPPER")
    else:
        pepper = b64d(pepper_raw)
        if len(pepper) < 32:
            raise ConfigError("UAA_PEPPER 长度不足 32 字节")

    enc_raw = os.environ.get("UAA_ENC_KEY")
    if enc_raw in _DEV_MARKERS:
        if env == "prod":
            raise ConfigError("生产环境必须显式配置 UAA_ENC_KEY（AES-256 密钥）")
        enc_key = _dev_secret("UAA_ENC_KEY")
    else:
        enc_key = b64d(enc_raw)
        if len(enc_key) != 32:
            raise ConfigError("UAA_ENC_KEY 必须是 32 字节（AES-256）")

    # --- 签名密钥：优先 ES256（非对称，RP 可离线验签，IdP 泄露不会牵连 RP 密钥）---
    from .crypto import load_or_create_sig_keys

    sig_keys, active_kid = load_or_create_sig_keys(env=env)

    cookie_secure = _bool("UAA_COOKIE_SECURE", env == "prod")
    if env == "prod" and not cookie_secure:
        raise ConfigError("生产环境 Cookie 必须为 Secure")
    if env == "prod" and not issuer.startswith("https://"):
        raise ConfigError("生产环境 issuer 必须为 https")

    slo_raw = os.environ.get("UAA_SLO_SECRET", "").strip()
    slo_secret = b64d(slo_raw) if slo_raw else None
    vpn_slo_url = os.environ.get("UAA_VPN_SLO_URL", "").strip()

    origins = tuple(
        o.strip().rstrip("/")
        for o in os.environ.get("UAA_TRUSTED_ORIGINS", issuer).split(",")
        if o.strip()
    )

    return Settings(
        env=env,
        db_path=db_path,
        issuer=issuer,
        pepper=pepper,
        pepper_kid=os.environ.get("UAA_PEPPER_KID", "pepper-1"),
        enc_key=enc_key,
        enc_kid=os.environ.get("UAA_ENC_KID", "enc-1"),
        sig_keys=sig_keys,
        active_sig_kid=active_kid,
        cookie_secure=cookie_secure,
        trusted_origins=origins,
        session_abs_ttl=_int("UAA_SESSION_ABS_TTL", 12 * 3600),
        session_idle_ttl=_int("UAA_SESSION_IDLE_TTL", 30 * 60),
        auth_code_ttl=_int("UAA_CODE_TTL", 60),
        ticket_ttl=_int("UAA_TICKET_TTL", 30),
        access_token_ttl=_int("UAA_AT_TTL", 900),
        refresh_token_ttl=_int("UAA_RT_TTL", 8 * 3600),
        id_token_ttl=_int("UAA_IDT_TTL", 300),
        trust_proxy=_bool("UAA_TRUST_PROXY", False),
        max_sessions_per_user=_int("UAA_MAX_SESSIONS", 5),
        # 测试环境降低 KDF 成本，生产必须用默认高成本参数
        argon2_time_cost=_int("UAA_ARGON2_T", 1 if env == "test" else 3),
        argon2_memory_cost=_int("UAA_ARGON2_M", 8 * 1024 if env == "test" else 64 * 1024),
        argon2_parallelism=_int("UAA_ARGON2_P", 1 if env == "test" else 2),
        identity_change_cooling=_int("UAA_IDCHANGE_COOLING", 24 * 3600),
        slo_secret=slo_secret,
        vpn_slo_url=vpn_slo_url,
        view_audit_aal=_int("UAA_VIEW_AUDIT_AAL", 2),
    )
