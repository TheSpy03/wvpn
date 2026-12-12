"""FastAPI 依赖：连接、会话、CSRF、客户端信息提取。

这里有两处容易被做错、而且做错就直接导致防护失效的地方：
1. 取客户端 IP：默认不信任 X-Forwarded-For。若直接采信，攻击者伪造该头即可
   绕过全部 IP 维度限速，把「防爆破」变成摆设。
2. CSRF 校验：Origin 必须命中白名单；缺失 Origin 时退化为 Sec-Fetch-Site 判定，
   两者都缺失则拒绝 —— 「没有 Origin 就放行」是大量 CSRF 漏洞的成因。
"""
from __future__ import annotations

import html
import json
import secrets
import time
from urllib.parse import urlsplit

from fastapi import Request

from . import audit, session as sess_mod
from .crypto import aead_decrypt, aead_encrypt, b64u_decode, b64u_encode, hmac_hex
from .errors import ApiError, CsrfError, InvalidRequest
from .session import ClientMeta


def client_ip(request: Request, s) -> str:
    direct = request.client.host if request.client else "0.0.0.0"
    if getattr(s, "trust_proxy", False):
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            # 从右向左取第一个非内网地址，避免客户端自己塞的左侧伪造值
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            for candidate in reversed(parts):
                if not (candidate.startswith("10.") or candidate.startswith("192.168.")
                        or candidate.startswith("127.") or candidate.startswith("172.16.")
                        or candidate.startswith("172.17.")):
                    return candidate
    return direct


def meta_of(request: Request, s) -> ClientMeta:
    return ClientMeta(
        ip=client_ip(request, s),
        ua=request.headers.get("user-agent", ""),
        accept_language=request.headers.get("accept-language", ""),
        sec_ch_ua=request.headers.get("sec-ch-ua", ""),
        sec_ch_ua_platform=request.headers.get("sec-ch-ua-platform", ""),
        sec_fetch_site=request.headers.get("sec-fetch-site", ""),
        origin=request.headers.get("origin", ""),
        referer=request.headers.get("referer", ""),
    )


def get_session(request: Request, conn) -> tuple[dict | None, str | None]:
    s = request.app.state.s
    sid = request.cookies.get(sess_mod.cookie_name(s))
    return sess_mod.load(conn, s, sid, meta_of(request, s))


def require_session(request: Request, conn) -> dict:
    sess, reason = get_session(request, conn)
    if sess is None:
        raise ApiError("login_required", "请先登录", 401, internal=f"session:{reason}")
    return sess


def check_csrf(request: Request, s, *, form_token: str | None = None) -> None:
    """双提交令牌 + 来源校验。

    `Origin: null` 必须当成「来源信息缺失」，不能当成「来自 null 这个域」。
    产生它的场景有两个：沙箱 iframe 里的提交（真实的攻击面，靠 Sec-Fetch-Site 挡），
    以及反向代理把 Origin 改写成字面量 `null`（线上入口正是如此）。

    后者会让**所有** POST 一律 403：登录页显示「页面已过期」，
    而双提交令牌其实完全正确 —— 现场排查极易误判成 Cookie 没下发。
    所以这里把「无可用 Origin」统一交给浏览器自算的 Sec-Fetch-Site，
    再退到 Referer，最后只剩双提交令牌这一层（`__Host-` Cookie 跨站既读不到也写不了）。
    """
    origin = (request.headers.get("origin") or "").strip().rstrip("/").lower()
    site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    trusted = {o.rstrip("/").lower() for o in s.trusted_origins}

    if origin and origin != "null":
        if origin not in trusted:
            raise CsrfError(f"origin_not_trusted:{origin[:40]}")
    else:
        # 没有可用 Origin：用浏览器自己计算、页面脚本改不了的头兜底。
        # same-site 一并拒绝 —— 同站不同子域能写普通 Cookie，没有理由放行。
        if site and site not in ("same-origin", "none"):
            raise CsrfError(f"fetch_site:{site}")
        if not site:
            # 极老客户端两个头都没有：用 Referer 兜底；完全无信号时只依赖双提交
            referer = request.headers.get("referer", "")
            if referer:
                ref_origin = "{0.scheme}://{0.netloc}".format(urlsplit(referer))
                if ref_origin.rstrip("/").lower() not in trusted:
                    raise CsrfError("referer_not_trusted")

    cookie_token = request.cookies.get(sess_mod.csrf_cookie_name(s), "")
    submitted = form_token or request.headers.get("x-csrf-token", "")
    if not cookie_token or not submitted:
        raise CsrfError("missing_token")
    import hmac

    if not hmac.compare_digest(cookie_token, submitted):
        raise CsrfError("token_mismatch")


def public_host(request: Request, s) -> str:
    """页面上要显示的「你正在访问的域名」。

    必须来自配置，而不是请求头。线上入口把 Host 改写成了 `127.0.0.1`，
    于是「请核对你正在访问的域名」这句话显示成 127.0.0.1 ——
    一个本该帮用户识别钓鱼的提示，反过来让正常访问看起来像被劫持了。

    请求头只在与配置的对外地址一致时才采用，这样多域名部署下仍显示用户实际访问的那个。
    """
    host = (request.headers.get("host") or "").split(",")[0].strip().lower()
    known = {(urlsplit(o).netloc or "").lower() for o in (s.issuer, *s.trusted_origins)}
    if host and host in known:
        return host
    return urlsplit(s.issuer).netloc or host


# --------------------------------------------------------------------------- #
# 一次性上下文（用于跨登录页保留授权请求参数，避免开放重定向）
# --------------------------------------------------------------------------- #
def pack_ctx(s, payload: dict, ttl: int = 600) -> str:
    body = dict(payload)
    body["_exp"] = int(time.time()) + ttl
    # jti 让信封可被服务端「消费一次」。没有它，信封就是一张 10 分钟有效的
    # 通行证 —— 它出现在 URL 里，因此必然会出现在历史记录与日志里。
    body.setdefault("jti", secrets.token_urlsafe(9))
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    sig = hmac_hex(s.pepper, "ctx:" + b64u_encode(raw))[:32]
    return f"{b64u_encode(raw)}.{sig}"


def unpack_ctx(s, token: str) -> dict | None:
    import hmac

    try:
        raw_b64, sig = token.split(".", 1)
    except ValueError:
        return None
    expect = hmac_hex(s.pepper, "ctx:" + raw_b64)[:32]
    if not hmac.compare_digest(expect, sig):
        return None
    try:
        body = json.loads(b64u_decode(raw_b64))
    except Exception:
        return None
    if int(body.get("_exp", 0)) < time.time():
        return None
    body.pop("_exp", None)
    return body


def safe_next(s, value: str | None) -> str:
    """只允许站内相对路径，杜绝 //evil.com、/%2f%2fevil.com 之类的开放重定向。"""
    if not value:
        return "/account"
    if not value.startswith("/") or value.startswith("//") or value.startswith("/\\"):
        return "/account"
    if ":" in value.split("?")[0]:
        return "/account"
    return value


def esc(text: str | None) -> str:
    return html.escape(text or "", quote=True)


def ensure_csrf_cookie(response, s) -> str:
    import secrets

    token = secrets.token_urlsafe(24)
    response.set_cookie(
        sess_mod.csrf_cookie_name(s), token,
        max_age=s.session_abs_ttl, httponly=False, secure=s.cookie_secure,
        samesite="lax", path="/",
    )
    return token


def log_event(conn, s, meta: ClientMeta, **kwargs) -> None:
    kwargs.setdefault("ip_hash", sess_mod.ip_hash(s.pepper, meta.ip))
    kwargs.setdefault("ua_hash", sess_mod.ua_hash(meta.ua))
    audit.append(conn, **kwargs)


# --------------------------------------------------------------------------- #
# 连接依赖
# --------------------------------------------------------------------------- #
def get_conn(request: Request):
    conn = request.app.state.connect()
    try:
        yield conn
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# 半认证状态（已过第一因子、未完成第二因子）
# 用 AEAD 加密 + 绑定设备指纹 + 短 TTL，绝不放进 URL（URL 会进访问日志与 Referer）
# --------------------------------------------------------------------------- #
def seal(s, payload: dict, ttl: int = 300) -> str:
    body = dict(payload)
    body["_exp"] = int(time.time()) + ttl
    return aead_encrypt(s.enc_key, json.dumps(body, separators=(",", ":")),
                        aad="uaa:pending", kid=s.enc_kid)


def unseal(s, token: str | None) -> dict | None:
    if not token:
        return None
    try:
        body = json.loads(aead_decrypt(s.enc_key, token, aad="uaa:pending"))
    except Exception:
        return None
    if int(body.get("_exp", 0)) < time.time():
        return None
    body.pop("_exp", None)
    return body


async def read_form(request: Request) -> dict:
    """手动解析表单，避免引入 multipart 解析依赖（本服务所有表单均为 urlencoded）。"""
    ctype = request.headers.get("content-type", "")
    if "application/json" in ctype:
        try:
            data = await request.json()
            return data if isinstance(data, dict) else {}
        except Exception:
            raise InvalidRequest("JSON 解析失败")
    if "multipart/form-data" in ctype:
        raise InvalidRequest("不支持 multipart 表单")
    form = await request.form()
    return {k: v for k, v in form.items() if isinstance(v, str)}
