"""登录与因子管理路由。

关键决策（每一条都对应调研里的一种失效）：
- 第一因子失败与「账号不存在」返回完全相同的错误与耗时 → 不泄露账号是否存在；
- 密码通过后不直接建会话，而是进入「半认证」状态（加密 Cookie，5 分钟、绑设备）→
  避免出现「只有密码就拿到会话」的中间态漏洞；
- 第二因子 TOTP 用 last_used_step 单调校验 → 30 秒窗口内不能重放；
- Passkey 的 challenge 一次性、绑 origin、绑 rpId → 仿冒域名无法完成签名；
- 登录成功后轮换 sid → 防会话固定。
"""
from __future__ import annotations

import base64
import secrets
import time
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .. import audit, pages, passwords, policy, ratelimit, store, totp as totp_mod
from .. import session as sess_mod
from .. import webauthn
from ..crypto import b64u_encode, hash_token
from ..deps import (check_csrf, get_conn, get_session, log_event, meta_of, public_host,
                    read_form, require_session, safe_next, seal, unseal, unpack_ctx)
from ..errors import CsrfError, InvalidCredentials, InvalidRequest, StepUpRequired

router = APIRouter()

PENDING_TTL = 300


def _s(request: Request):
    return request.app.state.s


# --------------------------------------------------------------------------- #
# 辅助
# --------------------------------------------------------------------------- #
def _csrf_of(request: Request, s) -> str:
    return request.cookies.get(sess_mod.csrf_cookie_name(s)) or secrets.token_urlsafe(24)


def _render(html_text: str, s, csrf: str, status: int = 200) -> HTMLResponse:
    resp = HTMLResponse(html_text, status_code=status)
    resp.set_cookie(sess_mod.csrf_cookie_name(s), csrf, max_age=s.session_abs_ttl,
                    httponly=False, secure=s.cookie_secure, samesite="lax", path="/")
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _login_page(request: Request, s, conn, *, error: str = "", status: int = 200,
                req: str = "", notice: str = "", username: str = "") -> HTMLResponse:
    csrf = _csrf_of(request, s)
    # 域名提示取自配置而不是 Host：线上入口把 Host 改写成 127.0.0.1，
    # 直接显示请求头会让「核对域名」这句防钓鱼提示反过来误导用户。
    html_text = pages.login_page(csrf=csrf, ctx=req, host=public_host(request, s),
                                 error=error, notice=notice, username=username)
    return _render(html_text, s, csrf, status)


def _pending_name(s) -> str:
    return "__Host-uaa_pending" if s.cookie_secure else "uaa_pending"


def _set_auth_cookie(resp, s, sid: str) -> None:
    resp.set_cookie(sess_mod.cookie_name(s), sid, max_age=s.session_abs_ttl,
                    httponly=True, secure=s.cookie_secure, samesite="lax", path="/")


def _complete_login(request: Request, conn, user, amr: set[str], next_url: str,
                    *, risk: int = 0, detail: dict | None = None,
                    as_json: bool = False):
    """完成登录。

    as_json=True 用于 fetch/XHR 调用：返回 {"ok":true,"redirect":...} 由前端跳转。
    若这里返回 303，浏览器的 fetch 会自动跟随并拿到 HTML，前端 JSON 解析必然失败 ——
    这是一个容易被忽略、但会让「登录成功却提示失败」的真实缺陷。
    """
    s = _s(request)
    meta = meta_of(request, s)
    aal = policy.aal_for(amr)
    sid, sess = sess_mod.create(conn, s, user_id=user["id"], amr=amr, aal=aal, meta=meta)
    target = safe_next(s, next_url)
    if as_json:
        resp = JSONResponse({"ok": True, "redirect": target})
    else:
        resp = RedirectResponse(target, status_code=303)
    _set_auth_cookie(resp, s, sid)
    resp.delete_cookie(_pending_name(s), **sess_mod.delete_cookie_kwargs(s))
    log_event(conn, s, meta, event="login_success", outcome="success", actor_id=user["id"],
              session_id=sess["id"], risk=risk,
              detail={"amr": sorted(amr), "aal": aal, **(detail or {})})
    return resp


def _factors(conn, user_id: str) -> set[str]:
    methods: set[str] = set()
    row = store.get_totp(conn, user_id)
    if row and row["confirmed_at"]:
        methods.add("totp")
    if any(not p["cloned_flag"] for p in store.list_passkeys(conn, user_id)):
        methods.add("passkey")
    if conn.execute("SELECT 1 FROM recovery_codes WHERE user_id=? AND used_at IS NULL LIMIT 1",
                    (user_id,)).fetchone():
        methods.add("recovery")
    return methods


def _rp_id(s) -> str:
    return urlsplit(s.issuer).hostname or "localhost"


def _origins(s) -> tuple[str, ...]:
    return s.trusted_origins


# --------------------------------------------------------------------------- #
# 登录页
# --------------------------------------------------------------------------- #
@router.get("/login")
def login_form(request: Request, req: str = "", conn=Depends(get_conn)):
    s = _s(request)
    sess, _ = get_session(request, conn)
    if sess:
        return RedirectResponse(safe_next(s, "/account"), status_code=303)
    return _login_page(request, s, conn, req=req)


@router.post("/login")
async def login_submit(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    # 表单里的字段名是 `ctx`；早先这里只读 `req`，于是「登录后回到原流程」的
    # 上下文永远为空，OAuth 授权与 CAS 发票据在登录这一步全部断链 ——
    # 用户输完密码被扔到 /account，接入方看到的是一次无声的失败。
    # 两个名字都收，避免历史页面与旧客户端失效。
    req = (form.get("req") or form.get("ctx") or request.query_params.get("req") or "")[:2048]
    username = (form.get("username") or "").strip()[:64]
    password = form.get("password") or ""
    meta = meta_of(request, s)

    try:
        check_csrf(request, s, form_token=form.get("csrf_token"))
    except CsrfError as exc:
        # 这类拒绝必须留痕：不记录的话，「所有人都登不进去」时日志里
        # 只有一行 403，无法区分「令牌真过期」和「代理改写了来源头」。
        audit.security_event(
            conn, severity="medium", kind="csrf_rejected",
            ip_hash=sess_mod.ip_hash(s.pepper, meta.ip),
            detail={"reason": exc.internal or "unknown", "path": "/login",
                    "origin": (request.headers.get("origin") or "")[:60],
                    "site": request.headers.get("sec-fetch-site", "")[:20]})
        return _login_page(request, s, conn, req=req, status=403,
                           error="页面已过期，请重新输入", username=username)

    # --- 三维限速预检（IP / 账号 / 设备）---
    checks = [("ip_login", meta.ip), ("acct_login", username or "-"),
              ("device_login", meta.device_fp())]
    for kind, ident in checks:
        wait = ratelimit.peek(conn, kind, ident)
        if wait:
            log_event(conn, s, meta, event="login_rate_limited", outcome="denied", risk=45,
                      target=kind, detail={"wait": wait})
            return _login_page(request, s, conn, req=req, status=429, username=username,
                               error=f"尝试过于频繁，请在 {wait} 秒后重试")

    if not username or not password or len(password) > 256:
        return _login_page(request, s, conn, req=req, status=400,
                           error="请输入账号和密码", username=username)

    user = store.get_user_by_username(conn, username)
    ok = False
    reason = "unknown_user"
    if user is not None:
        if user["status"] != "active":
            reason = f"status:{user['status']}"
            passwords.dummy_verify(s, password)
        elif store.is_locked(user):
            reason = "locked"
            passwords.dummy_verify(s, password)
        elif passwords.verify_password(s, user["pwd_hash"], password):
            ok = True
        else:
            reason = "bad_password"
    else:
        # 账号不存在的分支也必须付一次同等的哈希代价。
        # 否则「查无此人」会比「密码错误」快几十毫秒，攻击者不需要看到任何提示，
        # 只靠响应时间就能把整个花名册枚举出来 —— 这是最容易被漏掉的一类泄露。
        passwords.dummy_verify(s, password)

    if not ok:
        for kind, ident in checks:
            ratelimit.hit(conn, kind, ident)
        if user is not None:
            store.register_failure(conn, user["id"])
        log_event(conn, s, meta, event="login_failed", outcome="failure", risk=30,
                  actor_id=user["id"] if user else None, target="pwd",
                  detail={"reason": reason})
        if user is not None and user["failed_count"] >= 9:
            audit.security_event(conn, severity="medium", kind="account_lockout",
                                 user_id=user["id"], ip_hash=sess_mod.ip_hash(s.pepper, meta.ip),
                                 detail={"failed_count": user["failed_count"] + 1})
        return _login_page(request, s, conn, req=req, status=401, username=username,
                           error="账号或密码不正确")

    # --- 第一因子通过 ---
    # 登录前若带着一个「待完成的上下文」，登录后要送回对应的端点：
    #   cas_service → 回到 /cas/login 发票据（走 CAS 协议的接入方）
    #   client_id   → 回到 /authorize 继续授权码流程（走 OIDC 的接入方）
    # 早先这里一律送去 /authorize，导致 CAS 接入方登录后被扔进授权端点并报错，
    # 表现为「输完密码又回到登录页」—— 一个只有真跑一遍才会发现的缺陷。
    next_url = safe_next(s, "/account")
    ctx = unpack_ctx(s, req) if req else None
    if ctx:
        from urllib.parse import quote

        if ctx.get("cas_service"):
            next_url = "/cas/login?service=" + quote(str(ctx["cas_service"]), safe="")
        elif ctx.get("client_id"):
            next_url = "/authorize?req=" + quote(req)

    for kind, ident in checks:
        ratelimit.reset(conn, kind, ident)
    store.clear_failures(conn, user["id"])
    known_device = store.is_known_device(conn, user["id"], meta.device_fp())
    store.upsert_device(conn, user["id"], meta.device_fp(), label=meta.ua[:64])

    # 口令参数升级（argon2 成本提升或 pepper 轮换后透明重算）
    if passwords.needs_rehash(s, user["pwd_hash"], user["pwd_pepper_kid"]):
        store.set_password(conn, s, user["id"], password)
        log_event(conn, s, meta, event="password_rehashed", outcome="success", actor_id=user["id"])

    if user["must_change_pwd"]:
        log_event(conn, s, meta, event="must_change_password", outcome="success", actor_id=user["id"])
        return _login_page(request, s, conn, req=req, status=200, username=username,
                           notice="你的密码已被标记为需要修改，请登录后在账号安全中心更新。")

    methods = _factors(conn, user["id"]) - {"recovery"}
    if methods:
        pending = seal(s, {"uid": user["id"], "amr": ["pwd"], "at": int(time.time()),
                           "fp": meta.device_fp(), "next": next_url,
                           "req": req, "known": known_device}, ttl=PENDING_TTL)
        resp = RedirectResponse("/login/verify", status_code=303)
        resp.set_cookie(_pending_name(s), pending, max_age=PENDING_TTL, httponly=True,
                        secure=s.cookie_secure, samesite="lax", path="/")
        log_event(conn, s, meta, event="first_factor_ok", outcome="success", actor_id=user["id"],
                  detail={"methods": sorted(methods)})
        return resp

    return _complete_login(request, conn, dict(user), {"pwd"}, next_url,
                           detail={"new_device": not known_device, "factors": ["pwd"]})


# --------------------------------------------------------------------------- #
# 第二因子
# --------------------------------------------------------------------------- #
@router.get("/login/verify")
def verify_form(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    meta = meta_of(request, s)
    state = unseal(s, request.cookies.get(_pending_name(s)))
    if not state or state.get("fp") != meta.device_fp():
        return _login_page(request, s, conn, error="验证状态已失效，请重新登录", status=401)
    user = store.get_user(conn, state["uid"])
    if user is None or user["status"] != "active":
        return _login_page(request, s, conn, error="验证状态已失效，请重新登录", status=401)

    methods = _factors(conn, user["id"]) - {"recovery"}
    order = [m for m in ("passkey", "totp") if m in methods]
    if conn.execute("SELECT 1 FROM recovery_codes WHERE user_id=? AND used_at IS NULL LIMIT 1",
                    (user["id"],)).fetchone():
        order.append("recovery")
    csrf = _csrf_of(request, s)
    return _render(pages.second_factor_page(csrf=csrf, pending="", methods=order), s, csrf)


def _pending_state(request: Request, s, conn) -> tuple[dict, object]:
    meta = meta_of(request, s)
    state = unseal(s, request.cookies.get(_pending_name(s)))
    if not state or state.get("fp") != meta.device_fp():
        raise InvalidRequest("pending_state_invalid")
    user = store.get_user(conn, state["uid"])
    if user is None or user["status"] != "active":
        raise InvalidRequest("pending_user_invalid")
    return state, user


@router.post("/login/totp")
async def login_totp(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    try:
        check_csrf(request, s, form_token=form.get("csrf_token"))
        state, user = _pending_state(request, s, conn)
    except (CsrfError, InvalidRequest):
        return _login_page(request, s, conn, error="验证状态已失效，请重新登录", status=401)

    meta = meta_of(request, s)
    wait = ratelimit.peek(conn, "mfa", f"{user['id']}")
    if wait:
        return _login_page(request, s, conn, status=429,
                           error=f"验证码尝试过于频繁，请 {wait} 秒后再试")

    row = store.get_totp(conn, user["id"])
    code = (form.get("code") or "").strip()
    if row is None or not row["confirmed_at"]:
        raise InvalidRequest("totp_not_enrolled")
    secret = store.totp_secret(s, row)
    ok, step = (False, 0)
    if secret:
        ok, step = totp_mod.verify(secret, code, last_used_step=row["last_used_step"],
                                   digits=row["digits"], period=row["period"])

    if not ok:
        ratelimit.hit(conn, "mfa", user["id"])
        log_event(conn, s, meta, event="mfa_failed", outcome="failure", actor_id=user["id"],
                  target="totp", risk=35)
        return _login_page(request, s, conn, status=401, error="验证码不正确")

    if not store.mark_totp_step(conn, user["id"], step):
        raise InvalidCredentials("totp_replayed")
    ratelimit.reset(conn, "mfa", user["id"])
    resp = _complete_login(request, conn, dict(user), {"pwd", "totp"}, state.get("next", "/account"),
                           detail={"new_device": not state.get("known", True)})
    return resp


@router.post("/login/recovery")
async def login_recovery(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    try:
        check_csrf(request, s, form_token=form.get("csrf_token"))
        state, user = _pending_state(request, s, conn)
    except (CsrfError, InvalidRequest):
        return _login_page(request, s, conn, error="验证状态已失效，请重新登录", status=401)

    meta = meta_of(request, s)
    wait = ratelimit.peek(conn, "mfa", user["id"])
    if wait:
        return _login_page(request, s, conn, status=429, error=f"尝试过于频繁，请 {wait} 秒后再试")

    normalized = (form.get("code") or "").strip().lower().replace(" ", "")
    if not store.consume_recovery_code(conn, user["id"], hash_token(normalized)):
        ratelimit.hit(conn, "mfa", user["id"])
        log_event(conn, s, meta, event="mfa_failed", outcome="failure", actor_id=user["id"],
                  target="recovery", risk=45)
        return _login_page(request, s, conn, status=401, error="恢复码无效或已使用")

    ratelimit.reset(conn, "mfa", user["id"])
    audit.security_event(conn, severity="high", kind="recovery_code_used", user_id=user["id"],
                         ip_hash=sess_mod.ip_hash(s.pepper, meta.ip), detail={})
    return _complete_login(request, conn, dict(user), {"pwd", "recovery"},
                           state.get("next", "/account"), risk=50,
                           detail={"recovery_used": True})


# --------------------------------------------------------------------------- #
# Passkey：登录（可作第一因子）
# --------------------------------------------------------------------------- #
@router.post("/webauthn/login/begin")
async def passkey_login_begin(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    payload = await read_form(request)
    check_csrf(request, s, form_token=payload.get("csrf"))
    username = (payload.get("username") or "").strip()[:64]
    meta = meta_of(request, s)

    allow: list[dict] = []
    uid = None
    if username:
        user = store.get_user_by_username(conn, username)
        if user is not None and user["status"] == "active":
            uid = user["id"]
            for p in store.list_passkeys(conn, uid):
                if not p["cloned_flag"]:
                    allow.append({"type": "public-key", "id": p["credential_id"]})
        # 用户不存在时刻意返回空 allowCredentials：不泄露账号是否存在，
        # 浏览器会走 discoverable 流程并最终失败

    challenge = b64u_encode(secrets.token_bytes(32))
    store.create_challenge(conn, challenge, user_id=uid, purpose="login", ttl=PENDING_TTL)
    state = seal(s, {"ch": challenge, "uid": uid, "fp": meta.device_fp(),
                     "mode": "login", "at": int(time.time())}, ttl=PENDING_TTL)
    return JSONResponse({
        "state": state,
        "publicKey": {
            "challenge": challenge,
            "rpId": _rp_id(s),
            "timeout": 60000,
            "userVerification": "required",
            "allowCredentials": allow,
        },
    })


@router.post("/webauthn/login/finish")
async def passkey_login_finish(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    payload = await read_form(request)
    check_csrf(request, s, form_token=payload.get("csrf"))
    meta = meta_of(request, s)
    state = unseal(s, payload.get("state"))
    if not state or state.get("mode") != "login" or state.get("fp") != meta.device_fp():
        raise InvalidRequest("passkey_state_invalid")

    # 挑战必须一次性消费：即使认证器 signCount 恒为 0（同步凭据），也无法重放断言
    if store.consume_challenge(conn, state.get("ch", ""), purpose="login") is None:
        log_event(conn, s, meta, event="passkey_challenge_replay", outcome="denied", risk=70)
        raise InvalidRequest("challenge_invalid_or_used")

    cred_id = payload.get("rawId") or payload.get("id") or ""
    cred = store.get_passkey_by_cred(conn, cred_id)
    if cred is None or cred["cloned_flag"]:
        log_event(conn, s, meta, event="passkey_unknown_credential", outcome="failure", risk=40)
        raise InvalidCredentials("unknown_credential")
    if state.get("uid") and cred["user_id"] != state["uid"]:
        log_event(conn, s, meta, event="passkey_user_mismatch", outcome="failure", risk=60,
                  actor_id=cred["user_id"])
        raise InvalidCredentials("user_mismatch")

    user = store.get_user(conn, cred["user_id"])
    if user is None or user["status"] != "active":
        raise InvalidCredentials("user_inactive")

    try:
        result = webauthn.verify_assertion(
            client_data_json=base64.urlsafe_b64decode(_pad(payload.get("clientDataJSON", ""))),
            authenticator_data=base64.urlsafe_b64decode(_pad(payload.get("authenticatorData", ""))),
            signature=base64.urlsafe_b64decode(_pad(payload.get("signature", ""))),
            public_key_pem=cred["public_key_pem"], alg=cred["alg"],
            expected_challenge=state["ch"], allowed_origins=_origins(s),
            rp_id=_rp_id(s), stored_sign_count=cred["sign_count"],
        )
    except webauthn.WebAuthnError as exc:
        log_event(conn, s, meta, event="passkey_verify_failed", outcome="failure", risk=45,
                  actor_id=cred["user_id"], detail={"error": str(exc)[:120]})
        raise InvalidCredentials(str(exc))

    if result["cloned"]:
        conn.execute("UPDATE webauthn_credentials SET cloned_flag=1 WHERE id=?", (cred["id"],))
        audit.security_event(conn, severity="critical", kind="passkey_clone_suspected",
                             user_id=cred["user_id"],
                             ip_hash=sess_mod.ip_hash(s.pepper, meta.ip),
                             detail={"credential": cred_id[:16]})
        raise InvalidCredentials("sign_count_regression")

    store.touch_passkey(conn, cred["id"], result["sign_count"],
                        sess_mod.ip_hash(s.pepper, meta.ip), cloned=False)
    known_device = store.is_known_device(conn, user["id"], meta.device_fp())
    store.upsert_device(conn, user["id"], meta.device_fp(), label=meta.ua[:64])
    return _complete_login(request, conn, dict(user), {"passkey"}, state.get("next", "/account"),
                           detail={"new_device": not known_device, "phishing_resistant": True},
                           as_json=True)


@router.post("/webauthn/2fa/begin")
async def passkey_2fa_begin(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    payload = await read_form(request)
    check_csrf(request, s, form_token=payload.get("csrf"))
    state, user = _pending_state(request, s, conn)
    allow = [{"type": "public-key", "id": p["credential_id"]}
             for p in store.list_passkeys(conn, user["id"]) if not p["cloned_flag"]]
    if not allow:
        raise InvalidRequest("no_passkey")
    challenge = b64u_encode(secrets.token_bytes(32))
    store.create_challenge(conn, challenge, user_id=user["id"], purpose="2fa", ttl=PENDING_TTL)
    new_state = seal(s, {**state, "ch": challenge, "mode": "2fa", "at": int(time.time())},
                     ttl=PENDING_TTL)
    return JSONResponse({
        "state": new_state,
        "publicKey": {"challenge": challenge, "rpId": _rp_id(s), "timeout": 60000,
                      "userVerification": "required", "allowCredentials": allow},
    })


@router.post("/webauthn/2fa/finish")
async def passkey_2fa_finish(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    payload = await read_form(request)
    check_csrf(request, s, form_token=payload.get("csrf"))
    meta = meta_of(request, s)
    state = unseal(s, payload.get("state"))
    if not state or state.get("mode") != "2fa" or state.get("fp") != meta.device_fp():
        raise InvalidRequest("passkey_state_invalid")
    user = store.get_user(conn, state["uid"])
    if user is None:
        raise InvalidCredentials("user_inactive")

    if store.consume_challenge(conn, state.get("ch", ""), purpose="2fa") is None:
        log_event(conn, s, meta, event="passkey_challenge_replay", outcome="denied", risk=70,
                  actor_id=user["id"])
        raise InvalidRequest("challenge_invalid_or_used")

    cred_id = payload.get("rawId") or payload.get("id") or ""
    cred = store.get_passkey_by_cred(conn, cred_id)
    if cred is None or cred["user_id"] != user["id"] or cred["cloned_flag"]:
        raise InvalidCredentials("credential_invalid")
    try:
        result = webauthn.verify_assertion(
            client_data_json=base64.urlsafe_b64decode(_pad(payload.get("clientDataJSON", ""))),
            authenticator_data=base64.urlsafe_b64decode(_pad(payload.get("authenticatorData", ""))),
            signature=base64.urlsafe_b64decode(_pad(payload.get("signature", ""))),
            public_key_pem=cred["public_key_pem"], alg=cred["alg"],
            expected_challenge=state["ch"], allowed_origins=_origins(s),
            rp_id=_rp_id(s), stored_sign_count=cred["sign_count"],
        )
    except webauthn.WebAuthnError as exc:
        raise InvalidCredentials(str(exc))
    if result["cloned"]:
        conn.execute("UPDATE webauthn_credentials SET cloned_flag=1 WHERE id=?", (cred["id"],))
        audit.security_event(conn, severity="critical", kind="passkey_clone_suspected",
                             user_id=user["id"], detail={"credential": cred_id[:16]})
        raise InvalidCredentials("sign_count_regression")

    store.touch_passkey(conn, cred["id"], result["sign_count"],
                        sess_mod.ip_hash(s.pepper, meta.ip), cloned=False)
    amr = set(state.get("amr") or ["pwd"]) | {"passkey"}
    return _complete_login(request, conn, dict(user), amr, state.get("next", "/account"),
                           detail={"new_device": not state.get("known", True)}, as_json=True)


# --------------------------------------------------------------------------- #
# Passkey：注册（需已登录，且满足强度要求或为首次绑定）
# --------------------------------------------------------------------------- #
@router.post("/webauthn/register/begin")
async def passkey_register_begin(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    payload = await read_form(request)
    check_csrf(request, s, form_token=payload.get("csrf"))
    sess = require_session(request, conn)
    user = store.get_user(conn, sess["user_id"])

    # 首次绑定（尚无任何第二因子）允许 AAL1，但要求最近 5 分钟内刚做过密码验证；
    # 已有第二因子时则要求 AAL2，防止「会话被临时借用后静默植入攻击者凭据」。
    has_second = bool(_factors(conn, user["id"]) - {"recovery"})
    if has_second and policy.requires_step_up(sess["aal"], "bind_credential"):
        raise StepUpRequired(2, "bind_credential")
    if not has_second and int(time.time()) - sess["auth_time"] > s.step_up_window:
        raise StepUpRequired(2, "bind_credential_fresh_auth")

    existing = [{"type": "public-key", "id": p["credential_id"]}
                for p in store.list_passkeys(conn, user["id"]) if not p["cloned_flag"]]
    challenge = b64u_encode(secrets.token_bytes(32))
    store.create_challenge(conn, challenge, user_id=user["id"], purpose="register", ttl=PENDING_TTL)
    state = seal(s, {"ch": challenge, "uid": user["id"], "mode": "register",
                     "fp": meta_of(request, s).device_fp(), "at": int(time.time())}, ttl=PENDING_TTL)
    return JSONResponse({
        "state": state,
        "publicKey": {
            "challenge": challenge,
            "rp": {"id": _rp_id(s), "name": "统一身份认证"},
            "user": {"id": b64u_encode(user["id"].encode()), "name": user["username"],
                     "displayName": user["display_name"]},
            "pubKeyCredParams": [{"type": "public-key", "alg": -7},
                                 {"type": "public-key", "alg": -257}],
            "timeout": 120000,
            "attestation": "none",
            "authenticatorSelection": {"residentKey": "preferred",
                                       "userVerification": "required"},
            "excludeCredentials": existing,
        },
    })


@router.post("/webauthn/register/finish")
async def passkey_register_finish(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    payload = await read_form(request)
    check_csrf(request, s, form_token=payload.get("csrf"))
    sess = require_session(request, conn)
    meta = meta_of(request, s)
    state = unseal(s, payload.get("state"))
    if not state or state.get("mode") != "register" or state.get("uid") != sess["user_id"] \
            or state.get("fp") != meta.device_fp():
        raise InvalidRequest("passkey_state_invalid")

    if store.consume_challenge(conn, state.get("ch", ""), purpose="register") is None:
        raise InvalidRequest("challenge_invalid_or_used")

    try:
        result = webauthn.verify_registration(
            client_data_json=base64.urlsafe_b64decode(_pad(payload.get("clientDataJSON", ""))),
            attestation_object=base64.urlsafe_b64decode(_pad(payload.get("attestationObject", ""))),
            expected_challenge=state["ch"], allowed_origins=_origins(s), rp_id=_rp_id(s),
        )
    except webauthn.WebAuthnError as exc:
        log_event(conn, s, meta, event="passkey_register_failed", outcome="failure", risk=30,
                  actor_id=sess["user_id"], detail={"error": str(exc)[:120]})
        raise InvalidRequest(str(exc))

    if store.get_passkey_by_cred(conn, result["credential_id"]) is not None:
        raise InvalidRequest("credential_already_registered")

    nickname = (payload.get("nickname") or "Passkey")[:40]
    store.add_passkey(conn, user_id=sess["user_id"], result=result, nickname=nickname,
                      ip_hash=sess_mod.ip_hash(s.pepper, meta.ip))
    log_event(conn, s, meta, event="passkey_registered", outcome="success",
              actor_id=sess["user_id"], session_id=sess["id"], risk=10,
              detail={"aaguid": result["aaguid"]})
    return JSONResponse({"ok": True, "redirect": "/account?notice=passkey_added"})


def _pad(value: str) -> str:
    value = (value or "").strip()
    return value + "=" * (-len(value) % 4)


# --------------------------------------------------------------------------- #
# Passkey 作为 step-up 因子
# 没有这一步，「已启用 Passkey 的用户」在需要 AAL2/AAL3 的敏感操作前会陷入死锁
# （只能用密码，而密码拿不到更高 AAL），最终逼用户去关掉第二因子。
# --------------------------------------------------------------------------- #
@router.post("/webauthn/step-up/begin")
async def passkey_stepup_begin(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    payload = await read_form(request)
    check_csrf(request, s, form_token=payload.get("csrf"))
    sess = require_session(request, conn)
    action = (payload.get("action") or "")[:40]
    meta = meta_of(request, s)

    allow = [{"type": "public-key", "id": p["credential_id"]}
             for p in store.list_passkeys(conn, sess["user_id"]) if not p["cloned_flag"]]
    if not allow:
        raise InvalidRequest("no_passkey")

    challenge = b64u_encode(secrets.token_bytes(32))
    store.create_challenge(conn, challenge, user_id=sess["user_id"], purpose="stepup",
                           action=action, ttl=PENDING_TTL)
    state = seal(s, {"ch": challenge, "uid": sess["user_id"], "mode": "stepup",
                     "action": action, "fp": meta.device_fp()}, ttl=PENDING_TTL)
    return JSONResponse({
        "state": state,
        "publicKey": {"challenge": challenge, "rpId": _rp_id(s), "timeout": 60000,
                      "userVerification": "required", "allowCredentials": allow},
    })


@router.post("/webauthn/step-up/finish")
async def passkey_stepup_finish(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    payload = await read_form(request)
    check_csrf(request, s, form_token=payload.get("csrf"))
    sess = require_session(request, conn)
    meta = meta_of(request, s)
    state = unseal(s, payload.get("state"))
    if not state or state.get("mode") != "stepup" or state.get("uid") != sess["user_id"] \
            or state.get("fp") != meta.device_fp():
        raise InvalidRequest("passkey_state_invalid")

    row = store.consume_challenge(conn, state.get("ch", ""), purpose="stepup")
    if row is None:
        raise InvalidRequest("challenge_invalid_or_used")

    cred_id = payload.get("rawId") or payload.get("id") or ""
    cred = store.get_passkey_by_cred(conn, cred_id)
    if cred is None or cred["user_id"] != sess["user_id"] or cred["cloned_flag"]:
        raise InvalidCredentials("credential_invalid")
    try:
        result = webauthn.verify_assertion(
            client_data_json=base64.urlsafe_b64decode(_pad(payload.get("clientDataJSON", ""))),
            authenticator_data=base64.urlsafe_b64decode(_pad(payload.get("authenticatorData", ""))),
            signature=base64.urlsafe_b64decode(_pad(payload.get("signature", ""))),
            public_key_pem=cred["public_key_pem"], alg=cred["alg"],
            expected_challenge=state["ch"], allowed_origins=_origins(s),
            rp_id=_rp_id(s), stored_sign_count=cred["sign_count"],
        )
    except webauthn.WebAuthnError as exc:
        log_event(conn, s, meta, event="step_up_failed", outcome="failure",
                  actor_id=sess["user_id"], session_id=sess["id"], risk=55,
                  detail={"action": state.get("action"), "error": str(exc)[:100]})
        raise InvalidCredentials(str(exc))
    if result["cloned"]:
        conn.execute("UPDATE webauthn_credentials SET cloned_flag=1 WHERE id=?", (cred["id"],))
        audit.security_event(conn, severity="critical", kind="passkey_clone_suspected",
                             user_id=sess["user_id"], detail={"credential": cred_id[:16]})
        raise InvalidCredentials("sign_count_regression")

    store.touch_passkey(conn, cred["id"], result["sign_count"],
                        sess_mod.ip_hash(s.pepper, meta.ip), cloned=False)
    amr = set(filter(None, (sess["amr"] or "").split(","))) | {"passkey"}
    new_aal = policy.aal_for(amr)
    sess_mod.elevate(conn, sess, amr={"passkey"}, aal=new_aal)
    log_event(conn, s, meta, event="step_up_success", outcome="success", actor_id=sess["user_id"],
              session_id=sess["id"], detail={"action": state.get("action"), "aal": new_aal,
                                             "factor": "passkey"})
    return JSONResponse({"ok": True, "aal": new_aal, "redirect": "/account"})
