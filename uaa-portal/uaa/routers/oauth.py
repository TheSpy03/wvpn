"""OAuth2.1 / OIDC 授权端点 + CAS 兼容端点。

去掉的「常见但不安全」做法：
- 不支持 implicit / password / client_credentials 授权类型（令牌直接暴露给浏览器、无法吊销）；
- 不支持 PKCE plain；
- 不支持通配回调；
- 不支持把「未登录的授权请求参数」原样塞进 URL 后无条件回跳（开放重定向）；
- CAS 的 service 同样必须命中已注册回调白名单，禁止「白名单 IdP 自身域名」这类自我豁免。
"""
from __future__ import annotations

import html
import secrets
import time
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

from .. import audit, cas, pages, policy, ratelimit, slo, store, tokens
from ..db import write_tx
from .. import session as sess_mod
from ..crypto import hash_token
from ..deps import (check_csrf, get_conn, get_session, log_event, meta_of, pack_ctx,
                    read_form, require_session, unpack_ctx)
from ..errors import ApiError, InvalidClient, InvalidRequest

router = APIRouter()

_PARAMS = ("client_id", "redirect_uri", "response_type", "scope", "state",
           "code_challenge", "code_challenge_method", "nonce")


def _s(request: Request):
    return request.app.state.s


def _append_query(uri: str, **params) -> str:
    parts = urlsplit(uri)
    query = parts.query
    extra = urlencode({k: v for k, v in params.items() if v is not None})
    merged = f"{query}&{extra}" if query else extra
    return urlunsplit((parts.scheme, parts.netloc, parts.path, merged, parts.fragment))


# --------------------------------------------------------------------------- #
# 授权
# --------------------------------------------------------------------------- #
@router.get("/authorize")
def authorize(request: Request, conn=Depends(get_conn), client_id: str = "",
              redirect_uri: str = "", response_type: str = "code",
              scope: str = "openid profile", state: str = "",
              code_challenge: str = "", code_challenge_method: str = "S256",
              nonce: str = "", req: str = ""):
    s = _s(request)

    # 从登录流程返回时，参数一律取自服务端签名信封，不接受 URL 直接注入
    envelope_jti: str | None = None
    if req:
        ctx = unpack_ctx(s, req)
        if not ctx:
            raise InvalidRequest("授权请求已过期，请重新发起")
        client_id = ctx.get("client_id", "")
        redirect_uri = ctx.get("redirect_uri", "")
        response_type = ctx.get("response_type", "code")
        scope = ctx.get("scope", "openid profile")
        state = ctx.get("state", "")
        code_challenge = ctx.get("code_challenge", "")
        code_challenge_method = ctx.get("code_challenge_method", "S256")
        nonce = ctx.get("nonce", "")
        envelope_jti = ctx.get("jti")

    client_row = store.get_client(conn, client_id)
    if client_row is None:
        raise InvalidClient("unknown client")
    client = policy.validate_client_for_request(client_row, redirect_uri=redirect_uri,
                                                scope=scope, code_challenge=code_challenge,
                                                response_type=response_type,
                                                allow_insecure=not s.is_prod)
    if code_challenge and code_challenge_method != "S256":
        raise InvalidRequest("仅支持 S256")

    sess, reason = get_session(request, conn)
    if sess is None:
        envelope = pack_ctx(s, {k: v for k, v in {
            "client_id": client_id, "redirect_uri": redirect_uri,
            "response_type": response_type, "scope": scope, "state": state,
            "code_challenge": code_challenge, "code_challenge_method": code_challenge_method,
            "nonce": nonce}.items()})
        return RedirectResponse(f"/login?req={quote(envelope)}", status_code=303)

    if sess["aal"] < client["aal_min"]:
        # 强度不足：不降级放行，转去补认证（保留原请求）
        envelope = pack_ctx(s, {k: v for k, v in {
            "client_id": client_id, "redirect_uri": redirect_uri,
            "response_type": response_type, "scope": scope, "state": state,
            "code_challenge": code_challenge, "code_challenge_method": code_challenge_method,
            "nonce": nonce}.items()})
        return RedirectResponse(f"/step-up?action=authorize&req={quote(envelope)}", status_code=303)

    # 高危操作：非 openid 的敏感 scope 需要显式同意（防「静默授权」）
    sensitive = {"offline_access", "profile:read", "data:export"}
    if sensitive & set(scope.split()):
        envelope = pack_ctx(s, {k: v for k, v in {
            "client_id": client_id, "redirect_uri": redirect_uri,
            "response_type": response_type, "scope": scope, "state": state,
            "code_challenge": code_challenge, "code_challenge_method": code_challenge_method,
            "nonce": nonce}.items()})
        csrf = request.cookies.get(sess_mod.csrf_cookie_name(s)) or secrets.token_urlsafe(24)
        resp = HTMLResponse(pages.consent_page(
            client_name=client["name"], scopes=scope.split(), ctx=envelope, csrf=csrf,
            aal=sess["aal"], required_aal=client["aal_min"]))
        resp.set_cookie(sess_mod.csrf_cookie_name(s), csrf, max_age=s.session_abs_ttl,
                        httponly=False, secure=s.cookie_secure, samesite="lax", path="/")
        return resp

    return _issue_code(request, conn, sess, client, redirect_uri=redirect_uri, scope=scope,
                       state=state, code_challenge=code_challenge, nonce=nonce,
                       envelope_jti=envelope_jti)


@router.post("/authorize/decision")
async def authorize_decision(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    ctx = unpack_ctx(s, form.get("ctx", ""))
    if not ctx:
        raise InvalidRequest("授权请求已过期")
    sess = require_session(request, conn)

    if form.get("decision") != "allow":
        log_event(conn, s, meta_of(request, s), event="authorize_denied", outcome="denied",
                  actor_id=sess["user_id"], client_id=ctx["client_id"])
        uri = _append_query(ctx["redirect_uri"], error="access_denied", state=ctx.get("state"))
        return RedirectResponse(uri, status_code=303)

    client_row = store.get_client(conn, ctx["client_id"])
    if client_row is None:
        raise InvalidClient("unknown client")
    client = policy.validate_client_for_request(
        client_row, redirect_uri=ctx["redirect_uri"], scope=ctx["scope"],
        code_challenge=ctx["code_challenge"], response_type=ctx["response_type"],
        allow_insecure=not s.is_prod)
    return _issue_code(request, conn, sess, client, redirect_uri=ctx["redirect_uri"],
                       scope=ctx["scope"], state=ctx.get("state", ""),
                       code_challenge=ctx["code_challenge"], nonce=ctx.get("nonce", ""),
                       envelope_jti=ctx.get("jti"))


def _issue_code(request, conn, sess, client, *, redirect_uri: str, scope: str,
                state: str, code_challenge: str, nonce: str,
                envelope_jti: str | None = None):
    s = _s(request)
    meta = meta_of(request, s)
    now = int(time.time())
    code = secrets.token_urlsafe(32)
    # 信封一次性：不消费的话，同一个 /authorize?...req=... 在 10 分钟内可以反复
    # 换出授权码，而这段 URL 恰好会进浏览器历史、Referer 与代理日志。
    # 先独立提交「消费」，再开票：如果把两者放进同一个事务，
    # 重放分支抛错会连审计一起回滚 —— 那就等于「检测到攻击但没留下证据」。
    with write_tx(conn):
        fresh = store.consume_ctx(conn, envelope_jti, purpose="authorize",
                                  user_id=sess["user_id"])
    if not fresh:
        audit.security_event(conn, severity="medium", kind="auth_envelope_replay",
                             user_id=sess["user_id"],
                             ip_hash=sess_mod.ip_hash(s.pepper, meta.ip),
                             detail={"client_id": client["client_id"],
                                     "session": sess["id"]})
        log_event(conn, s, meta, event="auth_envelope_replay", outcome="denied",
                  actor_id=sess["user_id"], client_id=client["client_id"],
                  session_id=sess["id"], risk=60)
        raise ApiError("invalid_request", "该授权请求已使用，请重新发起", 400)

    with write_tx(conn):
        conn.execute(
            """INSERT INTO auth_codes(code_hash,client_id,user_id,session_id,redirect_uri,scope,
                   code_challenge,code_challenge_method,nonce,aal,amr,auth_time,issued_at,
                   expires_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (hash_token(code), client["client_id"], sess["user_id"], sess["id"], redirect_uri,
             scope, code_challenge, "S256", nonce or None, sess["aal"], sess["amr"],
             sess["auth_time"], now, now + s.auth_code_ttl),
        )
    log_event(conn, s, meta_of(request, s), event="authorize_code_issued", outcome="success",
              actor_id=sess["user_id"], client_id=client["client_id"], session_id=sess["id"],
              detail={"scope": scope, "redirect_host": urlsplit(redirect_uri).hostname})
    return RedirectResponse(_append_query(redirect_uri, code=code, state=state or None),
                            status_code=303)


# --------------------------------------------------------------------------- #
# 令牌
# --------------------------------------------------------------------------- #
def _authenticate_client(conn, s, form: dict, request: Request) -> dict:
    client_id = form.get("client_id") or ""
    if not client_id:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("basic "):
            import base64

            try:
                raw = base64.b64decode(auth[6:]).decode()
                client_id, _, secret = raw.partition(":")
                form["client_secret"] = secret
            except Exception:
                raise InvalidClient("basic auth 解析失败")
    row = store.get_client(conn, client_id)
    if row is None:
        raise InvalidClient("unknown client")
    client = dict(row)
    if client["status"] != "active":
        raise InvalidClient("client disabled")
    if client["type"] == "confidential":
        secret = form.get("client_secret") or ""
        if not secret or not client["secret_hash"]:
            raise InvalidClient("missing client secret")
        import hmac

        if not hmac.compare_digest(hash_token(secret), client["secret_hash"]):
            log_event(conn, s, meta_of(request, s), event="client_auth_failed", outcome="failure",
                      actor_type="client", client_id=client_id, risk=50)
            raise InvalidClient("bad client secret")
    return client


@router.post("/token")
async def token_endpoint(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)

    # 令牌端点按客户端维度限速，防「用合法 code 反复试探 PKCE verifier」
    client_id_raw = form.get("client_id", "")
    if ratelimit.peek(conn, "token", client_id_raw or "anon"):
        raise ApiError("rate_limited", "请求过于频繁", 429)

    grant_type = form.get("grant_type", "")
    client = _authenticate_client(conn, s, form, request)
    meta = meta_of(request, s)

    if grant_type == "authorization_code":
        return _grant_code(conn, s, client, form, meta, request)
    if grant_type == "refresh_token":
        return _grant_refresh(conn, s, client, form, meta, request)
    ratelimit.hit(conn, "token", client_id_raw or "anon")
    raise InvalidRequest("不支持的 grant_type")


def _grant_code(conn, s, client, form, meta, request):
    code = form.get("code", "")
    verifier = form.get("code_verifier", "")
    redirect_uri = form.get("redirect_uri", "")
    if not code:
        raise InvalidRequest("缺少 code")

    with write_tx(conn):
        row = conn.execute("SELECT * FROM auth_codes WHERE code_hash=?",
                           (hash_token(code),)).fetchone()
        now = int(time.time())
        if row is None:
            raise ApiError("invalid_grant", "授权码无效", 400)
        if row["consumed_at"]:
            # 授权码重放：这是明确的攻击信号，吊销该用户全部会话
            audit.security_event(conn, severity="high", kind="auth_code_replay",
                                 user_id=row["user_id"],
                                 ip_hash=sess_mod.ip_hash(s.pepper, meta.ip),
                                 detail={"client_id": row["client_id"]})
            sess_mod.revoke_all(conn, row["user_id"], "auth_code_replay")
            log_event(conn, s, meta, event="auth_code_replay", outcome="denied", risk=85,
                      actor_id=row["user_id"], client_id=row["client_id"])
            raise ApiError("invalid_grant", "授权码已使用", 400)
        if row["expires_at"] <= now:
            raise ApiError("invalid_grant", "授权码已过期", 400)
        if row["client_id"] != client["client_id"]:
            raise ApiError("invalid_grant", "授权码与客户端不匹配", 400)
        # 必须显式提供 redirect_uri 且与授权时完全一致：
        # 「不传就跳过校验」是 OAuth 实现里的经典漏洞，等于给拦截者留了后门
        if not redirect_uri or row["redirect_uri"] != redirect_uri:
            log_event(conn, s, meta, event="auth_code_redirect_mismatch", outcome="denied",
                      risk=70, client_id=client["client_id"])
            raise ApiError("invalid_grant", "回调地址不匹配", 400)

        if client["type"] == "public" or client["require_pkce"]:
            if not policy.check_pkce(row["code_challenge"], verifier):
                ratelimit.hit(conn, "token", client["client_id"])
                raise ApiError("invalid_grant", "PKCE 校验失败", 400)

        # 原子消费：并发下只有一次能成功（防两个请求同时兑换同一 code）
        cur = conn.execute(
            "UPDATE auth_codes SET consumed_at=?, consumed_ip_hash=? "
            "WHERE code_hash=? AND consumed_at IS NULL",
            (now, sess_mod.ip_hash(s.pepper, meta.ip), row["code_hash"]))
        if (cur.rowcount or 0) != 1:
            raise ApiError("invalid_grant", "授权码已使用", 400)

    # 会话必须仍然有效：用户可能在授权后立刻被踢下线
    sess_row = conn.execute("SELECT * FROM sessions WHERE id=?", (row["session_id"],)).fetchone()
    if sess_row is None or sess_row["revoked_at"] or sess_row["expires_at"] <= now:
        raise ApiError("invalid_grant", "登录状态已失效", 400)

    user = store.get_user(conn, row["user_id"])
    if user is None or user["status"] != "active":
        raise ApiError("invalid_grant", "账号不可用", 400)

    amr = set(filter(None, (row["amr"] or "").split(",")))
    access = tokens.issue_access_token(conn, s, user_id=user["id"], client_id=client["client_id"],
                                       session_id=row["session_id"], scope=row["scope"],
                                       aal=int(row["aal"]))
    id_token = tokens.issue_id_token(s, user=dict(user), client_id=client["client_id"],
                                     scope=row["scope"], amr=amr, aal=int(row["aal"]),
                                     auth_time=int(row["auth_time"]), nonce=row["nonce"],
                                     access_token=access)
    refresh = None
    if "offline_access" in (row["scope"] or "").split():
        refresh, _ = tokens.issue_refresh_token(
            conn, s, user_id=user["id"], client_id=client["client_id"],
            session_id=row["session_id"], scope=row["scope"], aal=int(row["aal"]))

    log_event(conn, s, meta, event="token_issued", outcome="success", actor_id=user["id"],
              client_id=client["client_id"], session_id=row["session_id"],
              detail={"grant": "authorization_code", "aal": int(row["aal"])})
    body = {"access_token": access, "token_type": "Bearer", "expires_in": s.access_token_ttl,
            "id_token": id_token, "scope": row["scope"]}
    if refresh:
        body["refresh_token"] = refresh
    resp = JSONResponse(body)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Pragma"] = "no-cache"
    return resp


def _grant_refresh(conn, s, client, form, meta, request):
    token = form.get("refresh_token", "")
    if not token:
        raise InvalidRequest("缺少 refresh_token")
    try:
        new_token, family, old = tokens.rotate_refresh_token(conn, s, token,
                                                             client_id=client["client_id"])
    except ApiError:
        audit.security_event(conn, severity="high", kind="refresh_token_reuse",
                             ip_hash=sess_mod.ip_hash(s.pepper, meta.ip),
                             detail={"client_id": client["client_id"]})
        raise
    user = store.get_user(conn, old["user_id"])
    if user is None or user["status"] != "active":
        raise ApiError("invalid_grant", "账号不可用", 400)
    amr: set[str] = set()
    sess_row = conn.execute("SELECT amr FROM sessions WHERE id=?", (old["session_id"],)).fetchone()
    if sess_row:
        amr = set(filter(None, (sess_row["amr"] or "").split(",")))
    access = tokens.issue_access_token(conn, s, user_id=user["id"], client_id=client["client_id"],
                                       session_id=old["session_id"], scope=old["scope"],
                                       aal=int(old["aal"]))
    id_token = tokens.issue_id_token(s, user=dict(user), client_id=client["client_id"],
                                     scope=old["scope"], amr=amr, aal=int(old["aal"]),
                                     auth_time=int(time.time()), nonce=None, access_token=access)
    log_event(conn, s, meta, event="token_refreshed", outcome="success", actor_id=user["id"],
              client_id=client["client_id"])
    resp = JSONResponse({"access_token": access, "token_type": "Bearer",
                         "expires_in": s.access_token_ttl, "id_token": id_token,
                         "refresh_token": new_token, "scope": old["scope"]})
    resp.headers["Cache-Control"] = "no-store"
    return resp


# --------------------------------------------------------------------------- #
# UserInfo / JWKS
# --------------------------------------------------------------------------- #
@router.get("/userinfo")
def userinfo(request: Request, conn=Depends(get_conn)):
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise ApiError("invalid_token", "缺少访问令牌", 401)
    info = tokens.verify_access_token(conn, auth[7:].strip())
    user = store.get_user(conn, info["user_id"])
    if user is None or user["status"] != "active":
        raise ApiError("invalid_token", "账号不可用", 401)
    claims = {"sub": user["id"], "acr": f"aal{info['aal']}"}
    scope = set((info["scope"] or "").split())
    if "profile" in scope:
        claims.update({"preferred_username": user["username"], "name": user["display_name"]})
    resp = JSONResponse(claims)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@router.get("/jwks.json")
def jwks(request: Request):
    from ..crypto import public_jwks

    resp = JSONResponse(public_jwks(request.app.state.s.sig_keys))
    resp.headers["Cache-Control"] = "public, max-age=300"
    return resp


# --------------------------------------------------------------------------- #
# 登出
# --------------------------------------------------------------------------- #
def _do_logout(request, conn, sess, resp):
    s = _s(request)
    now = int(time.time())
    conn.execute("UPDATE access_tokens SET revoked_at=? WHERE session_id=? AND revoked_at IS NULL",
                 (now, sess["id"]))
    conn.execute("UPDATE refresh_tokens SET revoked_at=? WHERE session_id=? AND revoked_at IS NULL",
                 (now, sess["id"]))
    conn.execute("UPDATE sessions SET revoked_at=?, revoke_reason='logout' WHERE id=?",
                 (now, sess["id"]))
    resp.delete_cookie(sess_mod.cookie_name(s), **sess_mod.delete_cookie_kwargs(s))
    log_event(conn, s, meta_of(request, s), event="logout", outcome="success",
              actor_id=sess["user_id"], session_id=sess["id"])

    return resp


def _notify_slo(request, conn, sess) -> None:
    """通知 WebVPN 网关撤销它那边的会话。

    没有这一步，用户「退出」后回到站点仍然直接进去了 —— 本系统登出，
    另一个系统毫不知情，是单点登录最常见的坑。

    带的是**对方能认的账号名**，不是本系统的内部 ID：UAA 的 user_id 是 usr_xxx，
    而网关从 CAS 拿到的身份是 username。两边各说各话时，请求会到达、验签也会通过，
    但按 ID 一查是 0 条 —— 日志写着「已处理」，实际一个人都没踢下线。

    这个函数会**同步发起一次 HTTP 请求**，因此绝不能直接在 async 端点里调用：
    线上两个系统跑在同一个进程、同一个事件循环里，同步等待等于把事件循环占住，
    对端永远排不上号，只能等到自己超时。async 端点必须用线程池包一层。
    """
    s = _s(request)
    row = store.get_user(conn, sess["user_id"])
    account = row["username"] if row is not None else sess["user_id"]
    ok, why = slo.notify_vpn(s, account)
    if not ok and why != "not_configured":
        log_event(conn, s, meta_of(request, s), event="slo_notify_failed",
                  outcome="failure", risk=20, actor_id=sess["user_id"],
                  detail={"peer": "webvpn", "error": why})


@router.get("/logout")
def logout_page(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    sess, _ = get_session(request, conn)
    if sess is None:
        return RedirectResponse("/login", status_code=303)
    csrf = request.cookies.get(sess_mod.csrf_cookie_name(s)) or secrets.token_urlsafe(24)
    body = f"""<section class="card"><h1>退出登录</h1>
    <p>确认要退出当前账号吗？</p>
    <form method="post" action="/logout">
      <input type="hidden" name="csrf_token" value="{html.escape(csrf, quote=True)}">
      <button class="btn" type="submit">退出</button>
    </form></section>"""
    resp = HTMLResponse(pages.layout("退出登录", body, csrf=csrf, show_nav=True))
    resp.set_cookie(sess_mod.csrf_cookie_name(s), csrf, max_age=s.session_abs_ttl,
                    httponly=False, secure=s.cookie_secure, samesite="lax", path="/")
    return resp


@router.get("/logout/complete")
def logout_complete(request: Request, uid: str = "", ts: str = "", sig: str = "",
                    conn=Depends(get_conn)):
    """网关侧的「退出」跳到这里，一次点击把两边都退掉。

    用 GET 是为了能直接被 303 过来（POST 跨系统跳转要把表单搬过去，很别扭）。
    GET 登出本身有 CSRF 风险 —— 别人放个 `<img src>` 就能让你下线；所以这里
    必须带密钥签名，签名只可能在两个系统之间产生，第三方页面伪造不出来。
    """
    s = _s(request)
    if not slo.verify(s.slo_secret, uid, ts, sig):
        raise InvalidRequest("slo_signature_invalid")
    sess, _ = get_session(request, conn)
    resp = RedirectResponse("/login", status_code=303)
    # uid 来自网关，是 CAS 里的账号名；本地会话认的是内部 user_id，中间要换一次。
    user = store.get_user_by_username(conn, uid)
    if sess is not None and user is not None and sess["user_id"] == user["id"]:
        # 对端已经退过了，这里不必再反向通知一次
        return _do_logout(request, conn, sess, resp)
    return resp


@router.post("/logout")
async def logout_submit(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    sess, _ = get_session(request, conn)
    if sess is None:
        return RedirectResponse("/login", status_code=303)

    target = "/login"
    hint = form.get("post_logout_redirect_uri", "")
    if hint:
        client_id = form.get("client_id", "")
        row = store.get_client(conn, client_id)
        if row is not None:
            try:
                target = policy.validate_post_logout_uri(dict(row), hint)
            except Exception:
                target = "/login"

    resp = RedirectResponse(target, status_code=303)
    resp = _do_logout(request, conn, sess, resp)
    # 放到线程池：这里是 async 端点，同步等一个「发往自己进程另一部分」的请求
    # 会互锁（本进程的事件循环被占着，对方永远处理不到）。
    from starlette.concurrency import run_in_threadpool

    await run_in_threadpool(_notify_slo, request, conn, sess)
    return resp


# --------------------------------------------------------------------------- #
# CAS 兼容（service 注册制 + 一次性 ticket + 不降级）
# --------------------------------------------------------------------------- #
def _cas_service(conn, s, service: str):
    """查询 service 注册信息。

    未注册、结构非法、或指向统一认证自身域名，一律返回 None。
    最后一条是整个 CAS 集成里最重要的一条：它让「把 IdP 加进白名单」这种
    看起来合理的配置错误无法生效。
    """
    try:
        return cas.lookup(conn, s, service)
    except InvalidRequest:
        return None


@router.get("/cas/login")
def cas_login(request: Request, conn=Depends(get_conn), service: str = "",
              renew: str = "", retry: str = ""):
    s = _s(request)
    if not service:
        raise InvalidRequest("缺少 service 参数")
    svc = _cas_service(conn, s, service)
    if svc is None:
        log_event(conn, s, meta_of(request, s), event="cas_service_rejected", outcome="denied",
                  risk=60,
                  detail={"service_host": cas.host_of(service),
                          "self_reference": cas.is_self_service(service, s.self_hosts, s.self_path)})
        raise InvalidRequest("service 未注册或不允许")

    sess, _ = get_session(request, conn)
    if renew or sess is None:
        envelope = pack_ctx(s, {"cas_service": svc["service_url"]})
        return RedirectResponse(f"/login?req={quote(envelope)}", status_code=303)

    # 认证强度不足时必须提权，绝不「降级放行」：
    # 若在这里把 AAL1 的票据发给要求 AAL2 的接入方，aal_min 这个字段就只是装饰。
    if sess["aal"] < svc["aal_min"]:
        if retry == "1":
            audit.security_event(conn, severity="medium", kind="cas_aal_insufficient",
                                 user_id=sess["user_id"],
                                 ip_hash=sess_mod.ip_hash(s.pepper, meta_of(request, s).ip),
                                 detail={"service_host": cas.host_of(svc["service_url"]),
                                         "session": sess["id"],
                                         "need": svc["aal_min"], "have": sess["aal"]})
            # 这条给用户看：它是「用户可以采取行动」的信息，泛化成「参数不合法」
            # 只会让用户反复重试。内容不含任何账号或策略细节。
            raise ApiError(
                code="insufficient_aal", status=403,
                message=f"该应用要求 AAL{svc['aal_min']} 认证强度，"
                        f"当前会话为 AAL{sess['aal']}，请先在账户页绑定 Passkey 或动态口令")
        log_event(conn, s, meta_of(request, s), event="cas_step_up_required", outcome="denied",
                  actor_id=sess["user_id"], session_id=sess["id"], risk=20,
                  detail={"need": svc["aal_min"], "have": sess["aal"]})
        nxt = "/cas/login?retry=1&service=" + quote(svc["service_url"], safe="")
        return RedirectResponse(
            f"/step-up?action=cas_service&need={svc['aal_min']}&next={quote(nxt, safe='')}",
            status_code=303)

    ticket = "ST-" + secrets.token_urlsafe(32)
    now = int(time.time())
    conn.execute(
        """INSERT INTO tickets(ticket_hash,service,user_id,session_id,aal,amr,issued_at,expires_at)
           VALUES (?,?,?,?,?,?,?,?)""",
        (hash_token(ticket), svc["service_url"], sess["user_id"], sess["id"], sess["aal"],
         sess["amr"], now, now + s.ticket_ttl))
    log_event(conn, s, meta_of(request, s), event="cas_ticket_issued", outcome="success",
              actor_id=sess["user_id"], session_id=sess["id"],
              detail={"service_host": cas.host_of(svc["service_url"]),
                      "client_id": svc["client_id"]})
    return RedirectResponse(_append_query(svc["service_url"], ticket=ticket), status_code=303)


@router.api_route("/cas/serviceValidate", methods=["GET", "POST"])
async def cas_service_validate(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    params = dict(request.query_params)
    if request.method == "POST":
        params.update(await read_form(request))
    service = params.get("service", "")
    ticket = params.get("ticket", "")

    def fail(reason: str) -> PlainTextResponse:
        log_event(conn, s, meta_of(request, s), event="cas_validate_failed", outcome="failure",
                  risk=55, detail={"reason": reason,
                                   "service_host": cas.host_of(service) if service else None})
        # CAS 客户端约定：任何失败都以 200 + authenticationFailure 返回，
        # 这样客户端不会把「校验失败」误判成「网络故障」而重试。
        return PlainTextResponse(cas.failure_xml(reason), media_type="application/xml")

    if not service or not ticket:
        return fail("缺少参数")
    svc = _cas_service(conn, s, service)
    if svc is None:
        return fail("service 未注册")
    if len(ticket) > 512:
        return fail("票据格式非法")

    now = int(time.time())
    row = conn.execute("SELECT * FROM tickets WHERE ticket_hash=?",
                       (hash_token(ticket),)).fetchone()
    if row is None:
        return fail("票据不存在")
    if row["consumed_at"]:
        # 票据重放意味着票据在传输中被截获，按失陷处理：吊销该用户全部会话
        audit.security_event(conn, severity="high", kind="cas_ticket_replay",
                             user_id=row["user_id"],
                             ip_hash=sess_mod.ip_hash(s.pepper, meta_of(request, s).ip),
                             detail={"service_host": cas.host_of(service)})
        sess_mod.revoke_all(conn, row["user_id"], "cas_ticket_replay")
        return fail("票据已使用")
    if row["expires_at"] <= now:
        return fail("票据已过期")
    if row["service"] != svc["service_url"]:
        return fail("票据与 service 不匹配")

    cur = conn.execute("UPDATE tickets SET consumed_at=?, consumed_by=? "
                       "WHERE ticket_hash=? AND consumed_at IS NULL",
                       (now, svc["service_url"], row["ticket_hash"]))
    if (cur.rowcount or 0) != 1:
        return fail("票据已使用")

    user = store.get_user(conn, row["user_id"])
    if user is None or user["status"] != "active":
        return fail("账号不可用")
    if row["aal"] < svc["aal_min"]:
        # 票据签发后策略被调高，或库被改：以注册表的当前要求为准
        return fail("认证强度不足")

    attrs = (f"<cas:user>{html.escape(user['username'])}</cas:user>"
             f"<cas:attributes><cas:displayName>{html.escape(user['display_name'])}"
             f"</cas:displayName><cas:aal>{row['aal']}</cas:aal>"
             f"<cas:amr>{html.escape(row['amr'])}</cas:amr>"
             f"<cas:clientId>{html.escape(svc['client_id'])}</cas:clientId></cas:attributes>")
    log_event(conn, s, meta_of(request, s), event="cas_ticket_validated", outcome="success",
              actor_id=user["id"], session_id=row["session_id"],
              detail={"service_host": cas.host_of(service)})
    body = ("<cas:serviceResponse xmlns:cas='http://www.yale.edu/tp/cas'>"
            f"<cas:authenticationSuccess>{attrs}</cas:authenticationSuccess>"
            "</cas:serviceResponse>")
    return PlainTextResponse(body, media_type="application/xml")
