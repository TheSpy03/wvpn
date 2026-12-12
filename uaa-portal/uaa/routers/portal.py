"""账号安全中心与 step-up 提权。"""
from __future__ import annotations

import os
import secrets
import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import audit, pages, passwords, policy, ratelimit, store, totp as totp_mod
from .. import session as sess_mod
from ..deps import (check_csrf, get_conn, get_session, log_event, meta_of, read_form,
                    require_session, safe_next)
from ..errors import InvalidCredentials, InvalidRequest, RateLimited

router = APIRouter()

_ERRORS = {
    "bad_current_password": "当前密码不正确。",
    "weak_password": "新密码不符合强度要求，请重新设置。",
    "same_password": "新密码不能与当前密码相同。",
}

_NOTICES = {
    "passkey_added": "Passkey 已绑定，下次可直接用它登录。",
    "password_changed": "密码已更新，其他设备的会话已被下线。",
    "contact_submitted": "改绑申请已提交，冷却期内可随时撤销。",
    "contact_cancelled": "改绑申请已撤销。",
    "session_revoked": "该会话已下线。",
}


def _s(request: Request):
    return request.app.state.s


def _render(request, s, html_text, status=200):
    csrf = request.cookies.get(sess_mod.csrf_cookie_name(s)) or secrets.token_urlsafe(24)
    resp = HTMLResponse(html_text, status_code=status)
    resp.set_cookie(sess_mod.csrf_cookie_name(s), csrf, max_age=s.session_abs_ttl,
                    httponly=False, secure=s.cookie_secure, samesite="lax", path="/")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@router.get("/")
def index(request: Request, conn=Depends(get_conn)):
    sess, _ = get_session(request, conn)
    return RedirectResponse("/account" if sess else "/login", status_code=303)


@router.get("/account")
def account(request: Request, conn=Depends(get_conn), notice: str = "", error: str = ""):
    s = _s(request)
    sess = require_session(request, conn)
    user = store.get_user(conn, sess["user_id"])
    csrf = request.cookies.get(sess_mod.csrf_cookie_name(s)) or secrets.token_urlsafe(24)
    totp_row = store.get_totp(conn, user["id"])
    html_text = pages.account_page(
        user=dict(user),
        contacts=store.masked_contacts(s, user),
        sessions=sess_mod.list_active(conn, user["id"]),
        passkeys=store.list_passkeys(conn, user["id"]),
        changes=store.list_identity_changes(conn, user["id"]),
        csrf=csrf,
        notice=_NOTICES.get(notice, ""),
        error=_ERRORS.get(error, ""),
        totp_enabled=bool(totp_row and totp_row["confirmed_at"]),
        # 管理员导航里多一个「审计日志」入口。后端照样按身份校验，
        # 这里只是别让普通用户点进去撞一堵 403 的墙。
        is_admin=user["username"].lower() in {
            x.strip().lower() for x in os.environ.get("UAA_ADMINS", "").split(",") if x.strip()},
    )
    return _render(request, s, html_text)


@router.post("/account/password")
async def change_password(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    sess = require_session(request, conn)
    meta = meta_of(request, s)

    # 改密必须重新证明持有当前密码 + 达到 AAL2：仅凭一个可能被劫持的会话不允许改密
    if policy.requires_step_up(sess["aal"], "change_password"):
        return RedirectResponse("/step-up?action=change_password", status_code=303)

    user = store.get_user(conn, sess["user_id"])
    current = form.get("current", "")
    if not passwords.verify_password(s, user["pwd_hash"], current):
        ratelimit.hit(conn, "acct_login", user["id"])
        log_event(conn, s, meta, event="password_change_failed", outcome="failure",
                  actor_id=user["id"], session_id=sess["id"], risk=55)
        return RedirectResponse("/account?error=bad_current_password", status_code=303)

    new_password = form.get("new", "")
    problems = passwords.password_policy(user["username"], new_password, user["display_name"])
    if problems:
        log_event(conn, s, meta, event="password_policy_rejected", outcome="failure",
                  actor_id=user["id"], session_id=sess["id"], risk=15,
                  detail={"problems": problems})
        return RedirectResponse("/account?error=weak_password", status_code=303)
    if new_password == current:
        return RedirectResponse("/account?error=same_password", status_code=303)

    store.set_password(conn, s, user["id"], new_password)
    killed = sess_mod.revoke_all(conn, user["id"], "password_changed", except_id=sess["id"])
    audit.security_event(conn, severity="medium", kind="password_changed", user_id=user["id"],
                         ip_hash=sess_mod.ip_hash(s.pepper, meta.ip),
                         detail={"other_sessions_revoked": killed})
    log_event(conn, s, meta, event="password_changed", outcome="success", actor_id=user["id"],
              session_id=sess["id"], risk=20, detail={"revoked": killed})
    return RedirectResponse("/account?notice=password_changed", status_code=303)


@router.post("/account/sessions/revoke")
async def revoke_session(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    sess = require_session(request, conn)
    target = form.get("session_id", "")
    row = conn.execute("SELECT * FROM sessions WHERE id=?", (target,)).fetchone()
    # 越权校验：只能操作自己的会话（IDOR 防护）
    if row is not None and row["user_id"] == sess["user_id"]:
        sess_mod.revoke(conn, target, "user_revoked")
        now = int(time.time())
        conn.execute("UPDATE access_tokens SET revoked_at=? WHERE session_id=? AND revoked_at IS NULL",
                     (now, target))
        conn.execute("UPDATE refresh_tokens SET revoked_at=? WHERE session_id=? AND revoked_at IS NULL",
                     (now, target))
        log_event(conn, s, meta_of(request, s), event="session_revoked", outcome="success",
                  actor_id=sess["user_id"], session_id=target)
    return RedirectResponse("/account?notice=session_revoked", status_code=303)


@router.post("/account/sessions/revoke-all")
async def revoke_all_sessions(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    sess = require_session(request, conn)
    if policy.requires_step_up(sess["aal"], "revoke_sessions"):
        return RedirectResponse("/step-up?action=revoke_sessions", status_code=303)
    n = sess_mod.revoke_all(conn, sess["user_id"], "user_revoke_all", except_id=sess["id"])
    now = int(time.time())
    conn.execute("UPDATE access_tokens SET revoked_at=? WHERE user_id=? AND session_id<>? "
                 "AND revoked_at IS NULL", (now, sess["user_id"], sess["id"]))
    conn.execute("UPDATE refresh_tokens SET revoked_at=? WHERE user_id=? AND session_id<>? "
                 "AND revoked_at IS NULL", (now, sess["user_id"], sess["id"]))
    log_event(conn, s, meta_of(request, s), event="sessions_revoked_all", outcome="success",
              actor_id=sess["user_id"], session_id=sess["id"], detail={"count": n})
    return RedirectResponse("/account?notice=session_revoked", status_code=303)


@router.post("/account/contact/change")
async def request_contact_change(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    sess = require_session(request, conn)
    meta = meta_of(request, s)

    # 改绑是账号接管的头号入口，要求 AAL3（抗钓鱼 + 双因子）并进入冷却期
    if policy.requires_step_up(sess["aal"], "change_contact"):
        return RedirectResponse("/step-up?action=change_contact", status_code=303)

    change_type = form.get("change_type", "")
    new_value = (form.get("new_value") or "").strip()
    if change_type not in ("email", "phone"):
        raise InvalidRequest("change_type 非法")
    if change_type == "email" and ("@" not in new_value or len(new_value) > 120):
        raise InvalidRequest("邮箱格式不正确")
    if change_type == "phone" and not new_value.replace("+", "").isdigit():
        raise InvalidRequest("手机号格式不正确")

    rid = store.create_identity_change(conn, s, user_id=sess["user_id"],
                                       change_type=change_type, new_value=new_value)
    # 双通道通知：同时告知原邮箱与原手机（若已绑定），让真正的持卡人能及时否决
    contacts = store.masked_contacts(s, store.get_user(conn, sess["user_id"]))
    audit.security_event(conn, severity="high", kind="identity_change_requested",
                         user_id=sess["user_id"], ip_hash=sess_mod.ip_hash(s.pepper, meta.ip),
                         detail={"request_id": rid, "type": change_type,
                                 "notified": contacts})
    log_event(conn, s, meta, event="identity_change_requested", outcome="success",
              actor_id=sess["user_id"], session_id=sess["id"], risk=40,
              detail={"request_id": rid, "type": change_type})
    return RedirectResponse("/account?notice=contact_submitted", status_code=303)


@router.post("/account/contact/cancel")
async def cancel_contact_change(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    sess = require_session(request, conn)
    rid = form.get("request_id", "")
    row = store.get_identity_change(conn, rid)
    if row is not None and row["user_id"] == sess["user_id"]:
        store.cancel_identity_change(conn, rid, reason="user_cancelled")
        log_event(conn, s, meta_of(request, s), event="identity_change_cancelled",
                  outcome="success", actor_id=sess["user_id"], detail={"request_id": rid})
    return RedirectResponse("/account?notice=contact_cancelled", status_code=303)


# --------------------------------------------------------------------------- #
# Step-up 提权
# --------------------------------------------------------------------------- #
@router.get("/step-up")
def step_up_form(request: Request, conn=Depends(get_conn), action: str = "", req: str = "",
                 next: str = "", need: int = 0):
    s = _s(request)
    sess = require_session(request, conn)
    # need 由调用方（如 CAS 接入方的 aal_min）传入，只影响文案与分级，不放宽校验：
    # 真正的强度判定永远由 amr → aal 的映射决定，不信任任何外部参数。
    required = max(policy.ACTION_REQUIRED_AAL.get(action, 2), max(1, min(3, need or 1)))
    csrf = request.cookies.get(sess_mod.csrf_cookie_name(s)) or secrets.token_urlsafe(24)
    body = f"""
  <section class="card">
    <h1>重新验证身份</h1>
    <p class="sub">该操作需要 AAL{required} 认证强度，当前会话为 AAL{sess['aal']}。
      请重新输入当前密码{'并输入动态验证码' if store.get_totp(conn, sess['user_id']) else ''}。</p>
    <form method="post" action="/step-up">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <input type="hidden" name="action" value="{action}">
      <input type="hidden" name="req" value="{req}">
      <input type="hidden" name="next" value="{next}">
      <label>当前密码 <input type="password" name="password" autocomplete="current-password" required></label>
      <label>动态验证码（若已启用 TOTP） <input name="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code"></label>
      <button class="btn" type="submit">验证并继续</button>
    </form>
    <div class="sep"><span>或</span></div>
    <button type="button" id="passkey-stepup" class="btn secondary" data-csrf="{csrf}"
            data-action="{action}">使用 Passkey 验证</button>
    <p id="pk-msg" class="alert err" hidden></p>
  </section>
  <script src="/static/app.js" defer></script>"""
    return _render(request, s, pages.layout("重新验证", body, csrf=csrf, show_nav=True))


@router.post("/step-up")
async def step_up_submit(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    sess = require_session(request, conn)
    meta = meta_of(request, s)
    action = form.get("action", "")
    req = form.get("req", "")
    next_url = safe_next(s, form.get("next") or "/account")

    wait = ratelimit.peek(conn, "mfa", sess["user_id"])
    if wait:
        raise RateLimited(wait)

    user = store.get_user(conn, sess["user_id"])
    if not passwords.verify_password(s, user["pwd_hash"], form.get("password", "")):
        ratelimit.hit(conn, "acct_login", user["id"])
        log_event(conn, s, meta, event="step_up_failed", outcome="failure",
                  actor_id=user["id"], session_id=sess["id"], risk=55,
                  detail={"action": action, "factor": "pwd"})
        raise InvalidCredentials("step_up_password")

    amr = {"pwd"}
    totp_row = store.get_totp(conn, user["id"])
    if totp_row and totp_row["confirmed_at"]:
        secret = store.totp_secret(s, totp_row)
        ok, step = (False, 0)
        if secret:
            ok, step = totp_mod.verify(secret, form.get("code", ""),
                                       last_used_step=totp_row["last_used_step"])
        if not ok:
            ratelimit.hit(conn, "mfa", user["id"])
            log_event(conn, s, meta, event="step_up_failed", outcome="failure",
                      actor_id=user["id"], session_id=sess["id"], risk=55,
                      detail={"action": action, "factor": "totp"})
            raise InvalidCredentials("step_up_totp")
        if not store.mark_totp_step(conn, user["id"], step):
            raise InvalidCredentials("totp_replayed")
        amr.add("totp")

    new_aal = policy.aal_for(set(filter(None, (sess["amr"] or "").split(","))) | amr)
    sess_mod.elevate(conn, sess, amr=amr, aal=new_aal)
    ratelimit.reset(conn, "mfa", user["id"])
    log_event(conn, s, meta, event="step_up_success", outcome="success", actor_id=user["id"],
              session_id=sess["id"], detail={"action": action, "aal": new_aal})

    if action == "authorize" and req:
        from urllib.parse import quote

        return RedirectResponse(f"/authorize?req={quote(req)}", status_code=303)
    if action in ("change_contact", "change_password", "revoke_sessions"):
        return RedirectResponse("/account", status_code=303)
    return RedirectResponse(next_url, status_code=303)
