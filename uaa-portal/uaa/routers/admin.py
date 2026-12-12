"""管理端点：密钥轮换、审计链校验、强制下线、身份变更复核。

管理员操作是「高价值目标」，因此：
- 必须 AAL3（抗钓鱼双因子），单靠密码不够；
- 全部操作留审计，且不提供「删除审计」的接口（权限设计上就不存在）；
- 密钥轮换采用「新钥上线、旧钥保留验签」的双钥期，避免轮换瞬间所有令牌失效。
"""
from __future__ import annotations

import os
import time

from fastapi import APIRouter, Depends, Path, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .. import audit, pages, policy, session as sess_mod, store
from ..crypto import rotate_sig_key
from ..deps import check_csrf, get_conn, log_event, meta_of, read_form, require_session
from ..errors import ApiError, InvalidRequest, StepUpRequired

router = APIRouter(prefix="/admin")


def _s(request: Request):
    return request.app.state.s


def _admins() -> set[str]:
    return {x.strip().lower() for x in os.environ.get("UAA_ADMINS", "").split(",") if x.strip()}


def _require_admin(request: Request, conn, *, action: str = "admin") -> dict:
    """管理员校验。

    `action` 决定要求的认证强度：**看日志**（view_audit，AAL2）与**动配置**
    （admin，AAL3）不是一回事。日志是只读的、每次访问自己也会留痕；
    而轮换密钥、强制下线一旦误操作就是事故。把两者绑成同一个 AAL3，
    实际效果是「管理员进不去看日志」—— 演示环境里没人能满足 AAL3，
    等于把审计能力锁死，反而更不安全。
    """
    sess = require_session(request, conn)
    user = store.get_user(conn, sess["user_id"])
    if user is None or user["username"].lower() not in _admins():
        log_event(conn, _s(request), meta_of(request, _s(request)), event="admin_access_denied",
                  outcome="denied", actor_id=sess["user_id"], risk=70, target=request.url.path)
        raise ApiError("forbidden", "无权访问", 403)
    need = {"view_audit": _s(request).view_audit_aal}.get(action,
                                                          policy.ACTION_REQUIRED_AAL.get(action, 3))
    if sess["aal"] < need:
        raise StepUpRequired(need, action)
    return sess


@router.post("/keys/rotate")
async def rotate_key(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    sess = _require_admin(request, conn)

    kid = rotate_sig_key()
    now = int(time.time())
    conn.execute("UPDATE key_registry SET status='retiring', retired_at=? WHERE purpose='sig' AND status='active'",
                 (now,))
    conn.execute("INSERT INTO key_registry(kid,purpose,alg,status,created_at,activated_at,note) "
                 "VALUES (?,?,?,?,?,?,?)", (kid, "sig", "ES256", "active", now, now,
                                            "rotated by admin"))
    log_event(conn, s, meta_of(request, s), event="signing_key_rotated", outcome="success",
              actor_id=sess["user_id"], actor_type="admin", risk=20, detail={"new_kid": kid})
    # 注意：新密钥需重新加载到内存；本实现通过重启或 /admin/keys/reload 生效
    return JSONResponse({"ok": True, "kid": kid,
                         "note": "新密钥已写入密钥文件，需执行 /admin/keys/reload 或重启生效"})


@router.post("/keys/reload")
async def reload_keys(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    sess = _require_admin(request, conn)
    from ..crypto import load_or_create_sig_keys

    keys, active = load_or_create_sig_keys(env=s.env)
    object.__setattr__(s, "sig_keys", keys)
    object.__setattr__(s, "active_sig_kid", active)
    log_event(conn, s, meta_of(request, s), event="signing_keys_reloaded", outcome="success",
              actor_id=sess["user_id"], actor_type="admin", detail={"active_kid": active})
    return JSONResponse({"ok": True, "active_kid": active,
                         "kids": [k["kid"] for k in keys]})


@router.get("/audit/verify")
def verify_audit(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    _require_admin(request, conn)
    ok, broken = audit.verify_chain(conn)
    log_event(conn, s, meta_of(request, s), event="audit_chain_verified",
              outcome="success" if ok else "failure",
              actor_type="admin", risk=0 if ok else 60,
              detail={"broken_at": broken})
    return JSONResponse({"ok": ok, "broken_at": broken})


@router.post("/users/{user_id}/revoke")
async def revoke_user(request: Request, user_id: str = Path(..., max_length=64),
                      conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    sess = _require_admin(request, conn)
    target = store.get_user(conn, user_id)
    if target is None:
        raise InvalidRequest("user not found")
    n = sess_mod.revoke_all(conn, user_id, "admin_revoke")
    conn.execute("UPDATE access_tokens SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                 (int(time.time()), user_id))
    conn.execute("UPDATE refresh_tokens SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                 (int(time.time()), user_id))
    audit.security_event(conn, severity="high", kind="admin_forced_logout", user_id=user_id,
                         detail={"by": sess["user_id"], "sessions": n})
    log_event(conn, s, meta_of(request, s), event="admin_revoke_user", outcome="success",
              actor_id=sess["user_id"], actor_type="admin", target=user_id, risk=30,
              detail={"sessions": n})
    return JSONResponse({"ok": True, "revoked_sessions": n})


@router.post("/identity/{request_id}/approve")
async def approve_identity_change(request: Request, request_id: str = Path(..., max_length=64),
                                  conn=Depends(get_conn)):
    s = _s(request)
    form = await read_form(request)
    check_csrf(request, s, form_token=form.get("csrf_token"))
    sess = _require_admin(request, conn)
    row = store.get_identity_change(conn, request_id)
    if row is None:
        raise InvalidRequest("request not found")
    if row["effective_at"] > int(time.time()):
        raise InvalidRequest("冷却期尚未结束，不允许提前生效")
    ok = store.apply_identity_change(conn, s, request_id, actor=sess["user_id"])
    log_event(conn, s, meta_of(request, s), event="identity_change_approved",
              outcome="success" if ok else "failure", actor_id=sess["user_id"],
              actor_type="admin", target=request_id, risk=35)
    return JSONResponse({"ok": ok})


# --------------------------------------------------------------------------- #
# 审计日志（人看的页面 + CSV）
#
# 之前只有 `GET /admin/audit/verify` 返回一个布尔：管理员只能知道「链没断」，
# 不知道「刚才发生了什么」。日志看不了，等于没有日志 —— 排查时只能靠猜。
# --------------------------------------------------------------------------- #
def _filters(request: Request) -> dict:
    qp = request.query_params
    def num(name: str, default: int, lo: int, hi: int) -> int:
        try:
            return max(lo, min(hi, int(qp.get(name, default))))
        except (TypeError, ValueError):
            return default
    return {
        "event": (qp.get("event") or "").strip()[:60],
        "outcome": (qp.get("outcome") or "").strip()[:20],
        "min_risk": num("min_risk", 0, 0, 100),
        "actor": (qp.get("actor") or "").strip()[:40],
        "size": num("size", 50, 1, 200),
        "page": num("page", 1, 1, 10_000),
    }


def _query_rows(conn, f: dict, *, limit: int, offset: int) -> list[dict]:
    where = []
    args: list = []
    if f["event"]:
        where.append("event LIKE ?")
        args.append(f"%{f['event']}%")
    if f["outcome"]:
        where.append("outcome = ?")
        args.append(f["outcome"])
    if f["min_risk"]:
        where.append("risk >= ?")
        args.append(f["min_risk"])
    if f["actor"]:
        where.append("actor_id = ?")
        args.append(f["actor"])
    sql = ("SELECT seq,ts,event,outcome,risk,actor_id,actor_type,ip_hash,detail FROM audit_log"
           + (" WHERE " + " AND ".join(where) if where else "")
           + " ORDER BY seq DESC LIMIT ? OFFSET ?")
    return [dict(r) for r in conn.execute(sql, (*args, limit, offset)).fetchall()]


def _count(conn, f: dict) -> int:
    where = []
    args: list = []
    if f["event"]:
        where.append("event LIKE ?"); args.append(f"%{f['event']}%")
    if f["outcome"]:
        where.append("outcome = ?"); args.append(f["outcome"])
    if f["min_risk"]:
        where.append("risk >= ?"); args.append(f["min_risk"])
    if f["actor"]:
        where.append("actor_id = ?"); args.append(f["actor"])
    sql = "SELECT count(*) AS c FROM audit_log" + (" WHERE " + " AND ".join(where) if where else "")
    return int(conn.execute(sql, args).fetchone()["c"])


@router.get("", response_class=HTMLResponse)
def audit_view(request: Request, conn=Depends(get_conn)):
    s = _s(request)
    sess = _require_admin(request, conn, action="view_audit")
    user = store.get_user(conn, sess["user_id"])
    f = _filters(request)
    offset = (f["page"] - 1) * f["size"]

    rows = _query_rows(conn, f, limit=f["size"], offset=offset)
    total = _count(conn, f)
    stats = {
        "today": conn.execute("SELECT count(*) AS c FROM audit_log WHERE ts >= ?",
                              (int(time.time()) - 86400,)).fetchone()["c"],
        "failures": conn.execute(
            "SELECT count(*) AS c FROM audit_log WHERE outcome IN ('failure','denied')"
            " AND ts >= ?", (int(time.time()) - 86400,)).fetchone()["c"],
        "high_risk": conn.execute(
            "SELECT count(*) AS c FROM audit_log WHERE risk >= 60 AND ts >= ?",
            (int(time.time()) - 86400,)).fetchone()["c"],
    }
    ok, bad_seq = audit.verify_chain(conn)
    chain = {"ok": ok, "checked": total if ok else 0,
             "reason": f"第 {bad_seq} 条记录的哈希与前一条对不上" if not ok else ""}

    # 管理员看自己的日志也要留痕：审计页面被谁、什么时候打开，本身就是一条记录
    log_event(conn, s, meta_of(request, s), event="admin_audit_viewed", outcome="success",
              actor_id=sess["user_id"], actor_type="admin", risk=5,
              detail={"filters": {k: v for k, v in f.items() if k != "page"}})

    csrf = request.cookies.get(sess_mod.csrf_cookie_name(s)) or ""
    html_text = pages.audit_page(
        rows=rows, total=total, page=f["page"], page_size=f["size"], stats=stats,
        filters=f, chain=chain, csrf=csrf, user_name=dict(user).get("display_name", ""))
    return HTMLResponse(html_text)


@router.get("/audit.csv")
def audit_csv(request: Request, conn=Depends(get_conn)):
    """导出当前筛选结果。

    上限 5000 行：导出是给人看/贴进工单的，不是备份通道。
    真要全量，应该直连只读副本，而不是让一个 HTTP 请求把整张表拖走。
    """
    s = _s(request)
    sess = _require_admin(request, conn, action="view_audit")
    f = _filters(request)
    rows = _query_rows(conn, f, limit=5000, offset=0)
    log_event(conn, s, meta_of(request, s), event="admin_audit_exported", outcome="success",
              actor_id=sess["user_id"], actor_type="admin", risk=15,
              detail={"rows": len(rows)})
    import csv
    import io

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["seq", "时间(UTC)", "事件", "结果", "风险", "账号", "类型", "IP哈希", "明细"])
    for r in rows:
        writer.writerow([r["seq"],
                         time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(r["ts"]))),
                         r["event"], r["outcome"], r["risk"], r["actor_id"] or "",
                         r["actor_type"] or "", r["ip_hash"] or "", r["detail"] or ""])
    # BOM：Excel 打开 UTF-8 CSV 不加它会把中文显示成乱码
    return Response(buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"content-disposition": 'attachment; filename="audit-log.csv"'})
