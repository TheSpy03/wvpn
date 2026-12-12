"""应用装配：中间件、异常处理、路由挂载、静态资源。

刻意关闭 /docs 与 /openapi.json：对外暴露完整接口清单等于给攻击者一张地图，
接口文档应只在内网/构建产物中存在。
"""
from __future__ import annotations

import time

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path

from . import db, pages, passwords
from .config import Settings, load_settings
from .deps import meta_of
from .errors import ApiError
from .routers import admin, auth, oauth, portal

MAX_BODY = 64 * 1024

_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")

_JSON_PREFIXES = ("/webauthn", "/token", "/userinfo", "/jwks", "/cas", "/admin", "/healthz")


def create_app(settings: Settings | None = None) -> FastAPI:
    s = settings or load_settings()
    db.init_db(s.db_path)

    app = FastAPI(title="UAA", docs_url=None, redoc_url=None, openapi_url=None,
                  debug=False)
    app.state.s = s
    app.state.connect = lambda: db.connect(s.db_path)
    app.state.started_at = int(time.time())
    # 预热「等成本假哈希」：否则进程接到的第一个失败登录会额外付出一次哈希的代价，
    # 反而成为「账号是否存在」的时间差来源。
    passwords.dummy_verify(s, "warmup-not-a-password")

    @app.middleware("http")
    async def harden(request: Request, call_next):
        # 请求体上限：避免超大表单/JSON 打爆内存（认证端点不需要大 body）
        length = request.headers.get("content-length")
        if length:
            try:
                if int(length) > MAX_BODY:
                    return PlainTextResponse("payload too large", status_code=413)
            except ValueError:
                return PlainTextResponse("bad content-length", status_code=400)

        resp = await call_next(request)
        h = resp.headers
        h["Content-Security-Policy"] = _CSP
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=(), payment=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        h["X-Permitted-Cross-Domain-Policies"] = "none"
        if s.is_prod:
            h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        if not request.url.path.startswith("/static"):
            h.setdefault("Cache-Control", "no-store")
        return resp

    def _wants_json(request: Request) -> bool:
        path = request.url.path
        if path.startswith(_JSON_PREFIXES):
            return True
        return "application/json" in request.headers.get("accept", "")

    @app.exception_handler(ApiError)
    async def on_api_error(request: Request, exc: ApiError):
        if _wants_json(request):
            body = {"error": exc.code, "message": exc.message}
            resp = JSONResponse(body, status_code=exc.status)
            if getattr(exc, "retry_after", None):
                resp.headers["Retry-After"] = str(exc.retry_after)
            return resp
        # 浏览器场景统一落到错误页，不回显内部原因
        return HTMLResponse(pages.error_page(exc.message, exc.code), status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def on_validation(request: Request, exc: RequestValidationError):
        # 只回显「哪个参数不合法」，不回显期望值，避免帮助攻击者构造请求
        if _wants_json(request):
            return JSONResponse({"error": "invalid_request", "message": "请求参数不合法"}, 400)
        return HTMLResponse(pages.error_page("请求参数不合法", "invalid_request"), 400)

    @app.exception_handler(Exception)
    async def on_unhandled(request: Request, exc: Exception):
        # 绝不把异常栈返回给客户端（栈里常含路径、SQL、密钥 kid）
        try:
            conn = app.state.connect()
            try:
                from . import audit
                from . import session as sess_mod

                meta = meta_of(request, s)
                audit.append(conn, event="unhandled_exception", outcome="failure",
                             actor_type="system", target=request.url.path, risk=40,
                             ip_hash=sess_mod.ip_hash(s.pepper, meta.ip),
                             detail={"type": type(exc).__name__,
                                     "error": str(exc)[:200]})
            finally:
                conn.close()
        except Exception:
            pass
        return PlainTextResponse("服务器内部错误", status_code=500)

    app.include_router(auth.router)
    app.include_router(oauth.router)
    app.include_router(portal.router)
    app.include_router(admin.router)

    static_dir = Path(__file__).with_name("static")
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/.well-known/openid-configuration")
    def discovery():
        # 提供最小发现文档，但不含未实现的端点，避免误导接入方
        return {
            "issuer": s.issuer,
            "authorization_endpoint": f"{s.issuer}/authorize",
            "token_endpoint": f"{s.issuer}/token",
            "userinfo_endpoint": f"{s.issuer}/userinfo",
            "jwks_uri": f"{s.issuer}/jwks.json",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post",
                                                      "client_secret_basic"],
            "scopes_supported": ["openid", "profile", "offline_access"],
        }

    return app


def __getattr__(name):  # 支持 `uvicorn uaa.app:app` 的懒加载写法
    if name == "app":
        return create_app()
    raise AttributeError(name)
