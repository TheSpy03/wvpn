"""联调用的示例内网应用：一个带登录态、带绝对地址、会下发 Cookie 的老式系统。"""
from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

app = FastAPI()
HOST = "172.17.0.1:9101"

PAGE = f"""<!doctype html><html><head><meta charset="utf-8"><title>内网 OA</title>
<link rel="stylesheet" href="https://{HOST}/style.css">
</head><body>
<h1>内网办公系统</h1>
<p>这是一个只会写绝对地址的老系统。</p>
<ul>
  <li><a href="https://{HOST}/docs">文档中心</a></li>
  <li><a href="/inbox">收件箱（相对路径）</a></li>
  <li><a href="https://sso.example.edu.cn/cas/login">统一认证首页（外部）</a></li>
</ul>
<form method="post" action="https://{HOST}/submit"><input name="q" value="x">
<button>提交</button></form>
<img src="https://{HOST}/logo.png" alt="logo">
</body></html>"""


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return HTMLResponse(PAGE)


@app.get("/docs")
def docs(request: Request):
    return JSONResponse({"cookie_seen": request.headers.get("cookie", ""),
                         "host": request.headers.get("host", "")})


@app.get("/inbox")
def inbox():
    return HTMLResponse("<html><body><p>收件箱</p></body></html>")


@app.get("/style.css")
def css():
    return Response(f"body{{background:url(https://{HOST}/bg.png)}}".encode(),
                    media_type="text/css")


@app.get("/logo.png")
def logo():
    return Response(b"\x89PNG\r\n\x1a\n", media_type="image/png")


@app.get("/login")
def login():
    resp = HTMLResponse("<html><body>已登录</body></html>")
    resp.set_cookie("oa_session", "SECRET-OA-SESSION", path="/", httponly=True)
    return resp


@app.get("/whoami")
def whoami(request: Request):
    return JSONResponse({"cookie": request.headers.get("cookie", "")})


@app.get("/go-docs")
def go_docs():
    return RedirectResponse(f"https://{HOST}/docs", status_code=302)


@app.post("/submit")
async def submit(request: Request):
    form = await request.form()
    return JSONResponse({"got": dict(form)})
