"""演示用的「内网办公系统」。

它不是占位页，而是一个**故意难代理**的老系统，用来验证网关真的在工作：

1. 页面里的链接写死成 `http://<内网IP>:<端口>/...`（绝对地址）—— 不经过地址改写，
   点任何一个都会跑到公网不可达的内网 IP 上，用户立刻能看出改写有没有生效；
2. 下发 `oa_session` Cookie —— 验证的是网关的**服务端 Cookie 罐**：
   浏览器一个字节都拿不到它，但每次请求都能带上；
3. 校验网关注入的 `x-webvpn-sig` —— 验证「上游知道谁在访问」，而不是只看源 IP；
4. 一个 8MB 下载 —— 验证流式转发（旧实现会把它整个读进内存）；
5. 一个 WebSocket 回声 —— 验证长连接也能过网关，且鉴权与 HTTP 同一套。
"""
from __future__ import annotations

import hashlib
import hmac
import os
import time

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

#: 内网里的公开地址，用于在所有页面里写「绝对地址」——这正是要被改写的目标
SELF = os.environ.get("UPSTREAM_SELF", "http://127.0.0.1:9101")


def _identity_key() -> bytes:
    """`VPN_IDENTITY_KEY` 是 base64url 编码的 32 字节密钥，不是那串字符本身。

    这里踩过一次：网关用解码后的字节算 HMAC，上游直接拿字符串当密钥，
    结果签名永远对不上，而两边的配置看起来「一模一样」。
    对接文档里必须写清楚这一点，否则每个接入方都会重犯一次。
    """
    import base64

    raw = os.environ.get("VPN_IDENTITY_KEY", "").strip()
    if not raw:
        return b""
    try:
        return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except Exception:
        return b""


IDENTITY_KEY = _identity_key()


def verify_identity(headers) -> dict:
    """按网关的约定离线验签：HMAC(key, "user|user_id|aal|slug|ts")。

    上游不需要回调网关。回调会让网关变成「每个请求都要问一次」的瓶颈，
    也让上游在网关抖动时整体不可用。
    """
    user = headers.get("x-webvpn-user", "")
    sig = headers.get("x-webvpn-sig", "")
    ts = headers.get("x-webvpn-ts", "")
    out = {"user": user, "user_id": headers.get("x-webvpn-user-id", ""),
           "aal": headers.get("x-webvpn-aal", ""), "site": headers.get("x-webvpn-site", ""),
           "ts": ts, "verified": False, "reason": ""}
    if not user:
        out["reason"] = "网关没有注入身份头（未配置 VPN_IDENTITY_KEY）"
        return out
    if not IDENTITY_KEY:
        out["reason"] = "上游未配置同一密钥，无法验签"
        return out
    msg = f"{user}|{out['user_id']}|{out['aal']}|{out['site']}|{ts}".encode()
    expect = hmac.new(IDENTITY_KEY, msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expect, sig):
        out["reason"] = "签名不匹配"
        return out
    try:
        skew = abs(int(time.time()) - int(ts))
    except ValueError:
        skew = 10 ** 6
    if skew > 300:
        # 时间窗是防重放的一半；另一半是上游自己对 (user, ts) 去重
        out["reason"] = f"时间戳偏差 {skew} 秒，超出 300 秒窗口"
        return out
    out["verified"] = True
    out["reason"] = "签名有效"
    return out


def page(request: Request, ident: dict) -> str:
    cookie = request.headers.get("cookie", "")
    ok = ident["verified"]
    badge = ("通过" if ok else "未通过") + f"（{ident['reason']}）"
    color = "#0a7a34" if ok else "#a8321e"
    host_hint = f"{SELF}/files/report.pdf"
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>内网办公系统</title>
<style>
 body{{font:15px/1.7 -apple-system,"PingFang SC","Microsoft YaHei",sans-serif;
   margin:0;background:#f4f6f8;color:#1f2328}}
 header{{background:#123a63;color:#fff;padding:14px 24px;font-size:17px}}
 header span{{opacity:.75;font-size:13px;margin-left:10px}}
 main{{max-width:880px;margin:22px auto;padding:0 16px}}
 .card{{background:#fff;border:1px solid #e3e8ee;border-radius:10px;padding:16px 18px;margin-bottom:14px}}
 h2{{font-size:15px;margin:0 0 10px;color:#123a63}}
 table{{border-collapse:collapse;width:100%;font-size:13.5px}}
 td{{padding:5px 8px;border-bottom:1px solid #f0f3f6;vertical-align:top}}
 td:first-child{{width:210px;color:#5c6b7a;white-space:nowrap}}
 code{{background:#f4f6f8;padding:1px 5px;border-radius:4px;font-size:12.5px}}
 .badge{{display:inline-block;padding:2px 9px;border-radius:20px;color:#fff;font-size:12px;background:{color}}}
 a{{color:#1257a8}}
 .warn{{font-size:13px;color:#7a5b1e;background:#fdf6e3;border:1px solid #f2e2b5;
   border-radius:8px;padding:10px 12px}}
</style></head><body>
<header>内网办公系统<span>只在内网可达 · 页面里的地址全部是写死的绝对地址</span></header>
<main>
<div class="card">
 <h2>你是谁（由网关注入并签名）</h2>
 <table>
  <tr><td>身份</td><td><b>{ident['user'] or '（无）'}</b> <span class="badge">{badge}</span></td></tr>
  <tr><td>用户 ID / 认证强度</td><td><code>{ident['user_id'] or '-'}</code> / AAL{ident['aal'] or '-'}</td></tr>
  <tr><td>访问的站点</td><td><code>{ident['site'] or '-'}</code></td></tr>
  <tr><td>说明</td><td>网关是反向代理，因此本系统看到的源 IP 永远是网关自身。
   若按「源 IP 在白名单内」放行，等于任何登录用户都能访问全部内容 —— 所以这里验签而不是看 IP。</td></tr>
 </table>
</div>
<div class="card">
 <h2>这次请求</h2>
 <table>
  <tr><td>Host</td><td><code>{request.headers.get('host','')}</code></td></tr>
  <tr><td>路径</td><td><code>{request.url.path}</code></td></tr>
  <tr><td>收到的 Cookie</td><td><code>{cookie or '（无）'}</code></td></tr>
  <tr><td>X-Forwarded-For</td><td><code>{request.headers.get('x-forwarded-for','（已被网关剥离）')}</code></td></tr>
 </table>
</div>
<div class="card">
 <h2>本系统里的功能</h2>
 <table>
  <tr><td>绝对地址链接</td><td><a href="{SELF}/inbox">收件箱（写死 {SELF}）</a></td></tr>
  <tr><td>相对地址链接</td><td><a href="/inbox">收件箱（相对路径）</a></td></tr>
  <tr><td>下载</td><td><a href="{SELF}/files/report.pdf">下载 8MB 报表（{host_hint}）</a></td></tr>
  <tr><td>WebSocket</td><td><a href="/realtime">实时消息（长连接）</a></td></tr>
  <tr><td>外部跳转</td><td><a href="{SELF}/out">跳到一个外部站点（网关应拒绝代管并留痕）</a></td></tr>
 </table>
</div>
<div class="card">
 <h2>Cookie 罐是怎么工作的</h2>
 <p class="warn">本系统下发的 <code>oa_session</code> 由网关保存在**服务端**，浏览器拿不到。
 你在浏览器开发者工具里找不到它，但它确实随每次请求送到了这里 —— 上面的「收到的 Cookie」就是证据。
 这是为了防止同一浏览器里不同站点的 Cookie 互相覆盖，也是为了不让内网会话落到终端上。</p>
</div>
</main></body></html>"""


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    resp = HTMLResponse(page(request, verify_identity(request.headers)))
    if "oa_session" not in request.headers.get("cookie", ""):
        # 第一次进来就下发会话，用来验证「服务端 Cookie 罐」跨请求保持
        resp.set_cookie("oa_session", "OA-" + hashlib.sha256(os.urandom(8)).hexdigest()[:12],
                        path="/", httponly=True, samesite="lax")
    return resp


@app.get("/inbox", response_class=HTMLResponse)
def inbox(request: Request):
    return HTMLResponse(
        "<html><meta charset='utf-8'><body style='font:15px sans-serif;padding:24px'>"
        "<h3>收件箱</h3><p>共 3 封未读。这一页是从绝对地址 / 相对地址都进得来的。</p>"
        f"<p><a href='{SELF}/'>返回首页</a></p></body></html>")


@app.get("/files/report.pdf")
def report():
    """8MB 下载：验证流式转发。内容是可校验的重复块，方便核对是否完整。"""
    size = 8 * 1024 * 1024
    block = (b"WEBVPN-STREAM-CHECK-" * 64)[:1024]
    body = block * (size // len(block))
    return Response(body, media_type="application/pdf",
                    headers={"content-disposition": 'attachment; filename="report.pdf"',
                             "x-demo-bytes": str(len(body))})


@app.get("/out")
def out():
    return RedirectResponse("https://www.example.com/", status_code=302)


@app.get("/api/me")
def me(request: Request):
    return JSONResponse({"identity": verify_identity(request.headers),
                         "cookie": request.headers.get("cookie", ""),
                         "host": request.headers.get("host", "")})


@app.get("/realtime", response_class=HTMLResponse)
def realtime():
    # 用浏览器当前的 location 拼 WS 地址：这样无论被代理到哪个域名/前缀都能连上，
    # 也不需要网关去改写 JS（那件事本来就做不干净）。
    return HTMLResponse("""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>实时消息</title><style>
 body{font:15px/1.7 -apple-system,"PingFang SC",sans-serif;max-width:720px;margin:30px auto;padding:0 16px}
 #log{background:#0f172a;color:#cbd5e1;border-radius:8px;padding:14px;height:260px;overflow:auto;
   font-family:ui-monospace,monospace;font-size:13px;white-space:pre-wrap}
 input{width:70%;padding:9px 11px;border:1px solid #cbd5e1;border-radius:8px}
 button{padding:9px 16px;border:0;border-radius:8px;background:#123a63;color:#fff}
</style></head><body>
<h3>实时消息（WebSocket）</h3>
<p>这条长连接经过 WebVPN 网关：握手时校验站点会话与认证强度，之后只做连接级治理。
消息走 wss:// 当前域名，因此不需要网关去改写页面里的地址。</p>
<div id="log">连接中…</div>
<p><input id="m" value="hello" placeholder="输入内容">
<button onclick="send()">发送</button></p>
<script>
 const log = document.getElementById('log');
 const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
 const url = proto + location.host + location.pathname.replace(/\\/realtime$/, '') + '/ws';
 let ws;
 function add(t){ log.textContent += '\\n' + t; log.scrollTop = log.scrollHeight; }
 try {
   ws = new WebSocket(url);
   ws.onopen = () => add('[已连接] ' + url);
   ws.onmessage = e => add('← ' + e.data);
   ws.onclose = e => add('[已断开] code=' + e.code);
   ws.onerror = () => add('[出错] 连接失败');
 } catch (err) { add('[异常] ' + err); }
 function send(){ if (ws && ws.readyState === 1) ws.send(document.getElementById('m').value); }
</script></body></html>""")


@app.websocket("/ws")
async def ws_echo(ws: WebSocket):
    await ws.accept()
    try:
        await ws.send_text("服务端：连接已建立，发点什么试试")
        while True:
            text = await ws.receive_text()
            await ws.send_text(f"服务端收到 {len(text)} 字符：{text}")
    except WebSocketDisconnect:
        return


@app.get("/healthz")
def healthz():
    return {"ok": True}
