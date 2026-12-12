"""把「按根路径写死」的 UAA 应用挂到子路径下。

## 为什么需要这一层

线上只有一个域名、一个端口。统一认证与网关必须共处一域：
网关的 CAS 回调是 `/{PREFIX 外}/__cas/callback`，IdP 的全部端点要落在 `/idp` 下。

UAA 内部有 41 处「以 / 开头」的地址（页面里的 href/action/src、以及 RedirectResponse
的目标）。要让它们整体搬家，有两条路：

1. 给 UAA 加 base path 配置，逐处改成 `BASE + path`；
2. 在**出口**统一重写一次。

选 2，因为它只有一个改动点、只有一处测试，并且当前缀为空时行为与原来逐字节相同
（现有 62 个用例不需要任何修改）。代价是「重写规则与页面写法耦合」—— 所以下面
`self_check()` 会在启动时扫描真实产物，一旦规则不再命中任何东西就**直接拒绝启动**，
避免出现「部署成功了、但 Passkey 按钮点了没反应」这类静默失效。
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

#: UAA 在线上占用的路径前缀
PREFIX = "/idp"

#: 只对足够小的文本响应做缓冲改写。HTML 页面几 KB，超过这个量级的一定不是页面。
MAX_REWRITE_BYTES = 2 * 1024 * 1024

# href="/x" / action='/x' / src="/x" / formaction="/x"
# (/(?!/)) 排除了协议相对地址 "//cdn.example.com/x"
_ATTR_DQ = re.compile(rb'(\b(?:href|action|src|formaction)\s*=\s*")(/(?!/))')
_ATTR_SQ = re.compile(rb"(\b(?:href|action|src|formaction)\s*=\s*')(/(?!/))")
# app.js 里唯一的请求入口：api("/webauthn/...")
_JS_API = re.compile(rb'(\bapi\(")(/(?!/))')
# 前端要自己拼的导航前缀：<meta name="uaa-base" content="">
# location.href 由浏览器直接发出，不经过任何服务端重写，只能把前缀告诉它。
_META_BASE = re.compile(rb'(<meta name="uaa-base" content=")(")')


def _already_prefixed(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "/")


def rewrite_location(value: str, *, prefix: str = PREFIX,
                     own_hosts: tuple[str, ...] = ()) -> str:
    """改写重定向目标：**只处理相对路径**，绝对地址一律不动。

    这条规则是踩过坑才定下来的。CAS 回调长这样：

        Location: http://<同一个域名>/__cas/callback?ticket=ST-...

    它和 IdP 自己完全同源，但它属于**网关**。出口重写只看得到字符串，
    看不到「这个地址是给谁的」，于是把 /idp 也加上去了 ——
    浏览器拿到 https://host/idp/__cas/callback，直接 404，表现为
    「登录成功后白屏」，而两侧日志都正常。

    所以判据不能是「同不同源」，只能是「写法本身」：
    相对路径只可能由 IdP 自己的代码生成（页面跳转、登录后回跳），
    绝对地址则一定带着明确的目标方（CAS service、OAuth redirect_uri）。

    `own_hosts` 参数保留但不再使用，仅为兼容调用方。
    """
    if not value:
        return value
    if not value.startswith("/") or value.startswith("//"):
        return value
    return value if _already_prefixed(value, prefix) else prefix + value


def rewrite_html(body: bytes, *, prefix: str = PREFIX) -> bytes:
    body = _ATTR_DQ.sub(lambda m: m.group(1) + prefix.encode() + m.group(2), body)
    body = _ATTR_SQ.sub(lambda m: m.group(1) + prefix.encode() + m.group(2), body)
    body = _META_BASE.sub(lambda m: m.group(1) + prefix.encode() + m.group(2), body)
    return body


def rewrite_js(body: bytes, *, prefix: str = PREFIX) -> bytes:
    return _JS_API.sub(lambda m: m.group(1) + prefix.encode() + m.group(2), body)


def self_check(prefix: str = PREFIX) -> list[str]:
    """启动自检：确认重写规则仍然匹配得上真实产物。

    这不是「测试覆盖率」，而是防一类很难查的事故：
    将来有人把 app.js 里的 api("/x") 改成 fetch(BASE + x)，重写规则就悄悄失效了，
    部署一切正常，只有前端功能不工作。
    """
    problems: list[str] = []
    if not prefix.startswith("/") or prefix.endswith("/") or len(prefix) < 2:
        problems.append(f"前缀非法：{prefix!r}（应形如 /idp）")

    import uaa.pages as pages

    raw = pages.layout("t", '<a href="/account">a</a><form action="/login"></form>').encode()
    if b'<meta name="uaa-base" content="">' not in raw:
        problems.append("页面模板里找不到 uaa-base 元信息，前端跳转会丢掉路径前缀")
    if b'href="/account"' not in raw or b'action="/login"' not in raw:
        # 页面模板变了：重写规则可能已经没有作用对象，先别急着上线
        problems.append("页面模板里找不到 href=\"/account\" / action=\"/login\"，"
                        "自检样本已失效，请更新 prefix.self_check")
    else:
        fixed = rewrite_html(raw, prefix=prefix)
        if b'href="/account"' in fixed or b'action="/login"' in fixed:
            problems.append("rewrite_html 没有覆盖页面里的绝对路径")
        if f'href="{prefix}/account"'.encode() not in fixed:
            problems.append("rewrite_html 改写结果不含预期前缀")
        if f'<meta name="uaa-base" content="{prefix}">'.encode() not in fixed:
            problems.append("rewrite_html 没有把 uaa-base 填成实际前缀")
    if pages.BASE_CSS.startswith("/") and _already_prefixed(pages.BASE_CSS, prefix):
        problems.append("BASE_CSS 已经自带前缀，会被重复改写")

    from pathlib import Path

    js = (Path(pages.__file__).with_name("static") / "app.js").read_bytes()
    marked = b'"' + b"/webauthn/"
    if marked in js and not _JS_API.search(js):
        problems.append("app.js 里有绝对 API 路径但 rewrite_js 匹配不到，"
                        "Passkey 相关按钮会失效")
    elif _JS_API.search(js) and f'api("{prefix}/'.encode() not in rewrite_js(js, prefix=prefix):
        problems.append("rewrite_js 改写结果不含预期前缀")
    return problems
