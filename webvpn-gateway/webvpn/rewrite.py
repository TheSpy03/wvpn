"""响应体改写：把上游页面里的绝对地址收敛回网关。

子域名模式下，被代理页面本身就位于 `<slug>.vpn.example.com`，所以：

- 相对路径（`/css/a.css`、`../x`）**不需要改**，浏览器会自然指向本站点；
- 指向本站点自己的绝对地址（`https://oa.example.com/x`）改写成 `/x`；
- 指向**另一个已注册站点**的地址，改写成站内跳转 `/__gw/jump/<slug>/x`，
  由网关在跳转时重新做一次「站点是否存在 / 是否有权限」的判断；
- 其余地址原样保留。

最后一条是关键取舍：**不认识的外部地址不改写**。有些实现会把任意地址都套上
网关前缀，结果网关变成了通用代理——攻击者只要构造一个链接就能借网关的
出口去访问任意外部地址，还会把用户的 Cookie 罐带过去。

已知限制（不掩盖）：
页面里用 JavaScript 拼接的绝对地址无法在此处改写。这类页面要靠上游应用
配置相对路径，或改用「同一站点多应用」的发布方式。任何声称能改写 JS 的方案
本质上都是在一个图灵完备的语言里做字符串替换，必然漏。
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

# 会触发浏览器发起子请求的属性
_URL_ATTRS = frozenset({
    "href", "src", "action", "formaction", "poster", "cite", "background",
    "longdesc", "manifest", "data", "profile", "usemap", "icon",
})

_SAFE_SCHEMES = ("javascript:", "data:", "mailto:", "tel:", "blob:", "about:",
                 "sms:", "magnet:", "callto:", "file:")

_CSS_URL = re.compile(r"url\(\s*(['\"]?)([^'\")]+)\1\s*\)", re.I)
_CSS_IMPORT = re.compile(r"@import\s+(['\"])([^'\"]+)\1", re.I)


@dataclass
class RewriteContext:
    """改写上下文：站点自身的 origin，以及「主机 → 站点」的解析能力。"""
    site_scheme: str
    site_host: str
    site_port: int
    resolve: object                  # Callable[[str], str | None]，返回 slug
    # 需要留意的外部主机（统一认证域、网关域）。命中时不改写、只记录：
    # 页面上出现「去统一认证登录」的链接，正是钓鱼页模仿的形态，
    # 主动改写成网关页面会破坏真实的单点登出跳转，所以选择「不干预但留痕」。
    watch_hosts: tuple[str, ...] = ()
    hits: list = field(default_factory=list, repr=False)

    _cache: dict = field(default_factory=dict, repr=False)

    def same_site(self, host: str, port: int | None) -> bool:
        if (host or "").lower() != self.site_host.lower():
            return False
        if port and port != self.site_port:
            return False
        return True

    def lookup(self, host: str) -> str | None:
        key = (host or "").lower()
        if key in self._cache:
            return self._cache[key]
        slug = self.resolve(key) if callable(self.resolve) else None
        self._cache[key] = slug
        return slug


def map_url(raw: str, ctx: RewriteContext) -> str:
    value = (raw or "").strip()
    if not value:
        return raw
    low = value.lower()
    if low.startswith(_SAFE_SCHEMES) or low.startswith("#"):
        return raw

    try:
        parts = urlsplit(value)
    except ValueError:
        return raw

    if "://" in value or value.startswith("//"):
        host = (parts.hostname or "").lower()
        if not host:
            return raw
        try:
            port = parts.port
        except ValueError:
            port = None
        tail = parts.path or "/"
        if parts.query:
            tail += "?" + parts.query
        if parts.fragment:
            tail += "#" + parts.fragment
        if ctx.same_site(host, port):
            return tail
        slug = ctx.lookup(host)
        if slug:
            return f"/__gw/jump/{slug}{tail}"
        if host in ctx.watch_hosts and host not in ctx.hits and len(ctx.hits) < 5:
            ctx.hits.append(host)
        return raw                       # 未知外部地址：不代管
    return raw                           # 相对路径：子域名模式下天然正确


class _HtmlRewriter(HTMLParser):
    def __init__(self, ctx: RewriteContext, *, inject_head: str = ""):
        super().__init__(convert_charrefs=False)
        self.ctx = ctx
        self.out: list[str] = []
        self.inject = inject_head
        self._injected = False
        self._skip_depth = 0             # 位于 <base> 内时不输出
        self.dropped_integrity = 0

    # -- 工具 -- #
    def _emit_attrs(self, attrs) -> str:
        pieces = []
        seen_integrity = False
        for name, val in attrs:
            lname = (name or "").lower()
            if val is None:
                pieces.append(f" {name}")
                continue
            if lname in _URL_ATTRS:
                val = map_url(val, self.ctx)
            elif lname == "srcset":
                val = self._rewrite_srcset(val)
            elif lname == "integrity":
                # URL 改写后子资源可能变了，SRI 必然失败，浏览器会拒绝加载整页脚本。
                # 与其让页面静默坏掉，不如去掉并计数（运维可在审计里看到）。
                seen_integrity = True
                continue
            elif lname == "style":
                val = _CSS_URL.sub(lambda m: f"url({m.group(1)}{map_url(m.group(2), self.ctx)}"
                                             f"{m.group(1)})", val)
            pieces.append(f' {name}="{html.escape(val, quote=True)}"')
        if seen_integrity:
            self.dropped_integrity += 1
        return "".join(pieces)

    def _rewrite_srcset(self, value: str) -> str:
        out = []
        for part in value.split(","):
            bits = part.strip().split()
            if not bits:
                continue
            bits[0] = map_url(bits[0], self.ctx)
            out.append(" ".join(bits))
        return ", ".join(out)

    # -- 事件 -- #
    def handle_starttag(self, tag, attrs):
        if tag == "base":
            # <base href> 会把页面内所有相对路径重定向到别处，改写后语义必然错乱
            return
        self.out.append(f"<{tag}{self._emit_attrs(attrs)}>")
        if tag == "head" and self.inject and not self._injected:
            self.out.append(self.inject)
            self._injected = True

    def handle_startendtag(self, tag, attrs):
        if tag == "base":
            return
        self.out.append(f"<{tag}{self._emit_attrs(attrs)}/>")

    def handle_endtag(self, tag):
        if tag == "base":
            return
        self.out.append(f"</{tag}>")

    def handle_data(self, data):
        self.out.append(data)

    def handle_entityref(self, name):
        self.out.append(f"&{name};")

    def handle_charref(self, name):
        self.out.append(f"&#{name};")

    def handle_comment(self, data):
        self.out.append(f"<!--{data}-->")

    def handle_decl(self, decl):
        self.out.append(f"<!{decl}>")

    def handle_pi(self, data):
        self.out.append(f"<?{data}>")

    def unknown_decl(self, data):
        self.out.append(f"<![{data}]>")


_CHARSET_RE = re.compile(r"charset=([\w\-]+)", re.I)


def charset_of(content_type: str, body: bytes) -> str:
    m = _CHARSET_RE.search(content_type or "")
    if m:
        return m.group(1)
    if body.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    # 老系统大量使用 GBK 且不声明。这里不做嗅探（嗅探错误会直接乱码），
    # 交给上游显式声明；未声明时按 utf-8 尝试，失败再退回 latin-1 保证不抛错。
    return "utf-8"


def rewrite_html(body: bytes, content_type: str, ctx: RewriteContext) -> tuple[bytes, int]:
    """返回 (改写后的字节, 被丢弃的 integrity 属性数)。"""
    cs = charset_of(content_type, body)
    try:
        text = body.decode(cs, errors="strict")
    except (UnicodeDecodeError, LookupError):
        try:
            text = body.decode("utf-8", errors="replace")
        except Exception:
            return body, 0
        cs = "utf-8"

    inject = ('<meta name="referrer" content="no-referrer">'
              '<meta http-equiv="X-Content-Type-Options" content="nosniff">')
    parser = _HtmlRewriter(ctx, inject_head=inject)
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        # 解析失败就原样返回：宁可不改写，也不要吐出一个半截页面
        return body, 0
    out = "".join(parser.out)
    try:
        return out.encode(cs, errors="strict"), parser.dropped_integrity
    except UnicodeEncodeError:
        return out.encode(cs, errors="replace"), parser.dropped_integrity


def rewrite_css(body: bytes, content_type: str, ctx: RewriteContext) -> bytes:
    cs = charset_of(content_type, body)
    try:
        text = body.decode(cs, errors="strict")
    except (UnicodeDecodeError, LookupError):
        return body
    text = _CSS_URL.sub(
        lambda m: f"url({m.group(1)}{map_url(m.group(2), ctx)}{m.group(1)})", text)
    text = _CSS_IMPORT.sub(
        lambda m: f"@import {m.group(1)}{map_url(m.group(2), ctx)}{m.group(1)}", text)
    try:
        return text.encode(cs, errors="strict")
    except UnicodeEncodeError:
        return text.encode(cs, errors="replace")


def is_html(content_type: str) -> bool:
    ct = (content_type or "").lower()
    return "text/html" in ct or "application/xhtml+xml" in ct


def is_css(content_type: str) -> bool:
    return "text/css" in (content_type or "").lower()


def absolutize_location(location: str, ctx: RewriteContext) -> str:
    """把上游 3xx 的 Location 转成网关内的可访问地址。"""
    return map_url(location, ctx)
