"""黑盒联调校验：对一对「已经部署好」的网关与统一认证跑一遍真实流程。

它不读数据库、不 import 对方的代码，只从外面看行为 —— 因为这正是上线前
唯一可信的验证方式：你以为什么配了，和对面实际认什么，经常不是一回事。

用法：
    python3 scripts/interop_live.py \
        --vpn http://localhost:8102 \
        --user alice --password 'Wvpn#Start9x!Kq7Lm'

退出码 0 表示全部通过。
"""
from __future__ import annotations

import argparse
import re
import sys
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx

OK, BAD, WARN = "PASS", "FAIL", "WARN"
results: list[tuple[str, str, str]] = []


def record(mark: str, name: str, detail: str = "") -> None:
    results.append((mark, name, detail))
    print(f"[{mark}] {name}" + (f"\n       {detail}" if detail else ""))


def follow(client: httpx.Client, url: str, *, limit: int = 8) -> httpx.Response:
    """手工跟随跳转，保留每一跳以便检查 Location 是否合法。"""
    seen = []
    for _ in range(limit):
        r = client.get(url, follow_redirects=False)
        if r.status_code not in (301, 302, 303, 307, 308):
            r.history_urls = seen          # type: ignore[attr-defined]
            return r
        loc = r.headers.get("location", "")
        seen.append(url)
        url = urljoin(url, loc)
    raise RuntimeError(f"跳转超过 {limit} 次，疑似环：{seen[-3:]}")


def login(client: httpx.Client, idp: str, vpn: str, user: str, password: str) -> bool:
    """走一遍网关 → IdP → 回调。返回是否成功。"""
    r = client.get(vpn + "/", follow_redirects=False)
    if r.status_code == 200:
        record(OK, "网关已有会话（复用）")
        return True
    if r.status_code != 303:
        record(BAD, "未登录访问门户应跳转", f"HTTP {r.status_code}")
        return False

    loc = r.headers.get("location", "")
    parts = urlsplit(loc)
    q = parse_qs(parts.query)
    service = q.get("service", [""])[0]
    record(OK if service else BAD, "登录跳转携带 service 参数", service or "缺失")

    if not loc.startswith(idp):
        record(BAD, "登录跳转指向配置的 IdP", f"{loc} 不以 {idp} 开头")
        return False
    extra = set(q) - {"service", "renew"}
    record(OK if not extra else WARN, "跳转参数仅含 service/renew",
           f"额外参数：{sorted(extra)}" if extra else "")

    # IdP 通常先 303 到自己的登录页（`/login?req=...`），再渲染表单，所以跟到底再判断
    page = follow(client, loc)
    if page.status_code != 200:
        record(BAD, "IdP 接受该 service", f"HTTP {page.status_code}：{page.text[:120]}")
        return False
    record(OK, "IdP 已注册该 service（未返回 4xx）")

    html = page.text
    action = re.search(r'<form[^>]+action="([^"]*)"', html)
    token = re.search(r'name="csrf_token"[^>]*value="([^"]*)"', html)
    if not token:
        token = re.search(r'value="([^"]*)"[^>]*name="csrf_token"', html)
    if not token:
        record(BAD, "登录页包含 CSRF 令牌")
        return False
    record(OK, "登录页包含 CSRF 令牌")

    target = urljoin(str(page.url), action.group(1)) if action else str(page.url)
    payload = {"username": user, "password": password, "csrf_token": token.group(1)}
    # 「登录后回到原流程」的上下文（OAuth 授权请求 / CAS service）在 `ctx` 隐藏字段里。
    # 不带它，IdP 只能把用户丢到默认首页 —— 表现为「登录成功但接入方什么也没收到」。
    ctx_field = re.search(r'name="ctx" value="([^"]*)"', html)
    if ctx_field:
        payload["ctx"] = ctx_field.group(1)
        record(OK, "登录表单携带流程上下文")
    posted = client.post(target, data=payload, follow_redirects=False)
    if posted.status_code != 303:
        record(BAD, "登录提交成功", f"HTTP {posted.status_code}")
        return False
    record(OK, "登录提交成功")

    loc2 = posted.headers.get("location", "")
    if "__cas/callback" in loc2 and "ticket=" not in loc2:
        # 需要 AAL 提升或中间确认页
        record(WARN, "登录后直接回跳网关", f"实际跳到 {loc2[:80]}")
    # 登录后是「IdP 发票据 → 网关回调 → 落地页」三段跳转，必须走完最后一段，
    # 否则会话不会建立（只走到发票据那一步，看起来一切正常，其实没登录）。
    landed = follow(client, urljoin(str(posted.url), loc2))
    if landed.status_code != 200:
        record(BAD, "回调后应落到应用页面",
               f"HTTP {landed.status_code} @ {str(landed.url)[:120]}")
        return False
    record(OK, "回调完成，会话已建立", str(landed.url)[:100])
    return True


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vpn", default="http://localhost:8102")
    ap.add_argument("--idp", default=None, help="默认从登录跳转中识别")
    ap.add_argument("--user", default="alice")
    ap.add_argument("--password", default="Wvpn#Start9x!Kq7Lm")
    ap.add_argument("--forged-ticket", action="store_true", default=True)
    args = ap.parse_args(argv)

    vpn = args.vpn.rstrip("/")
    print("=" * 74)
    print(f"WebVPN × 统一认证 联调校验   target={vpn}")
    print("=" * 74)

    with httpx.Client(timeout=10.0, follow_redirects=False, trust_env=False) as client:
        idp = args.idp.rstrip("/") if args.idp else None
        if idp is None:
            r = client.get(vpn + "/", follow_redirects=False)
            if r.status_code == 303:
                u = urlsplit(r.headers["location"])
                idp = f"{u.scheme}://{u.netloc}"
            else:
                record(WARN, "从跳转识别 IdP", "网关已有会话，使用 --idp 显式指定")
                idp = ""
        if idp:
            print(f"IdP = {idp}\n")

        if not login(client, idp, vpn, args.user, args.password):
            print("\n登录未通过，后续检查跳过。")
            return 1

        # --- 门户 ---
        portal = client.get(vpn + "/")
        record(OK if portal.status_code == 200 else BAD, "门户可访问",
               f"HTTP {portal.status_code}")
        slugs = re.findall(r'/__gw/enter/([A-Za-z0-9_]+)', portal.text)
        record(OK if slugs else BAD, "门户列出站点", f"{len(slugs)} 个")

        # --- 伪造票据 ---
        bad = client.get(vpn + "/__cas/callback?ticket=ST-forged",
                         follow_redirects=False)
        record(OK if bad.status_code in (401, 403, 400) else BAD,
               "伪造 ticket 被拒", f"HTTP {bad.status_code}")

        if not slugs:
            return 1

        slug = slugs[0]
        entry = client.get(f"{vpn}/__gw/enter/{slug}", follow_redirects=False)
        record(OK if entry.status_code == 303 else BAD, "进入站点返回跳转",
               f"HTTP {entry.status_code}")
        landed = follow(client, f"{vpn}/__gw/enter/{slug}")
        record(OK if landed.status_code == 200 else BAD, "站点首页可访问",
               f"HTTP {landed.status_code}")

        base = str(landed.url).rstrip("/")
        html = landed.text
        # 绝对地址是否被收敛
        abs_left = re.findall(r'(?:href|src|action)="(https?://[^"]+)"', html)
        internal = [u for u in abs_left if slug not in u and "vpn" not in u]
        record(OK if not internal else WARN, "页面内绝对地址已收敛",
               f"仍残留 {len(internal)} 个外部绝对地址：{internal[:2]}" if internal else "")
        record(OK if "<base" not in html else BAD, "已移除 <base> 标签")

        # --- Cookie 不下发 ---
        probe = client.get(base + "/login", follow_redirects=False)
        raw_cookie = " | ".join(v for k, v in probe.headers.items()
                                if k.lower() == "set-cookie")
        leaked = "SECRET-OA-SESSION" in raw_cookie or any(
            "SECRET-OA-SESSION" in c.value for c in client.cookies.jar)
        record(OK if not leaked else BAD, "上游 Set-Cookie 不下发浏览器")
        who = client.get(base + "/whoami")
        record(OK if "SECRET-OA-SESSION" in who.text else BAD,
               "服务端 Cookie 罐注回上游", who.text[:120])

        # --- 安全响应头 ---
        record(OK if probe.headers.get("x-frame-options") else WARN,
               "响应带 X-Frame-Options", probe.headers.get("x-frame-options", ""))
        csp = probe.headers.get("content-security-policy", "")
        record(OK if "frame-ancestors" in csp else WARN, "响应带 frame-ancestors", csp)

        # --- 会话 Cookie 属性 ---
        names = [c.name for c in client.cookies.jar]
        secure_prefix = all(n.startswith("__Host-") for n in names if n.startswith("vpn"))
        record(OK if secure_prefix or urlsplit(vpn).scheme == "http" else BAD,
               "会话 Cookie 使用 __Host- 前缀",
               f"cookies={names}" if not secure_prefix else "")

        # --- 登出 ---
        m = re.search(r'name="csrf" value="([^"]+)"', portal.text)
        if m:
            out = client.post(vpn + "/__gw/logout", data={"csrf": m.group(1)},
                              follow_redirects=False)
            record(OK if out.status_code == 303 else BAD, "登出成功",
                   f"HTTP {out.status_code}")
            after = client.get(vpn + "/", follow_redirects=False)
            record(OK if after.status_code == 303 else BAD, "登出后重新要求认证",
                   f"HTTP {after.status_code}")
        else:
            record(WARN, "门户缺少登出表单")

    failed = sum(1 for m, _, _ in results if m == BAD)
    warned = sum(1 for m, _, _ in results if m == WARN)
    print("-" * 74)
    print(f"合计 {len(results)} 项：{len(results) - failed - warned} 通过，{warned} 警告，{failed} 失败")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
