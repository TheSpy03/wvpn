"""线上部署的自检脚本：用真实浏览器路径走一遍，确认「能登录、能进站、能下载、能隔离」。

    python3 -m deploy.smoke --origin https://<域名>

它不是单元测试的替代品（那些跑在进程内），而是**部署之后**唯一能确认的东西：
反向代理有没有把 /idp 吃掉、Cookie 有没有因为 Secure 前缀而下发失败、
上游连通性、以及两个站点的 Cookie 罐是不是真的各管各的。
"""
from __future__ import annotations

import argparse
import re
import sys

import httpx

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 " \
     "(KHTML, like Gecko) Chrome/126.0 Safari/537.36 webauthn-smoke"

RESULT: list[tuple[bool, str, str]] = []


def check(ok: bool, name: str, detail: str = "") -> bool:
    RESULT.append((ok, name, detail))
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"   {detail}" if detail else ""), flush=True)
    return ok


def hidden(html: str, name: str) -> str:
    m = re.search(rf'name="{re.escape(name)}"[^>]*value="([^"]*)"', html)
    if m:
        return m.group(1)
    m = re.search(rf'value="([^"]*)"[^>]*name="{re.escape(name)}"', html)
    return m.group(1) if m else ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--origin", required=True)
    ap.add_argument("--user", default="alice")
    ap.add_argument("--password", default="Wvpn#Start9x!Kq7Lm")
    ap.add_argument("--slugs", default="s_demo001,s_demo002")
    ap.add_argument("--admin", default="admin", help="管理员账号，用于审计页检查")
    ap.add_argument("--sharecode", default="",
                    help="发布平台的访问凭据：首次访问带上，之后靠它下发的 Cookie")
    args = ap.parse_args()

    origin = args.origin.rstrip("/")
    slugs = [x for x in args.slugs.split(",") if x]
    print(f"目标：{origin}\n")

    with httpx.Client(base_url=origin, follow_redirects=True, timeout=30,
                      headers={"user-agent": UA}) as c:
        if args.sharecode:
            # 平台的访问凭据是「首次带上、之后认 Cookie」。不带它，所有请求都是 403 ——
            # 于是一堆本该通过的检查会以「入口不可达」的形式集体失败，很容易误判成部署挂了。
            pre = c.get(f"/?sharecode={args.sharecode}")
            check(pre.status_code == 200, "凭据可换取会话", f"{pre.status_code}")

        print("[1] 门户 → 统一认证")
        r = c.get("/")
        check(r.status_code == 200, "门户可访问", f"{r.status_code}")
        check("/idp/login" in str(r.url), "未登录时落到统一认证登录页", str(r.url)[:90])
        check('action="/idp/login"' in r.text, "登录表单已带 /idp 前缀")
        check("/idp/static/app.css" in r.text, "静态资源已带 /idp 前缀")

        csrf, ctx = hidden(r.text, "csrf_token"), hidden(r.text, "ctx")
        check(bool(csrf), "登录页下发 CSRF 令牌")

        print("[2] 提交口令")
        r = c.post("/idp/login", data={"csrf_token": csrf, "ctx": ctx,
                                       "username": args.user, "password": args.password})
        check(r.status_code == 200, "登录成功（最终 200）", f"{r.status_code}")
        check("密码不正确" not in r.text and "账号或密码" not in r.text, "未被判为认证失败")
        jar = {k: v for k, v in c.cookies.items()}
        check(any("uaa_sid" in k for k in jar), "已建立统一认证会话", str(list(jar))[:80])

        print("[3] 进入站点（路径形如 /<slug>/）")
        first_body = ""
        for index, slug in enumerate(slugs):
            url = f"/{slug}/"
            s = c.get(url)
            body = s.text
            if index == 0:
                first_body = body
            check(s.status_code == 200, f"{slug} 可访问", f"{s.status_code}")
            check("内网办公系统" in body, f"{slug} 返回的是上游页面")
            check("签名有效" in body, f"{slug} 上游验签通过（身份头可信）")
            check(args.user in body, f"{slug} 页面里能看到当前账号")
            check("x-forwarded-for" not in body.lower() or "已被网关剥离" in body,
                  f"{slug} 客户端 XFF 已被剥离")
            check("SECRET" not in body and "oa_session=" not in body,
                  f"{slug} 未把站点 Cookie 泄露到页面")

        print("[4] 站内功能")
        r = c.get(f"/{slugs[0]}/inbox")
        check(r.status_code == 200 and "收件箱" in r.text, "站内相对路径可访问")

        r = c.get(f"/{slugs[0]}/files/report.pdf")
        expect = 8 * 1024 * 1024
        check(r.status_code == 200, "下载可访问", f"{r.status_code}")
        check(len(r.content) == expect, "下载完整（8MB）", f"{len(r.content)} 字节")
        check(r.content[:32] == (b"WEBVPN-STREAM-CHECK-" * 64)[:32], "下载内容首块正确")

        print("[5] 站点隔离与会话保护")
        with httpx.Client(base_url=origin, follow_redirects=True, timeout=30,
                          headers={"user-agent": UA}) as anon:
            if args.sharecode:
                anon.get(f"/?sharecode={args.sharecode}")
            r = anon.get(f"/{slugs[0]}/")
            check("/idp/login" in str(r.url) or "统一认证" in r.text,
                  "未登录访问站点被挡到登录页", str(r.url)[:90])

        with httpx.Client(base_url=origin, follow_redirects=True, timeout=30,
                          headers={"user-agent": UA}) as other:
            if args.sharecode:
                other.get(f"/?sharecode={args.sharecode}")
            other.cookies.set("vpn_s", "forged-session-token")
            r = other.get(f"/{slugs[0]}/")
            check("/idp/login" in str(r.url) or "统一认证" in r.text,
                  "伪造站点会话被拒", str(r.url)[:90])

        with httpx.Client(base_url=origin, follow_redirects=True, timeout=30,
                          headers={"user-agent": UA}) as evil:
            r = evil.get("/idp/__cas/callback?ticket=ST-1-not-a-real-ticket")
            # 正确行为是「不认这张票」：要么被送回登录页，要么明确报错；
            # 唯独不能出现「已经拿到站点页面」
            leaked = r.status_code == 200 and f"/{slugs[0]}/" in str(r.url)
            check(not leaked, "伪造票据不能换出会话",
                  f"{r.status_code} {str(r.url)[:80]}")

    # [6] 这次新增：登出、审计日志、代码托管
    print("[6] 登出 / 审计 / 代码托管")
    # 必须跟随重定向：CAS 回调是 303 链，不跟随就永远建不出网关会话，
    # 「登出前持有会话」这条会假通过，「登出后进不去」会假失败。
    with httpx.Client(base_url=origin, follow_redirects=True, timeout=30,
                      headers={"user-agent": UA}) as out:
        if args.sharecode:
            out.get(f"/?sharecode={args.sharecode}")
        page = out.get("/idp/login")
        tok = hidden(page.text, "csrf_token")
        out.post("/idp/login", data={"csrf_token": tok, "username": args.user,
                                     "password": args.password})
        site = out.get(f"/{slugs[0]}/")   # 自动走完 CAS，建立网关会话
        check(f"/{slugs[0]}/" in str(site.url), "登录后可进站（登出对照组）",
              str(site.url)[:80])
        before = list(out.cookies.keys())
        lo = out.get("/idp/logout")
        tok2 = hidden(lo.text, "csrf_token") or tok
        out.post("/idp/logout", data={"csrf_token": tok2})
        after = list(out.cookies.keys())
        check(not any("uaa_sid" in k for k in after),
              "登出后统一认证会话 Cookie 已清除", str(after)[:80])
        check(any("uaa_sid" in k for k in before), "登出前确实持有会话", str(before)[:60])
        r = out.get(f"/{slugs[0]}/")
        check("/idp/login" in str(r.url) or "统一认证" in r.text,
              "登出后站点也进不去了（单点登出生效）", str(r.url)[:90])

    with httpx.Client(base_url=origin, follow_redirects=True, timeout=30,
                      headers={"user-agent": UA}) as adm:
        if args.sharecode:
            adm.get(f"/?sharecode={args.sharecode}")
        page = adm.get("/idp/login")
        tok = hidden(page.text, "csrf_token")
        adm.post("/idp/login", data={"csrf_token": tok, "username": args.admin,
                                     "password": args.password})
        r = adm.get("/idp/admin")
        check(r.status_code == 200 and "审计日志" in r.text,
              "管理员可打开审计日志页", f"{r.status_code} {len(r.content)}B")
        check("哈希链完整" in r.text or "哈希链校验失败" in r.text,
              "审计页显示链校验结论")
        csv = adm.get("/idp/admin/audit.csv")
        check(csv.status_code == 200 and "seq," in csv.text[:20],
              "审计可导出 CSV", f"{csv.status_code}")

    with httpx.Client(base_url=origin, follow_redirects=True, timeout=30,
                      headers={"user-agent": UA}) as anon2:
        if args.sharecode:
            anon2.get(f"/?sharecode={args.sharecode}")
        r = anon2.get("/git/")
        check(r.status_code == 200 and "内网代码托管" in r.text,
              "代码托管（Gitea）首页可访问", f"{r.status_code} {len(r.content)}B")
        r = anon2.get("/git/user/login")
        check(r.status_code == 200 and "Sign In" in r.text.replace("登录", "Sign In"),
              "代码托管登录页可访问", f"{r.status_code}")
        css = anon2.get("/git/assets/css/index.css")
        check(css.status_code == 200, "代码托管静态资源走 /git 前缀", f"{css.status_code}")
        bad = anon2.get("/git/no-such-page-xyz")
        check(bad.status_code in (404, 200) and "127.0.0.1:3001" not in bad.text,
              "代码托管不泄露上游地址", f"{bad.status_code}")

    bad = [x for x in RESULT if not x[0]]
    print(f"\n合计 {len(RESULT)} 项：{len(RESULT) - len(bad)} 通过，{len(bad)} 失败")
    if bad:
        for _ok, name, detail in bad:
            print(f"  FAILED: {name}  {detail}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
