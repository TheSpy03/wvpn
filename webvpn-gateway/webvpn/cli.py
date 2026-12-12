"""命令行：站点管理、审计校验、与统一认证的联调自检。

`python3 -m webvpn.cli interop` 是联调清单的可执行版本。它检查的是
「配置层面的既定事实」，不是「我以为我配对了」—— 后者是这类集成最常见的失败来源。
"""
from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import urlsplit

from . import audit, db, netguard, store
from .config import ConfigError, load_settings


def _conn(s):
    db.init_db(s.db_path)
    return db.connect(s.db_path)


# --------------------------------------------------------------------------- #
# 站点
# --------------------------------------------------------------------------- #
def cmd_site(args, s) -> int:
    conn = _conn(s)
    try:
        if args.action == "add":
            slug = store.add_site(conn, s, host=args.host, scheme=args.scheme,
                                  port=args.port, base_path=args.path, label=args.label,
                                  aal_min=args.aal, rewrite=not args.no_rewrite,
                                  allow_upload=not args.read_only)
            site = store.get_site(conn, slug)
            print(f"站点 {slug}  访问地址 {s.site_origin(slug)}/")
            print(f"  目标 {site['scheme']}://{site['host']}:{site['port']}{site['base_path']}")
            print(f"  认证强度 AAL{site['aal_min']}"
                  f"{' · 只读' if args.read_only else ''}"
                  f"{' · 不改写' if args.no_rewrite else ''}")
            if args.aal > 1:
                print("  提示：用户需先绑定 Passkey 或动态口令才能进入该站点")
            return 0
        if args.action == "list":
            rows = store.list_sites(conn)
            if not rows:
                print("（空）还没有配置站点")
                return 0
            for r in rows:
                port = "" if r["port"] in (80, 443) else f':{r["port"]}'
                print(f"{r['status']:8} {r['slug']:16} AAL{r['aal_min']}  "
                      f"{r['label']}\n         -> {r['scheme']}://{r['host']}{port}"
                      f"{r['base_path']}   访问 {s.site_origin(r['slug'])}/")
            return 0
        if args.action == "disable":
            ok = store.disable_site(conn, args.slug)
            print("已停用" if ok else "未找到", args.slug)
            return 0 if ok else 1
    finally:
        conn.close()
    return 2


# --------------------------------------------------------------------------- #
# 审计
# --------------------------------------------------------------------------- #
def cmd_audit(args, s) -> int:
    conn = _conn(s)
    try:
        if args.action == "verify":
            ok, bad = audit.verify_chain(conn)
            total = conn.execute("SELECT count(*) c FROM audit_log").fetchone()["c"]
            print(f"审计记录 {total} 条，链{'完整' if ok else f'在 seq={bad} 处断裂'}")
            ok2, msg2 = audit.verify_anchors(conn)
            print(f"锚点对照：{msg2}")
            print("注意：链只能证明「中间没被改过」，砍掉尾部依然自洽。"
                  "所以要靠 `audit anchor` 定期把链头写到库外（对象存储合规锁、日志系统）。")
            return 0 if (ok and ok2) else 1
        if args.action == "anchor":
            res = audit.anchor(conn, out_path=args.out, source=args.source)
            print(json.dumps(res, ensure_ascii=False))
            if res.get("changed") and not args.out:
                print("警告：未指定 --out，锚点只写进库内，等于没有跨出权限边界。")
            return 0
        if args.action == "prune":
            print(store.purge_expired(conn))
            return 0
    finally:
        conn.close()
    return 2


# --------------------------------------------------------------------------- #
# 联调自检
# --------------------------------------------------------------------------- #
def _check(rows: list, ok: bool, name: str, detail: str = "", *, fatal: bool = False) -> None:
    rows.append((ok, name, detail, fatal))


def cmd_interop(args, s) -> int:
    rows: list[tuple[bool, str, str, bool]] = []

    # --- 1. 基础地址关系 ---
    gw_host = s.gateway_host
    idp_host = (urlsplit(s.idp_issuer).hostname or "").lower()
    _check(rows, bool(gw_host) and bool(idp_host) and gw_host != idp_host,
           "网关域与统一认证域不同",
           f"gateway={gw_host} idp={idp_host}",
           fatal=True)
    _check(rows, gw_host != idp_host and not gw_host.endswith("." + idp_host)
           and not idp_host.endswith("." + gw_host),
           "两者不在同一父域下",
           "同一父域下，任一子域被拿下都可能用 Domain Cookie 覆盖对方")

    # --- 2. CAS service ---
    svc_host = (urlsplit(s.cas_service).hostname or "").lower()
    _check(rows, svc_host == s.gateway_hostname, "cas_service 指向网关自身",
           f"cas_service={s.cas_service}", fatal=True)
    _check(rows, not (svc_host == idp_host or svc_host.endswith("." + idp_host)),
           "service 未指向统一认证自身域名",
           "指向 IdP 会让网关成为探测统一认证的跳板（湖北护网事故的成因）",
           fatal=True)
    _check(rows, s.cas_service.startswith("https://") or not s.is_prod,
           "service 使用 https",
           f"scheme={urlsplit(s.cas_service).scheme}"
           + ("" if s.is_prod else "（非生产环境放行）"), fatal=s.is_prod)

    # --- 3. service 注册状态（真去问一次 IdP）---
    if not args.no_network:
        try:
            import httpx

            with httpx.Client(trust_env=False, timeout=8.0, follow_redirects=False) as c:
                r = c.get(f"{s.idp_issuer}/cas/login", params={"service": s.cas_service})
            accepted = r.status_code in (302, 303)
            _check(rows, accepted, "IdP 已注册该 service",
                   f"HTTP {r.status_code}"
                   + ("" if accepted else "（未注册时 IdP 返回 4xx，请先注册）"),
                   fatal=True)
        except Exception as exc:
            _check(rows, False, "IdP 可达性", f"{type(exc).__name__}: {exc}")
    else:
        _check(rows, True, "IdP 可达性（已跳过）", "--no-network")

    # --- 4. 出口策略 ---
    too_wide = [str(n) for n in s.allow_cidrs if n.prefixlen == 0]
    _check(rows, not too_wide, "允许代理的网段不是 0.0.0.0/0",
           ", ".join(str(n) for n in s.allow_cidrs) or "（空）", fatal=True)
    _check(rows, 22 not in s.allowed_ports and 3389 not in s.allowed_ports
           and 3306 not in s.allowed_ports,
           "端口白名单不含管理/数据库端口",
           ", ".join(str(p) for p in sorted(s.allowed_ports)))
    for bad in ("169.254.0.0/16", "127.0.0.0/8"):
        _check(rows, any(bad == str(n) for n in s.forbidden_nets),
               f"禁止网段包含 {bad}", "硬编码，不可配置放开")

    # --- 5. Cookie 与会话 ---
    _check(rows, s.cookie_secure or not s.is_prod, "会话 Cookie 为 Secure",
           f"cookie_secure={s.cookie_secure}"
           + ("" if s.is_prod else "（非生产环境放行，但 __Host- 前缀在此失效）"),
           fatal=s.is_prod)
    _check(rows, s.mode == "subdomain" or not s.is_prod,
           "使用子域模式（站点间 Origin 隔离）",
           f"mode={s.mode}"
           + ("" if s.mode == "subdomain" else "（非生产环境放行；所有站点共用一个 Origin）"),
           fatal=s.is_prod)

    # --- 6. 站点清单 ---
    conn = _conn(s)
    try:
        sites = store.list_sites(conn)
        for site in sites:
            if site["status"] != "active":
                continue
            h = site["host"].lower()
            if h == idp_host or h.endswith("." + idp_host):
                _check(rows, False, f"站点 {site['slug']} 不指向统一认证",
                       f"{h} 属于 IdP 域", fatal=True)
            if h == gw_host or h.endswith("." + gw_host):
                _check(rows, False, f"站点 {site['slug']} 不指向网关自身",
                       f"{h} 属于网关域", fatal=True)
            try:
                netguard.check_ip(h, s, self_ips=())
            except netguard.EgressDenied as exc:
                if exc.reason.startswith("目标地址不在允许"):
                    _check(rows, False, f"站点 {site['slug']} 在允许网段内", exc.detail)
            except Exception:
                pass
        _check(rows, True, "已配置站点", f"{len([x for x in sites if x['status'] == 'active'])} 个")
    finally:
        conn.close()

    # --- 输出 ---
    print("=" * 78)
    print(f"WebVPN × 统一身份认证 联调自检   env={s.env} mode={s.mode}")
    print("=" * 78)
    for ok, name, detail, fatal in rows:
        mark = "PASS" if ok else ("FAIL" if fatal else "WARN")
        print(f"[{mark}] {name}")
        if detail and (not ok or args.verbose):
            print(f"       {detail}")
    failed = sum(1 for ok, _, _, fatal in rows if not ok and fatal)
    warned = sum(1 for ok, _, _, fatal in rows if not ok and not fatal)
    print("-" * 78)
    print(f"合计 {len(rows)} 项：{len(rows) - failed - warned} 通过，"
          f"{warned} 警告，{failed} 失败")
    if failed:
        print("存在致命项，不要上线。")
    return 0 if failed == 0 else 1


# --------------------------------------------------------------------------- #
def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="webvpn", description="WebVPN 网关管理工具")
    p.add_argument("--db", default=None, help="覆盖 VPN_DB_PATH")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("site", help="站点管理")
    sp.add_argument("action", choices=["add", "list", "disable"])
    sp.add_argument("host", nargs="?", default="")
    sp.add_argument("--scheme", default="https", choices=["http", "https"])
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--path", default="/", help="发布的应用子路径，如 /oa")
    sp.add_argument("--label", default="")
    sp.add_argument("--aal", type=int, default=1, choices=[1, 2, 3])
    sp.add_argument("--read-only", action="store_true")
    sp.add_argument("--no-rewrite", action="store_true")
    sp.add_argument("slug", nargs="?", default="")

    ap = sub.add_parser("audit", help="审计")
    ap.add_argument("action", choices=["verify", "anchor", "prune"])
    ap.add_argument("--out", default=None, help="锚点文件路径（anchor）")
    ap.add_argument("--source", default="cli", help="锚点来源标记")

    ip = sub.add_parser("interop", help="与统一身份认证的联调自检")
    ip.add_argument("--no-network", action="store_true", help="跳过对 IdP 的真实请求")
    ip.add_argument("-v", "--verbose", action="store_true")

    args = p.parse_args(argv)
    try:
        s = load_settings(db_path=args.db) if args.db else load_settings()
    except ConfigError as exc:
        # 配制不安全时启动就失败，但要让运维看懂，而不是抛一段栈
        print(f"[配置错误] {exc}", file=sys.stderr)
        return 2

    if args.cmd == "site":
        if args.action in ("add", "disable") and not (args.host or args.slug):
            print("需要指定 host（add）或 slug（disable）", file=sys.stderr)
            return 2
        if args.action == "disable":
            args.slug = args.slug or args.host
        return cmd_site(args, s)
    if args.cmd == "audit":
        return cmd_audit(args, s)
    if args.cmd == "interop":
        return cmd_interop(args, s)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
