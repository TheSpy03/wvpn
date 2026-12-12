"""线上初始化：建库、造账号、注册 CAS service 与站点。

可以反复执行 —— 每一次发布都会跑一遍。**幂等**是硬要求：
发布脚本会重启进程，如果初始化不幂等，第二次发布就会把库改坏或直接起不来。

有一处刻意不幂等、而是「自愈」：账号密码。演示环境的签名密钥存在 data 目录里，
如果哪天 data 目录被清掉而库还在，旧密码哈希就再也验不过 —— 表现为「账号密码明明是对的，
就是登不进去」。与其留给下一个人排查，不如启动时验一次、不对就重设。
"""
from __future__ import annotations

import os
import sys


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


PUBLIC_ORIGIN = _env("PUBLIC_ORIGIN").rstrip("/")
UPSTREAM_HOST = _env("UPSTREAM_HOST")
UPSTREAM_PORTS = _env("UPSTREAM_PORTS", "9101,9102")
DEMO_PASSWORD = _env("DEMO_PASSWORD", "Wvpn#Start9x!Kq7Lm")

#: 演示站点：(slug, 端口, 显示名, 说明)
SITES = [
    ("s_demo001", 9101, "内网办公系统", 1),
    ("s_demo002", 9102, "人事与财务系统", 1),
]


def _log(msg: str) -> None:
    print(f"[bootstrap] {msg}", flush=True)


def seed_uaa() -> None:
    from uaa import cas, db, passwords, store
    from uaa.config import load_settings

    s = load_settings()
    db.init_db(s.db_path)

    if not PUBLIC_ORIGIN:
        _log("警告：PUBLIC_ORIGIN 为空，CAS service 无法注册，登录回跳会失败")
        return

    service = f"{PUBLIC_ORIGIN}/__cas/callback"
    conn = db.connect(s.db_path)
    try:
        if store.get_client(conn, "webvpn") is None:
            store.create_client(conn, client_id="webvpn", name="WebVPN 网关",
                                redirect_uris=[], scopes="openid profile", aal_min=1)
            _log("创建 client: webvpn")

        try:
            cas.register(conn, s, client_id="webvpn", service=service, aal_min=1,
                         label="WebVPN 网关 CAS 回调", created_by="bootstrap")
            _log(f"注册 CAS service: {service}")
        except cas.InvalidRequest as exc:
            # 典型原因：PUBLIC_ORIGIN 还指向 localhost，或与 IdP 自身端点同路径
            _log(f"CAS service 注册被拒：{exc}")
            raise SystemExit(1) from exc

        accounts = [
            ("admin", "系统管理员", "admin@example.edu.cn"),
            ("alice", "张同学（计算机学院）", "alice@example.edu.cn"),
            ("bob", "李老师（人事处）", "bob@example.edu.cn"),
        ]
        for username, display, email in accounts:
            user = store.get_user_by_username(conn, username)
            if user is None:
                store.create_user(conn, s, username=username, password=DEMO_PASSWORD,
                                  display_name=display, email=email)
                _log(f"创建账号 {username}")
                continue
            if not passwords.verify_password(s, user["pwd_hash"], DEMO_PASSWORD):
                # 密钥与库不同步时自愈，否则表现为「密码对了也登不进」
                store.set_password(conn, s, user["id"], DEMO_PASSWORD)
                _log(f"账号 {username} 的密码与当前密钥不匹配，已重设")
    finally:
        conn.close()


def seed_gateway() -> None:
    from webvpn import db, store
    from webvpn.config import load_settings

    s = load_settings()
    db.init_db(s.db_path)
    if not UPSTREAM_HOST:
        _log("警告：UPSTREAM_HOST 为空，跳过站点注册")
        return

    conn = db.connect(s.db_path)
    try:
        for slug, port, label, aal in SITES:
            if port not in s.allowed_ports:
                _log(f"跳过 {label}：端口 {port} 不在允许列表")
                continue
            row = conn.execute("SELECT slug FROM sites WHERE host=? AND scheme='http'"
                               " AND port=? AND base_path='/'", (UPSTREAM_HOST, port)).fetchone()
            if row is not None:
                _log(f"站点已存在：{label} → {UPSTREAM_HOST}:{port} ({row['slug']})")
                continue
            got = store.add_site(conn, s, host=UPSTREAM_HOST, scheme="http", port=port,
                                 label=label, aal_min=aal, slug=slug,
                                 created_by="bootstrap")
            _log(f"注册站点：{label} → http://{UPSTREAM_HOST}:{port}  slug={got}")
    finally:
        conn.close()


def summary() -> None:
    if not PUBLIC_ORIGIN:
        return
    _log("=" * 68)
    _log(f"统一认证入口   {PUBLIC_ORIGIN}/idp/login")
    _log(f"网关门户       {PUBLIC_ORIGIN}/")
    for slug, _port, label, _aal in SITES:
        _log(f"站点           {PUBLIC_ORIGIN}/{slug}/    {label}")
    _log(f"演示账号       alice / bob / admin ，口令 {DEMO_PASSWORD}")
    _log("=" * 68)


def main() -> None:
    seed_uaa()
    seed_gateway()
    summary()


if __name__ == "__main__":
    sys.exit(main())
