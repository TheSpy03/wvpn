"""演示数据初始化：两个接入方 + 两个账号。

仅用于本地验证与测试，生产环境不要执行。
"""
from __future__ import annotations

import sys

from . import db, store
from .config import load_settings

DEMO_PASSWORD = "Wvpn#Start9x!Kq7Lm"


def seed(db_path: str | None = None) -> None:
    s = load_settings(env="dev", db_path=db_path)
    db_path = db_path or s.db_path
    db.init_db(db_path)
    conn = db.connect(db_path)
    try:
        if store.get_client(conn, "portal-app") is None:
            store.create_client(
                conn, client_id="portal-app", name="统一门户",
                redirect_uris=["http://localhost:8000/callback"],
                post_logout_uris=["http://localhost:8000/"],
                scopes="openid profile offline_access", aal_min=1)

        if store.get_client(conn, "webvpn") is None:
            store.create_client(
                conn, client_id="webvpn", name="WebVPN 网关",
                redirect_uris=[], scopes="openid profile", aal_min=2)

        # WebVPN 走 CAS：service 独立注册（不进 clients.redirect_uris），
        # 这样「IdP 自己的回调地址」永远不会顺带变成合法 service。
        from . import cas as cas_mod

        cas_mod.register(conn, s, client_id="webvpn", aal_min=1, created_by="seed",
                         label="WebVPN 网关 CAS 回调",
                         service="https://webvpn.example.edu.cn/__cas/callback")

        if store.get_user_by_username(conn, "admin") is None:
            store.create_user(conn, s, username="admin", password=DEMO_PASSWORD,
                              display_name="系统管理员", email="admin@example.edu.cn")
        if store.get_user_by_username(conn, "alice") is None:
            store.create_user(conn, s, username="alice", password=DEMO_PASSWORD,
                              display_name="张同学", email="alice@example.edu.cn")
        print(f"seed done: db={db_path} password={DEMO_PASSWORD}")
        print("提示：设置 UAA_ADMINS=admin 以启用管理端点")
    finally:
        conn.close()


if __name__ == "__main__":
    seed(sys.argv[1] if len(sys.argv) > 1 else None)
