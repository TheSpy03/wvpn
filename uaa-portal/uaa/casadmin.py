"""CAS service 注册表管理（命令行）。

用法：
    python3 -m uaa.casadmin list
    python3 -m uaa.casadmin add <client_id> <service_url> [--aal 2] [--label 说明]
    python3 -m uaa.casadmin disable <service_url>

为什么单独给一个命令而不是做成 Web 后台：service 的增删是低频、高风险的配置动作，
放在命令行意味着它有 shell 历史、变更单、评审记录可以追溯；做成按钮则容易变成
「谁点的不知道、什么时候点的不知道」。
"""
from __future__ import annotations

import sys

from . import cas, db
from .config import load_settings


def main(argv: list[str]) -> int:
    s = load_settings()
    db.init_db(s.db_path)
    conn = db.connect(s.db_path)
    try:
        if not argv or argv[0] in ("-h", "--help", "help"):
            print(__doc__)
            return 0

        cmd = argv[0]
        if cmd == "list":
            rows = cas.list_all(conn)
            if not rows:
                print("（空）尚未注册任何 CAS service")
            for r in rows:
                print(f"{r['status']:8} {r['service_url']}\n"
                      f"         client={r['client_id']} aal_min={r['aal_min']} {r['label']}")
            return 0

        if cmd == "add":
            if len(argv) < 3:
                print("用法: add <client_id> <service_url> [--aal N] [--label 说明]")
                return 2
            client_id, service = argv[1], argv[2]
            aal, label = 1, ""
            rest = argv[3:]
            for i, tok in enumerate(rest):
                if tok == "--aal" and i + 1 < len(rest):
                    aal = int(rest[i + 1])
                elif tok == "--label" and i + 1 < len(rest):
                    label = rest[i + 1]
            url = cas.register(conn, s, client_id=client_id, service=service,
                               aal_min=aal, label=label, created_by="casadmin")
            print(f"已注册: {url}  (client={client_id}, aal_min={aal})")
            return 0

        if cmd == "disable":
            if len(argv) < 2:
                print("用法: disable <service_url>")
                return 2
            url = cas.normalize_service(argv[1])
            cur = conn.execute("UPDATE cas_services SET status='disabled' WHERE service_url=?",
                               (url,))
            print(f"{'已停用' if cur.rowcount else '未找到'}: {url}")
            return 0

        print(f"未知命令: {cmd}\n")
        print(__doc__)
        return 2
    except Exception as exc:  # 配置错误要让人看懂，而不是抛栈
        detail = getattr(exc, "internal", None) or str(exc)
        print(f"[错误] {detail}", file=sys.stderr)
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
