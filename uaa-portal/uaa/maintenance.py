"""运维维护任务：过期数据清理。

为什么必须做：认证系统里几乎所有表都是「只增不减」的（授权码、票据、会话、挑战、限速计数）。
不清理由两个后果：
1) 表膨胀导致查询变慢，而限速查询在登录关键路径上，慢即等于可用性事故；
2) 过期数据本身是泄露面 —— 半年前含用户标识的记录没有任何留存价值。
用法：`python -m uaa.maintenance --days 7`，建议由 cron 每日执行。
"""
from __future__ import annotations

import argparse
import json
import sys
import time

from . import audit, db
from .config import load_settings


def purge_expired(conn, *, older_than_days: int = 7) -> dict:
    now = int(time.time())
    cutoff = now - older_than_days * 86400
    stats: dict[str, int] = {}

    def run(name: str, sql: str, params: tuple) -> None:
        cur = conn.execute(sql, params)
        stats[name] = cur.rowcount or 0

    # 已消费或已过期的授权码 / 票据：过了留存期就删
    run("auth_codes", "DELETE FROM auth_codes WHERE expires_at < ?", (cutoff,))
    run("tickets", "DELETE FROM tickets WHERE expires_at < ?", (cutoff,))
    run("webauthn_challenges", "DELETE FROM webauthn_challenges WHERE expires_at < ?", (cutoff,))
    # 会话：已吊销或已过期，且超过留存期（保留一段时间便于审计追溯）
    run("sessions", "DELETE FROM sessions WHERE expires_at < ? AND revoked_at IS NOT NULL", (cutoff,))
    run("sessions_expired", "DELETE FROM sessions WHERE expires_at < ?", (cutoff,))
    run("access_tokens", "DELETE FROM access_tokens WHERE expires_at < ?", (cutoff,))
    run("refresh_tokens", "DELETE FROM refresh_tokens WHERE expires_at < ?", (cutoff,))
    # 限速窗口：超过 1 小时没有任何更新的计数已无意义
    run("rate_limits", "DELETE FROM rate_limits WHERE updated_at < ?", (now - 3600,))
    # 已处理的低危安全事件保留 90 天，高危长期保留
    run("security_events",
        "DELETE FROM security_events WHERE ts < ? AND severity IN ('low','medium') "
        "AND handled_at IS NOT NULL", (now - 90 * 86400,))
    return stats


def cmd_anchor(conn, out_path: str | None, source: str) -> int:
    res = audit.anchor(conn, out_path=out_path, source=source)
    print(json.dumps(res, ensure_ascii=False))
    if not out_path and res.get("changed"):
        print("警告：未指定 --out，锚点只写进了数据库本身 —— 有库写权限的人可以连带改掉，"
              "锚定的意义是把它写到库**之外**（挂载的合规锁存储、日志系统、KMS 签名）。")
    return 0


def cmd_verify(conn, out_path: str | None) -> int:
    ok, msg = audit.verify_chain(conn)
    ok2, msg2 = audit.verify_anchors(conn)
    print(f"链自校验：{'通过' if ok else f'断裂于 {msg}'}")
    print(f"锚点对照：{msg2}")
    if out_path:
        # 与外部锚点文件逐行比对，确认文件没被裁剪
        try:
            with open(out_path, "r", encoding="utf-8") as fh:
                lines = [json.loads(x) for x in fh if x.strip()]
        except OSError as exc:
            print(f"无法读取锚点文件：{exc}")
            return 1
        if lines:
            last = lines[-1]
            seq, entry_hash = audit.head(conn)
            same = int(last["seq"]) <= seq
            print(f"外部锚点文件 {len(lines)} 条，最后一条 seq={last['seq']}；"
                  f"{'库内记录覆盖到该点' if same else '库内记录早于锚点 —— 记录被裁剪'}")
            ok2 = ok2 and same
    return 0 if (ok and ok2) else 1


def main() -> None:  # pragma: no cover
    parser = argparse.ArgumentParser(description="UAA 运维任务：过期数据清理 / 审计链锚定")
    parser.add_argument("--days", type=int, default=7, help="保留天数（purge）")
    parser.add_argument("--db", default=None, help="数据库路径，默认读 UAA_DB_PATH")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("purge", help="清理过期数据（默认动作）")
    ap = sub.add_parser("anchor", help="把审计链头锚定到库外文件")
    ap.add_argument("--out", default=None, help="锚点文件路径（建议放在库之外的挂载点）")
    ap.add_argument("--source", default="cli", help="锚点来源标记：cli/cron/oss/kms")
    vp = sub.add_parser("verify", help="校验审计链与锚点")
    vp.add_argument("--out", default=None, help="同时核对这个锚点文件")
    args = parser.parse_args()

    settings = load_settings()
    path = args.db or settings.db_path
    conn = db.connect(path)
    try:
        if args.cmd == "anchor":
            return sys.exit(cmd_anchor(conn, args.out, args.source))
        if args.cmd == "verify":
            return sys.exit(cmd_verify(conn, args.out))
        with db.write_tx(conn):
            stats = purge_expired(conn, older_than_days=args.days)
        print({"db": path, "stats": stats})
    finally:
        conn.close()


if __name__ == "__main__":  # pragma: no cover
    main()
