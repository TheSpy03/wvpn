"""多维限速：IP / 账号 / 设备 / 客户端 四个维度独立计数。

为什么必须多维：
- 只按 IP：攻击者用代理池绕过；且校园网 NAT 会把整栋楼封掉（可用性事故）
- 只按账号：会被人拿来「锁死他人账号」做拒绝服务
- 因此策略是「每维独立阈值 + 只对登录失败计数 + 成功后清零」，
  并在超阈值时逐步升级阻断时长（指数退避），避免长期封禁带来的可用性问题。

计数落库（不是内存 dict）有两个原因：
1. 多进程/多副本部署时，内存计数各自为政，实际阈值等于「配置值 × 副本数」；
   共享同一张表后，限额是全局的（外部 Redis 是更强的方案，但这一步已能防住
   「起十个进程把爆破额度翻十倍」这种最省事的绕过）。
2. 进程重启不清零 —— 否则攻击者只要等到一次发布就能重置额度。

计数更新必须是**单条原子 SQL**：早先是「读出来 + 加一 + 写回去」，
浏览器并发发起十几个登录请求时，多个请求会读到同一个旧值，写入互相覆盖，
真实阈值被放大十几倍 —— 限速在压测里「有效」、在真实并发攻击下失效。
"""
from __future__ import annotations

import time

from .crypto import hash_token

# (limit, window_seconds, block_seconds)
_BASE_POLICIES = {
    "ip_login": (20, 300, 60),        # 单 IP 5 分钟 20 次失败
    "acct_login": (8, 900, 120),      # 单账号 15 分钟 8 次失败
    "device_login": (10, 900, 120),
    "ip_generic": (300, 60, 30),      # 普通接口防刷
    "token": (60, 60, 30),
    "mfa": (6, 600, 300),             # 第二因子单独限速，防「密码已泄露后爆破 OTP」
}


def _policies() -> dict[str, tuple[int, int, int]]:
    """允许用环境变量改单条策略（`UAA_RL_IP_LOGIN=60,300,60`）。

    只为部署形态服务：同一出口后面坐着一群人时，按 IP 的额度会被平摊掉。
    代码里的默认值仍是安全基线，改不改成更宽松的值是**运维决定**，写进部署配置比
    改代码更合适。格式不对时直接抛错，不做静默兜底 —— 限速被悄悄关掉是最坏的结果。
    """
    import os

    out = dict(_BASE_POLICIES)
    for kind, base in _BASE_POLICIES.items():
        raw = os.environ.get(f"UAA_RL_{kind.upper()}")
        if not raw:
            continue
        try:
            parts = tuple(int(x) for x in raw.split(","))
        except ValueError as exc:
            raise RuntimeError(f"UAA_RL_{kind.upper()} 格式应为 limit,window,block，当前 {raw!r}") from exc
        if len(parts) != 3 or parts[0] <= 0 or parts[1] <= 0 or parts[2] < 0:
            raise RuntimeError(f"UAA_RL_{kind.upper()} 数值非法：{raw!r}")
        out[kind] = parts  # type: ignore[assignment]
    return out


POLICIES = _policies()


def _key(kind: str, ident: str) -> str:
    # ident 一律哈希后入库，避免把手机号/邮箱/账号明文堆在限速表里
    return f"{kind}:{hash_token(ident)[:32]}"


def hit(conn, kind: str, ident: str, *, amount: int = 1) -> tuple[bool, int]:
    """记一次失败。返回 (是否允许, 需等待秒数)。

    三步都是单条原子语句，任意并发交错下计数都不会丢：
      1) 窗口过期则重置（条件里带窗口判断，重复执行无副作用）
      2) `count = count + ?` 并 RETURNING 回读真实值
      3) 超限则写 blocked_until（同一窗口内幂等）
    """
    limit, window, block = POLICIES.get(kind, (60, 60, 30))
    key = _key(kind, ident)
    now = int(time.time())

    row = conn.execute("SELECT blocked_until FROM rate_limits WHERE rl_key=?",
                       (key,)).fetchone()
    if row is not None and row["blocked_until"] and row["blocked_until"] > now:
        return False, int(row["blocked_until"] - now)

    conn.execute(
        """INSERT INTO rate_limits(rl_key,window_start,count,blocked_until,updated_at)
           VALUES (?,?,?,NULL,?)
           ON CONFLICT(rl_key) DO UPDATE SET window_start=excluded.window_start,
               count=excluded.count, blocked_until=NULL, updated_at=excluded.updated_at
           WHERE rate_limits.window_start <= ?""",
        (key, now, 0, now, now - window),
    )
    new_count = conn.execute(
        "UPDATE rate_limits SET count=count+?, updated_at=? WHERE rl_key=? RETURNING count",
        (amount, now, key)).fetchone()["count"]

    if new_count <= limit:
        return True, 0

    # 超限次数越多，阻断越久，但上限 1 小时，避免「一封一天」的可用性事故
    over = new_count - limit
    blocked_until = now + min(block * (2 ** min(over - 1, 5)), 3600)
    conn.execute("UPDATE rate_limits SET blocked_until=? WHERE rl_key=?", (blocked_until, key))
    return False, blocked_until - now


def peek(conn, kind: str, ident: str) -> int:
    """只读查询剩余阻断时间，用于「先判后做」的场景。"""
    key = _key(kind, ident)
    row = conn.execute("SELECT blocked_until FROM rate_limits WHERE rl_key=?", (key,)).fetchone()
    now = int(time.time())
    if row and row["blocked_until"] and row["blocked_until"] > now:
        return int(row["blocked_until"] - now)
    return 0


def reset(conn, kind: str, ident: str) -> None:
    """登录成功后清零，避免正常用户被历史失败拖累。"""
    conn.execute("DELETE FROM rate_limits WHERE rl_key=?", (_key(kind, ident),))


def reset_all(conn, ident: str) -> None:
    for kind in ("ip_login", "acct_login", "device_login", "mfa"):
        reset(conn, kind, ident)
