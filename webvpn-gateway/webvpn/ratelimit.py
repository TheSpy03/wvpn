"""出口请求限速：按会话、按来源、按并发连接数三个维度独立计数。

网关的限速和认证系统的限速目标不同：
- 认证限速防「猜口令」；
- 网关限速防「一个合法账号把内网应用压垮」「一个脚本把网关变成扫描器」。
所以这里统计的是**所有请求**（不是失败次数），且阈值按会话给，
因为同一个校园出口后面可能有上千人共用几个 IP。

计数落库而不是内存：多副本时内存计数等于「阈值 × 副本数」，
而网关恰恰是有状态的那一层，天然不适合会话粘滞。
"""
from __future__ import annotations

import time

from .crypto import sha256_hex

# (limit, window_seconds, block_seconds)
_BASE_POLICIES = {
    "http_session": (2400, 60, 30),   # 单会话 60 秒 2400 请求（页面 + 静态资源足够）
    "http_ip": (6000, 60, 30),        # 单来源 IP 60 秒 6000 请求（NAT 后共用）
    "login_ip": (30, 300, 120),       # 单来源 5 分钟 30 次登录发起
    "ws_session": (20, 60, 30),       # 单会话 60 秒最多建 20 条 WebSocket
}


def _policies() -> dict[str, tuple[int, int, int]]:
    """同 UAA：允许 `VPN_RL_HTTP_SESSION=2400,60,30` 覆盖单条策略。

    方便部署形态调整（同一出口后面的人多），默认值不变。
    """
    import os

    out = dict(_BASE_POLICIES)
    for kind, base in _BASE_POLICIES.items():
        raw = os.environ.get(f"VPN_RL_{kind.upper()}")
        if not raw:
            continue
        try:
            parts = tuple(int(x) for x in raw.split(","))
        except ValueError as exc:
            raise RuntimeError(f"VPN_RL_{kind.upper()} 格式应为 limit,window,block，当前 {raw!r}") from exc
        if len(parts) != 3 or parts[0] <= 0 or parts[1] <= 0 or parts[2] < 0:
            raise RuntimeError(f"VPN_RL_{kind.upper()} 数值非法：{raw!r}")
        out[kind] = parts  # type: ignore[assignment]
    return out


POLICIES = _policies()


def _key(kind: str, ident: str) -> str:
    return f"{kind}:{sha256_hex(ident.encode())[:32]}"


def check(conn, kind: str, ident: str, *, amount: int = 1) -> tuple[bool, int]:
    """记一次并判断是否放行。返回 (是否允许, 建议重试秒数)。

    全部为单条原子语句：`count = count + ?` 后 RETURNING 回读，
    并发下不会丢计数（「读-加-写」在浏览器并发下必然丢）。
    """
    limit, window, block = POLICIES.get(kind, (600, 60, 30))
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
    count = conn.execute(
        "UPDATE rate_limits SET count=count+?, updated_at=? WHERE rl_key=? RETURNING count",
        (amount, now, key)).fetchone()["count"]

    if count <= limit:
        return True, 0

    over = count - limit
    until = now + min(block * (2 ** min(over - 1, 4)), 1800)
    conn.execute("UPDATE rate_limits SET blocked_until=? WHERE rl_key=?", (until, key))
    return False, until - now
