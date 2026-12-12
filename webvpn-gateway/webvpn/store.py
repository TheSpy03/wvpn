"""数据访问层。

所有「一次性」语义都必须落在 SQL 里（`UPDATE ... WHERE consumed_at IS NULL`
再检查 rowcount）。应用层「先查再改」在并发下必然双花，这不是理论问题：
浏览器会在页面加载时并发发起十几个请求，网关自己就能把自己打出竞态。
"""
from __future__ import annotations

import re
import time
from http.cookies import CookieError, SimpleCookie

from .config import Settings
from .crypto import aead_decrypt, aead_encrypt, hash_token, new_slug, new_token, sha256_hex


# --------------------------------------------------------------------------- #
# 站点
# --------------------------------------------------------------------------- #
def add_site(conn, s: Settings, *, host: str, scheme: str = "https", port: int | None = None,
             base_path: str = "/", label: str = "", aal_min: int = 1,
             rewrite: bool = True, allow_upload: bool = True,
             created_by: str = "cli", slug: str | None = None) -> str:
    host = host.strip().lower().rstrip(".")
    scheme = scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("scheme 只能是 http/https")
    if port is None:
        port = 443 if scheme == "https" else 80
    if port not in s.allowed_ports:
        raise ValueError(f"端口 {port} 不在允许列表 {sorted(s.allowed_ports)}")
    if not host or "/" in host or " " in host:
        raise ValueError("主机名非法")
    if not base_path.startswith("/"):
        base_path = "/" + base_path
    base_path = base_path.rstrip("/") or "/"

    row = conn.execute(
        "SELECT slug FROM sites WHERE scheme=? AND host=? AND port=? AND base_path=?",
        (scheme, host, port, base_path)).fetchone()
    if row is not None:
        return row["slug"]

    if slug is None:
        slug = new_slug()
    elif not re.fullmatch(r"s_[a-z0-9]{4,32}", slug):
        # 显式 slug 必须严格遵守命名规则：它要进 URL、进 DNS 标签，
        # 一旦允许任意字符，就会出现大小写歧义、下划线以外的特殊符号等问题。
        raise ValueError("slug 必须形如 s_xxxx（小写字母与数字）")
    else:
        # 显式指定的 slug 不能是「已退役」的：退役 slug 的旧链接仍散落在
        # 收藏夹、聊天记录、打印出来的流程文档里，被复用等于把旧链接悄悄
        # 指向一个新目标 —— 用户看到的地址没变，内容变了。
        retired = conn.execute("SELECT host FROM retired_slugs WHERE slug=?", (slug,)).fetchone()
        if retired is not None:
            raise ValueError(f"slug {slug} 已退役（原目标 {retired['host']}），不可复用；"
                             "请改用新的随机 slug")
    conn.execute(
        """INSERT INTO sites(slug,label,scheme,host,port,base_path,aal_min,rewrite,
                             allow_upload,created_at,created_by)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (slug, label or host, scheme, host, port, base_path, aal_min,
         1 if rewrite else 0, 1 if allow_upload else 0, int(time.time()), created_by))
    return slug


def get_site(conn, slug: str) -> dict | None:
    row = conn.execute("SELECT * FROM sites WHERE slug=? AND status='active'", (slug,)).fetchone()
    return dict(row) if row is not None else None


def list_sites(conn) -> list[dict]:
    rows = conn.execute("SELECT * FROM sites ORDER BY created_at").fetchall()
    return [dict(r) for r in rows]


def disable_site(conn, slug: str, *, reason: str = "disabled") -> bool:
    """停用站点，并把 slug 永久退役（不可再被分配）。"""
    row = conn.execute("SELECT host FROM sites WHERE slug=?", (slug,)).fetchone()
    cur = conn.execute("UPDATE sites SET status='disabled' WHERE slug=?", (slug,))
    if (cur.rowcount or 0) != 1:
        return False
    conn.execute(
        "INSERT INTO retired_slugs(slug,host,retired_at,reason) VALUES (?,?,?,?) "
        "ON CONFLICT(slug) DO UPDATE SET retired_at=excluded.retired_at, "
        "reason=excluded.reason",
        (slug, (row["host"] if row else ""), int(time.time()), reason))
    return True


# --------------------------------------------------------------------------- #
# 会话
# --------------------------------------------------------------------------- #
def create_session(conn, s: Settings, *, user_id: str, username: str, display_name: str,
                   aal: int, amr: str, ip_hash: str, ua_hash: str) -> tuple[str, dict]:
    now = int(time.time())
    sid = new_token(32)
    sess_id = "sess_" + new_token(12)
    csrf = new_token(24)
    conn.execute(
        """INSERT INTO sessions(id,sid_hash,user_id,username,display_name,aal,amr,csrf,
                                created_at,last_seen,expires_at,idle_expires_at,ip_hash,ua_hash)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (sess_id, hash_token(sid), user_id, username, display_name, aal, amr, csrf,
         now, now, now + s.session_abs_ttl, now + s.session_idle_ttl, ip_hash, ua_hash))
    row = conn.execute("SELECT * FROM sessions WHERE id=?", (sess_id,)).fetchone()
    return sid, dict(row)


def get_session(conn, sid: str) -> dict | None:
    if not sid or len(sid) > 128:
        return None
    row = conn.execute("SELECT * FROM sessions WHERE sid_hash=?",
                       (hash_token(sid),)).fetchone()
    if row is None:
        return None
    now = int(time.time())
    if row["revoked_at"] or row["expires_at"] <= now or row["idle_expires_at"] <= now:
        return None
    return dict(row)


def get_session_by_id(conn, sess_id: str) -> dict | None:
    """按内部 ID 取会话（仅用于「票据兑换站点会话」这类服务端内部链路）。"""
    row = conn.execute("SELECT * FROM sessions WHERE id=?", (sess_id,)).fetchone()
    if row is None:
        return None
    now = int(time.time())
    if row["revoked_at"] or row["expires_at"] <= now or row["idle_expires_at"] <= now:
        return None
    return dict(row)


def touch_session(conn, sess: dict, s: Settings) -> None:
    now = int(time.time())
    conn.execute("UPDATE sessions SET last_seen=?, idle_expires_at=? WHERE id=?",
                 (now, now + s.session_idle_ttl, sess["id"]))


def revoke_session(conn, sess_id: str, reason: str) -> None:
    now = int(time.time())
    conn.execute("UPDATE sessions SET revoked_at=?, revoke_reason=? "
                 "WHERE id=? AND revoked_at IS NULL", (now, reason, sess_id))
    conn.execute("UPDATE site_sessions SET revoked_at=? WHERE session_id=? "
                 "AND revoked_at IS NULL", (now, sess_id))


def revoke_user_sessions(conn, user_id: str, reason: str) -> int:
    """一次撤销某个人的全部会话（SLO 用）。

    写成批量语句而不是循环调 revoke_session：后者每条 UPDATE 各自成事务，
    SQLite 每条都要 fsync，几十个会话就能把一次「登出」拖成好几秒 ——
    表现为登出接口超时，而对方其实已经开始撤销了，只是还没写完。
    """
    now = int(time.time())
    ids = [r["id"] for r in conn.execute(
        "SELECT id FROM sessions WHERE user_id=? AND revoked_at IS NULL", (user_id,)).fetchall()]
    if not ids:
        return 0
    conn.execute("UPDATE sessions SET revoked_at=?, revoke_reason=? "
                 "WHERE user_id=? AND revoked_at IS NULL", (now, reason, user_id))
    conn.executemany("UPDATE site_sessions SET revoked_at=? "
                     "WHERE session_id=? AND revoked_at IS NULL",
                     [(now, sid) for sid in ids])
    return len(ids)


# --------------------------------------------------------------------------- #
# 站点会话（子域级）
# --------------------------------------------------------------------------- #
def create_site_session(conn, s: Settings, *, session_id: str, slug: str) -> str:
    token = new_token(32)
    now = int(time.time())
    conn.execute(
        "INSERT INTO site_sessions(token_hash,session_id,slug,created_at,expires_at)"
        " VALUES (?,?,?,?,?)",
        (hash_token(token), session_id, slug, now, now + s.site_session_ttl))
    return token


def get_site_session(conn, token: str, *, slug: str) -> dict | None:
    if not token or len(token) > 128:
        return None
    now = int(time.time())
    row = conn.execute("SELECT * FROM site_sessions WHERE token_hash=?",
                       (hash_token(token),)).fetchone()
    if row is None or row["revoked_at"] or row["expires_at"] <= now:
        return None
    if row["slug"] != slug:
        # 站点会话与站点绑定：拿 A 站点的 Cookie 去访问 B 站点必须失败
        return None
    return dict(row)


# --------------------------------------------------------------------------- #
# Cookie 罐
# --------------------------------------------------------------------------- #
def _cookie_aad(session_id: str, slug: str, name: str) -> str:
    # 绑定四元组：把密文挪到别的会话/站点/Cookie 名下都会认证失败
    return f"jar:{session_id}:{slug}:{name}"


def put_set_cookie(conn, s: Settings, *, session_id: str, slug: str, header: str,
                   now: int | None = None) -> bool:
    """把一条 Set-Cookie 收进罐子。返回是否写入（畸形值丢弃）。"""
    now = now or int(time.time())
    try:
        jar = SimpleCookie()
        jar.load(header)
    except CookieError:
        return False
    if not jar:
        return False
    name, morsel = next(iter(jar.items()))
    if len(name) > 256 or len(morsel.value) > 4096:
        return False

    path = morsel["path"] or "/"
    domain = (morsel["domain"] or "").lstrip(".").lower()
    host_only = 1 if not domain else 0

    expires_at = None
    if morsel["max-age"] not in ("", None):
        try:
            expires_at = now + max(0, int(morsel["max-age"]))
        except ValueError:
            expires_at = None
    elif morsel["expires"]:
        from email.utils import parsedate_to_datetime

        try:
            expires_at = int(parsedate_to_datetime(morsel["expires"]).timestamp())
        except (TypeError, ValueError):
            expires_at = None

    if expires_at is not None and expires_at <= now:
        conn.execute("DELETE FROM jar WHERE session_id=? AND slug=? AND name=?",
                     (session_id, slug, name))
        return True

    value = aead_encrypt(s.jar_key, morsel.value, aad=_cookie_aad(session_id, slug, name))
    conn.execute(
        """INSERT INTO jar(session_id,slug,name,value,domain,path,expires_at,secure,
                           host_only,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(session_id,slug,name,domain,path) DO UPDATE SET
             value=excluded.value, expires_at=excluded.expires_at,
             secure=excluded.secure, host_only=excluded.host_only,
             updated_at=excluded.updated_at""",
        (session_id, slug, name, value, domain, path, expires_at,
         1 if morsel["secure"] else 0, host_only, now))
    return True


def cookies_for(conn, s: Settings, *, session_id: str, slug: str, path: str,
                secure: bool) -> str:
    """组装发往上游的 Cookie 头。

    只取本站点、未过期、path 匹配的项；Secure Cookie 在明文连接上不发。
    值在此处解密 —— 明文只在内存里存在一次请求的时间。
    """
    now = int(time.time())
    rows = conn.execute(
        "SELECT name,value,path,expires_at,secure FROM jar"
        " WHERE session_id=? AND slug=?", (session_id, slug)).fetchall()
    pairs = []
    for row in rows:
        if row["expires_at"] is not None and row["expires_at"] <= now:
            continue
        if row["secure"] and not secure:
            continue
        cpath = row["path"] or "/"
        if not (path == cpath or path.startswith(cpath.rstrip("/") + "/") or cpath == "/"):
            continue
        try:
            val = aead_decrypt(s.jar_key, row["value"],
                               aad=_cookie_aad(session_id, slug, row["name"]))
        except Exception:
            # 解不开（密钥轮换/密文被改）就当它不存在，并清掉，避免每次请求都白算
            conn.execute("DELETE FROM jar WHERE session_id=? AND slug=? AND name=?",
                         (session_id, slug, row["name"]))
            continue
        pairs.append(f"{row['name']}={val}")
    return "; ".join(pairs)


def clear_jar(conn, session_id: str, slug: str | None = None) -> int:
    if slug:
        cur = conn.execute("DELETE FROM jar WHERE session_id=? AND slug=?", (session_id, slug))
    else:
        cur = conn.execute("DELETE FROM jar WHERE session_id=?", (session_id,))
    return cur.rowcount or 0


# --------------------------------------------------------------------------- #
# 一次性票据
# --------------------------------------------------------------------------- #
def issue_ticket(conn, *, kind: str, session_id: str, slug: str, next_path: str = "/",
                 ttl: int = 30) -> str:
    token = new_token(32)
    now = int(time.time())
    conn.execute(
        "INSERT INTO tickets(ticket_hash,kind,session_id,slug,next_path,created_at,expires_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (hash_token(token), kind, session_id, slug, next_path[:512], now, now + ttl))
    return token


def consume_ticket(conn, token: str, *, kind: str) -> dict | None:
    """原子消费。并发或重放下只有一次能成功。"""
    if not token or len(token) > 128:
        return None
    th = hash_token(token)
    now = int(time.time())
    row = conn.execute("SELECT * FROM tickets WHERE ticket_hash=?", (th,)).fetchone()
    if row is None or row["kind"] != kind:
        return None
    if row["expires_at"] <= now:
        return None
    cur = conn.execute("UPDATE tickets SET consumed_at=? WHERE ticket_hash=? "
                       "AND consumed_at IS NULL", (now, th))
    if (cur.rowcount or 0) != 1:
        return None
    return dict(row)


# --------------------------------------------------------------------------- #
# 维护
# --------------------------------------------------------------------------- #
def purge_expired(conn, *, keep_audit_days: int = 180) -> dict:
    now = int(time.time())
    out = {}
    for table, cond in (
        ("tickets", "expires_at < ?"),
        ("site_sessions", "expires_at < ?"),
        ("sessions", "expires_at < ?"),
        ("webauthn_placeholder", None),   # 占位，保持表名与顺序稳定
    ):
        if cond is None:
            continue
        out[table] = conn.execute(f"DELETE FROM {table} WHERE {cond}", (now,)).rowcount or 0
    out["jar"] = conn.execute("DELETE FROM jar WHERE expires_at IS NOT NULL AND expires_at < ?",
                              (now,)).rowcount or 0
    # 审计日志按保留期清理：删尾部会破坏哈希链，所以这里只允许整体归档后重建；
    # 默认保留 180 天，超期由外部归档任务处理，网关自身不动手。
    out["audit_kept"] = conn.execute("SELECT count(*) c FROM audit_log").fetchone()["c"]
    out["retention_days"] = keep_audit_days
    return out


def ip_hash(seed: bytes, ip: str) -> str:
    """IP 不可逆存证：能回答「是不是同一个来源」，但拿不到地址本身。"""
    return sha256_hex(seed + b"|ip|" + ip.encode())[:32]


def ua_hash(ua: str) -> str:
    return sha256_hex(ua or "")[:32]


def host_matches_cookie(domain: str, host: str) -> bool:
    if not domain:
        return True
    d = domain.lstrip(".").lower()
    return host == d or host.endswith("." + d)


def normalize_next(value: str | None, slug: str, default: str = "/") -> str:
    """站点内跳转只允许本站路径，杜绝 //evil、绝对 URL 与协议相对写法的开放重定向。"""
    if not value:
        return default
    value = value.strip()
    if not value.startswith("/") or value.startswith("//") or value.startswith("/\\"):
        return default
    if "\\" in value or ":" in value.split("?")[0]:
        return default
    if len(value) > 1024:
        return default
    return value
