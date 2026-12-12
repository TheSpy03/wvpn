-- WebVPN 网关数据模型
--
-- 三条贯穿全表的约定：
-- 1. 一切「凭据类」字段只存哈希（sid、站点会话、票据），假设库一定会被拖。
-- 2. 目标地址只存在于 sites 表，绝不出现在 URL 里可逆编码 —— 地址不可枚举是
--    区分「WebVPN」和「内网扫描器」的唯一分界线。
-- 3. 被代理站点的 Cookie 存服务端（jar 表），浏览器永远看不到目标域的 Cookie。

PRAGMA foreign_keys = ON;

-- --------------------------------------------------------------------------- --
-- 已退役的 slug：站点停用后永久保留，不再分配
-- 为什么需要：slug 进 URL、进 DNS 标签，一旦被复用，旧的收藏夹/聊天记录里的链接
-- 会指向一个**新的**目标站点。对用户来说这是「同一个地址换了内容」，
-- 对攻击者来说这是一条不需要钓鱼就能拿到的可信入口。
-- --------------------------------------------------------------------------- --
CREATE TABLE IF NOT EXISTS retired_slugs (
    slug        TEXT PRIMARY KEY,
    host        TEXT NOT NULL DEFAULT '',
    retired_at  INTEGER NOT NULL,
    reason      TEXT NOT NULL DEFAULT 'disabled'
);

-- --------------------------------------------------------------------------- --
-- 出口请求限速（滑动窗口，落库而非内存）
-- 单副本时内存计数够用，但网关一旦多副本，内存计数等于把阈值乘以副本数；
-- 共享库至少让「起十个进程放大额度」这条最省事的绕过失效。
-- --------------------------------------------------------------------------- --
CREATE TABLE IF NOT EXISTS rate_limits (
    rl_key        TEXT PRIMARY KEY,
    window_start  INTEGER NOT NULL,
    count         INTEGER NOT NULL DEFAULT 0,
    blocked_until INTEGER,
    updated_at    INTEGER NOT NULL
);

-- --------------------------------------------------------------------------- --
-- 审计链锚点（库内对照记录；权威副本在库外的 append-only 存储）
-- --------------------------------------------------------------------------- --
CREATE TABLE IF NOT EXISTS audit_anchors (
    seq          INTEGER NOT NULL,
    hash         TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    source       TEXT NOT NULL DEFAULT 'cli',
    prev_anchor  TEXT NOT NULL DEFAULT '',
    anchor_hash  TEXT NOT NULL,
    PRIMARY KEY (seq, hash)
);

-- --------------------------------------------------------------------------- --
-- 站点注册表
-- --------------------------------------------------------------------------- --
CREATE TABLE IF NOT EXISTS sites (
    slug           TEXT PRIMARY KEY,              -- 不透明标识，随机生成，不含目标信息
    label          TEXT NOT NULL DEFAULT '',
    scheme         TEXT NOT NULL CHECK (scheme IN ('http','https')),
    host           TEXT NOT NULL,                 -- 目标主机名，仅存库，不进 URL
    port           INTEGER NOT NULL,
    base_path      TEXT NOT NULL DEFAULT '/',     -- 子路径发布的应用（如 /oa）
    aal_min        INTEGER NOT NULL DEFAULT 1,    -- 该站点要求的认证强度
    rewrite        INTEGER NOT NULL DEFAULT 1,    -- 是否改写响应体
    allow_upload   INTEGER NOT NULL DEFAULT 1,    -- 是否允许非幂等请求
    status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    created_at     INTEGER NOT NULL,
    created_by     TEXT NOT NULL DEFAULT 'cli'
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sites_target
    ON sites(scheme, host, port, base_path);

-- --------------------------------------------------------------------------- --
-- 网关会话（浏览器侧只有 __Host-vpn_sid 一个 Cookie，值为随机串，此处存哈希）
-- --------------------------------------------------------------------------- --
CREATE TABLE IF NOT EXISTS sessions (
    id             TEXT PRIMARY KEY,              -- 内部 ID，不出现在 Cookie 里
    sid_hash       TEXT NOT NULL UNIQUE,
    user_id        TEXT NOT NULL,
    username       TEXT NOT NULL,
    display_name   TEXT NOT NULL DEFAULT '',
    aal            INTEGER NOT NULL,
    amr            TEXT NOT NULL DEFAULT '',
    csrf           TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    last_seen      INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    idle_expires_at INTEGER NOT NULL,
    ip_hash        TEXT NOT NULL DEFAULT '',
    ua_hash        TEXT NOT NULL DEFAULT '',
    revoked_at     INTEGER,
    revoke_reason  TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- --------------------------------------------------------------------------- --
-- 站点会话：每个 <slug>.vpn 子域一份，host-only Cookie，不跨站点共享
-- --------------------------------------------------------------------------- --
CREATE TABLE IF NOT EXISTS site_sessions (
    token_hash     TEXT PRIMARY KEY,
    session_id     TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    slug           TEXT NOT NULL REFERENCES sites(slug) ON DELETE CASCADE,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    revoked_at     INTEGER
);
CREATE INDEX IF NOT EXISTS idx_ss_session ON site_sessions(session_id);
CREATE INDEX IF NOT EXISTS idx_ss_slug ON site_sessions(slug);

-- --------------------------------------------------------------------------- --
-- 服务端 Cookie 罐
-- 被代理站点下发的 Cookie 存在这里，转发时由网关按目标域重放。
-- 好处不只是「隔离」：浏览器从此不持有目标域 Cookie，第三方 Cookie 淘汰、
-- SameSite 收紧都不再影响 WebVPN 的 SSO。
-- --------------------------------------------------------------------------- --
CREATE TABLE IF NOT EXISTS jar (
    session_id     TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    slug           TEXT NOT NULL REFERENCES sites(slug) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    value          TEXT NOT NULL,                 -- AEAD 加密（可能含令牌）
    domain         TEXT NOT NULL DEFAULT '',
    path           TEXT NOT NULL DEFAULT '/',
    expires_at     INTEGER,                       -- NULL = 会话级
    secure         INTEGER NOT NULL DEFAULT 0,
    host_only      INTEGER NOT NULL DEFAULT 1,
    updated_at     INTEGER NOT NULL,
    PRIMARY KEY (session_id, slug, name, domain, path)
);

-- --------------------------------------------------------------------------- --
-- 一次性票据：CAS service ticket 回跳、站点间跳转
-- --------------------------------------------------------------------------- --
CREATE TABLE IF NOT EXISTS tickets (
    ticket_hash    TEXT PRIMARY KEY,
    kind           TEXT NOT NULL CHECK (kind IN ('site','jump')),
    session_id     TEXT NOT NULL,
    slug           TEXT NOT NULL,
    next_path      TEXT NOT NULL DEFAULT '/',
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    consumed_at    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tickets_exp ON tickets(expires_at);

-- --------------------------------------------------------------------------- --
-- 审计：append-only + 哈希链
-- 刻意不存：完整 URL、query 值、Cookie、Authorization、请求体。
-- 调研里 WebVPN 泄露面排名第二的就是「日志里躺着含令牌的完整 URL」。
-- --------------------------------------------------------------------------- --
CREATE TABLE IF NOT EXISTS audit_log (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts             INTEGER NOT NULL,
    session_id     TEXT,
    user_id        TEXT,
    slug           TEXT,
    action         TEXT NOT NULL,                 -- http | auth | deny | admin
    method         TEXT,
    path_shape     TEXT,                          -- 归一化路径，query 只留参数名
    status         INTEGER,
    bytes          INTEGER,
    ms             INTEGER,
    decision       TEXT NOT NULL,                 -- allow | deny
    reason         TEXT,
    detail         TEXT NOT NULL DEFAULT '{}',
    prev_hash      TEXT NOT NULL,
    hash           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_log(session_id);

CREATE TABLE IF NOT EXISTS security_events (
    id             TEXT PRIMARY KEY,
    ts             INTEGER NOT NULL,
    severity       TEXT NOT NULL,
    kind           TEXT NOT NULL,
    user_id        TEXT,
    session_id     TEXT,
    ip_hash        TEXT,
    detail         TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_sec_ts ON security_events(ts);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version        INTEGER PRIMARY KEY,
    applied_at     INTEGER NOT NULL,
    note           TEXT
);
