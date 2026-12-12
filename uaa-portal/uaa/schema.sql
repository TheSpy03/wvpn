-- =============================================================================
-- UAA (Unified Authentication Authority) 数据库结构
-- 目标：为「统一身份认证」提供可审计、可吊销、可轮换、最小泄露的数据底座
-- 约定：
--   1) 所有 ID 为不可预测随机值（不用自增主键暴露规模）
--   2) 所有「令牌类」字段只存哈希，不存明文（DB 泄露也无法重放）
--   3) 所有时间戳为 UTC 秒级整数，便于跨库迁移与时钟校验
--   4) 审计表禁止 UPDATE/DELETE（触发器强制），并用哈希链防篡改
--   5) 密文列一律 AES-256-GCM，AAD 绑定用途与记录 ID，防密文搬移
-- =============================================================================

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;

-- ---------------------------------------------------------------------------
-- 用户主体
-- 说明：手机号/邮箱属于个人敏感信息，仅存密文 + 用于比对的 HMAC 指纹；
--      pwd_hash 采用 argon2id(HMAC-SHA256(pepper, password))，
--      pepper 存放在 KMS/环境变量而非数据库 —— DBA 拿到库也无法离线爆破。
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id                TEXT PRIMARY KEY,
    username          TEXT NOT NULL,
    username_lower    TEXT NOT NULL UNIQUE,       -- 归一化后唯一，防 Admin/admin 双账号
    display_name      TEXT NOT NULL,
    email_enc         TEXT,
    email_hmac        TEXT,                       -- 用于「是否存在」比对，不可逆
    phone_enc         TEXT,
    phone_hmac        TEXT,
    status            TEXT NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active','locked','disabled','pending')),
    pwd_hash          TEXT,
    pwd_algo          TEXT,                       -- argon2id$v=19$m=...,t=...,p=...
    pwd_pepper_kid    TEXT,                       -- pepper 版本，支持轮换
    pwd_updated_at    INTEGER,
    must_change_pwd   INTEGER NOT NULL DEFAULT 0,
    failed_count      INTEGER NOT NULL DEFAULT 0, -- 账号维度失败计数（与 IP/设备限速互补）
    locked_until      INTEGER,
    last_login_at     INTEGER,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    version           INTEGER NOT NULL DEFAULT 1   -- 乐观锁，防并发覆盖
);

-- ---------------------------------------------------------------------------
-- Passkey / WebAuthn 凭据（首选认证方式：抗钓鱼、抗重放）
-- sign_count 单调递增，回退即判定「凭据可能被克隆」
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id   TEXT NOT NULL UNIQUE,          -- base64url(rawId)
    public_key_pem  TEXT NOT NULL,
    alg             INTEGER NOT NULL,              -- COSE alg: -7=ES256, -257=RS256
    sign_count      INTEGER NOT NULL DEFAULT 0,
    transports      TEXT,
    aaguid          TEXT,
    nickname        TEXT,
    backup_eligible INTEGER NOT NULL DEFAULT 0,
    backup_state    INTEGER NOT NULL DEFAULT 0,
    cloned_flag     INTEGER NOT NULL DEFAULT 0,    -- 检测到计数器回退后置 1 并禁用
    created_at      INTEGER NOT NULL,
    last_used_at    INTEGER,
    last_used_ip    TEXT
);
CREATE INDEX IF NOT EXISTS idx_wacred_user ON webauthn_credentials(user_id);

-- ---------------------------------------------------------------------------
-- TOTP 第二因子
-- secret 加密存储；last_used_step 保证同一时间步只能成功一次（防窗口内重放）
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS totp_secrets (
    user_id         TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_enc      TEXT NOT NULL,
    enc_kid         TEXT NOT NULL,
    digits          INTEGER NOT NULL DEFAULT 6,
    period          INTEGER NOT NULL DEFAULT 30,
    confirmed_at    INTEGER,
    last_used_step  INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- 恢复码：一次性，只存哈希
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS recovery_codes (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL UNIQUE,
    used_at     INTEGER,
    created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_codes(user_id);

-- ---------------------------------------------------------------------------
-- 会话
-- sid 明文只存在于 Cookie（__Host- 前缀 + HttpOnly + Secure + SameSite=Lax）
-- DB 存 sha256(sid)，即使库被读也无法冒用会话
-- 绑定 ua_hash/device_fp_hash，UA 变化即判定会话被搬移；IP 变化只记风险不硬拦（移动网络）
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sessions (
    id                TEXT PRIMARY KEY,
    sid_hash          TEXT NOT NULL UNIQUE,
    user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    amr               TEXT NOT NULL,              -- 认证方法集合，逗号分隔 pwd,totp,passkey,recovery
    aal               INTEGER NOT NULL,           -- 1/2/3
    auth_time         INTEGER NOT NULL,           -- 本次强认证发生时间，用于 step-up 判断
    created_at        INTEGER NOT NULL,
    last_seen_at      INTEGER NOT NULL,
    expires_at        INTEGER NOT NULL,           -- 绝对超时
    idle_expires_at   INTEGER NOT NULL,           -- 空闲超时（滑动）
    ip_hash           TEXT,
    ua_hash           TEXT,
    device_fp_hash    TEXT,
    revoked_at        INTEGER,
    revoke_reason     TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);

-- ---------------------------------------------------------------------------
-- 接入方（RP / 业务系统 / WebVPN）
-- redirect_uris 为 JSON 数组，逐条精确匹配（scheme+host+port+path），禁止通配符
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS clients (
    client_id         TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    type              TEXT NOT NULL CHECK (type IN ('public','confidential')),
    secret_hash       TEXT,                        -- confidential 客户端密钥哈希
    redirect_uris     TEXT NOT NULL DEFAULT '[]',  -- JSON 数组，精确匹配
    post_logout_uris  TEXT NOT NULL DEFAULT '[]',
    allowed_scopes    TEXT NOT NULL DEFAULT 'openid profile',
    require_pkce      INTEGER NOT NULL DEFAULT 1,  -- 公共客户端强制 PKCE
    aal_min           INTEGER NOT NULL DEFAULT 1,  -- 该接入方要求的最低认证强度
    access_token_ttl  INTEGER NOT NULL DEFAULT 900,
    status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- CAS 接入方（service）注册表
-- 为什么不复用 clients.redirect_uris：CAS 的 service 是「换票据的回跳地址」，
-- OAuth 的 redirect_uri 是「授权码落点」，两者信任语义与生命周期不同。混在一张表
-- 最直接的后果，是 IdP 自己的回调地址顺带变成了合法 service —— 调研中湖北护网
-- 事故正是如此：WebVPN 白名单混进统一认证域名，不登录也能借网关源地址探测 CAS。
-- 因此独立建表，并在「写入」与「校验」两侧都做自域拒绝。
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cas_services (
    service_url TEXT PRIMARY KEY,              -- 精确 URL，不含 ticket 参数
    client_id   TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
    label       TEXT NOT NULL DEFAULT '',
    aal_min     INTEGER NOT NULL DEFAULT 1,    -- 该接入方要求的最低认证强度
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    created_at  INTEGER NOT NULL,
    created_by  TEXT
);
CREATE INDEX IF NOT EXISTS idx_cas_services_client ON cas_services(client_id);

-- ---------------------------------------------------------------------------
-- 授权码（OAuth2.1 授权码 + PKCE）
-- 只存哈希；一次性消费用「原子 UPDATE ... WHERE consumed_at IS NULL」实现
-- 记录 redirect_uri 与 client_id，换取时逐字段比对，防「换客户端/换回调」重放
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS auth_codes (
    code_hash             TEXT PRIMARY KEY,
    client_id             TEXT NOT NULL REFERENCES clients(client_id),
    user_id               TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id            TEXT NOT NULL,
    redirect_uri          TEXT NOT NULL,
    scope                 TEXT NOT NULL,
    code_challenge        TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method IN ('S256')),
    nonce                 TEXT,
    aal                   INTEGER NOT NULL,
    amr                   TEXT NOT NULL,
    auth_time             INTEGER NOT NULL,
    issued_at             INTEGER NOT NULL,
    expires_at            INTEGER NOT NULL,
    consumed_at           INTEGER,
    consumed_ip_hash      TEXT
);
CREATE INDEX IF NOT EXISTS idx_codes_exp ON auth_codes(expires_at);

-- ---------------------------------------------------------------------------
-- CAS 兼容票据（对接存量 CAS 客户端）
-- 一次性 + 30s TTL + 绑定 service + 绑定会话指纹
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tickets (
    ticket_hash   TEXT PRIMARY KEY,
    service       TEXT NOT NULL,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id    TEXT NOT NULL,
    aal           INTEGER NOT NULL,
    amr           TEXT NOT NULL,
    issued_at     INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    consumed_at   INTEGER,
    consumed_by   TEXT                            -- 消费方 service（用于定位「谁换走了票据」）
);
CREATE INDEX IF NOT EXISTS idx_tickets_exp ON tickets(expires_at);

-- ---------------------------------------------------------------------------
-- 访问令牌（不透明令牌 + 哈希存储，可即时吊销；不用自包含 JWT 做访问令牌）
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS access_tokens (
    token_hash   TEXT PRIMARY KEY,
    client_id    TEXT NOT NULL REFERENCES clients(client_id),
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id   TEXT NOT NULL,
    scope        TEXT NOT NULL,
    aal          INTEGER NOT NULL,
    issued_at    INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    revoked_at   INTEGER
);
CREATE INDEX IF NOT EXISTS idx_at_user ON access_tokens(user_id);

-- ---------------------------------------------------------------------------
-- 刷新令牌：轮换 + 复用检测（旧令牌被二次使用即判定泄露，整族吊销）
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash   TEXT PRIMARY KEY,
    family_id    TEXT NOT NULL,
    client_id    TEXT NOT NULL REFERENCES clients(client_id),
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id   TEXT NOT NULL,
    scope        TEXT NOT NULL,
    aal          INTEGER NOT NULL,
    issued_at    INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    consumed_at  INTEGER,
    revoked_at   INTEGER,
    reuse_detected INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_rt_family ON refresh_tokens(family_id);

-- ---------------------------------------------------------------------------
-- 密钥登记表（轮换与吊销的唯一事实来源）
-- 私钥/对称密钥本体不在数据库（放 KMS 或环境变量），此处只登记元数据
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS key_registry (
    kid          TEXT PRIMARY KEY,
    purpose      TEXT NOT NULL CHECK (purpose IN ('sig','enc','pepper')),
    alg          TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('active','retiring','revoked')),
    created_at   INTEGER NOT NULL,
    activated_at INTEGER,
    retired_at   INTEGER,
    revoke_after INTEGER,                          -- 吊销生效的绝对时间（容忍在途令牌）
    note         TEXT
);

-- ---------------------------------------------------------------------------
-- 限速计数（滑动窗口）。按维度 kind 区分：ip / account / device / client
-- 存 DB 而非内存，保证多进程/重启后阈值不丢
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rate_limits (
    rl_key       TEXT PRIMARY KEY,                -- kind:hash
    window_start INTEGER NOT NULL,
    count        INTEGER NOT NULL DEFAULT 0,
    blocked_until INTEGER,
    updated_at   INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- 设备指纹（用于「新设备登录需二次确认」「会话绑定」「异地告警」）
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS devices (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fp_hash      TEXT NOT NULL,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    trusted      INTEGER NOT NULL DEFAULT 0,
    label        TEXT,
    UNIQUE (user_id, fp_hash)
);

-- ---------------------------------------------------------------------------
-- 身份信息变更申请（改绑手机/邮箱）：冷却期 + 双通道通知 + 可选人工复核
-- 直接对抗「语音克隆骗过客服改绑」这类社工攻击
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS identity_change_requests (
    id             TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    change_type    TEXT NOT NULL CHECK (change_type IN ('email','phone','password')),
    new_value_enc  TEXT,
    new_value_hmac TEXT,
    status         TEXT NOT NULL DEFAULT 'cooling'
                   CHECK (status IN ('cooling','pending_review','approved','rejected','expired','cancelled')),
    requested_at   INTEGER NOT NULL,
    effective_at   INTEGER NOT NULL,               -- 冷却结束时间，早于此不生效
    reviewed_by    TEXT,
    reviewed_at    INTEGER,
    approved_at    INTEGER,
    cancelled_at   INTEGER,
    reason         TEXT
);
CREATE INDEX IF NOT EXISTS idx_icr_user ON identity_change_requests(user_id, status);

-- ---------------------------------------------------------------------------
-- WebAuthn 一次性挑战
-- 为什么要入库：部分平台（iCloud/Google 同步凭据）的 signCount 恒为 0，
-- 只靠计数器回退无法阻止「断言重放」。挑战必须由服务端显式消费一次。
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS webauthn_challenges (
    challenge_hash TEXT PRIMARY KEY,
    user_id        TEXT,
    purpose        TEXT NOT NULL,      -- login | 2fa | register | stepup
    action         TEXT,               -- step-up 的目标动作
    expires_at     INTEGER NOT NULL,
    consumed_at    INTEGER,
    created_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wch_exp ON webauthn_challenges(expires_at);

-- ---------------------------------------------------------------------------
-- 已消费的授权信封（jti）
-- 为什么需要：登录流程要靠 URL 上的签名信封把「原始授权请求」带过登录页，
-- 这个信封天然会进浏览器历史、Referer 与各类访问日志。只要它还能重复使用，
-- 任何拿到过该 URL 的人（或一个被回放的历史记录）都能在有效期内反复换出授权码。
-- 一次性消费把「重放」压缩成「只能成功一次」，且失败会留审计。
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS used_ctx (
    jti       TEXT PRIMARY KEY,
    purpose   TEXT NOT NULL,                       -- authorize | cas
    user_id   TEXT,
    used_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ctx_used ON used_ctx(used_at);

-- ---------------------------------------------------------------------------
-- 审计日志：append-only + 哈希链
-- detail 为脱敏后的 JSON（禁止写入明文令牌、密码、完整 URL query）
-- entry_hash = sha256(prev_hash || canonical_json(除 entry_hash 外的字段))
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    event       TEXT NOT NULL,
    actor_id    TEXT,
    actor_type  TEXT NOT NULL DEFAULT 'user',      -- user|client|admin|system|anonymous
    client_id   TEXT,
    session_id  TEXT,
    ip_hash     TEXT,
    ua_hash     TEXT,
    target      TEXT,
    outcome     TEXT NOT NULL,                     -- success|failure|denied
    risk        INTEGER NOT NULL DEFAULT 0,        -- 0-100
    detail      TEXT NOT NULL DEFAULT '{}',
    prev_hash   TEXT NOT NULL,
    entry_hash  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_log(event, ts);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_id, ts);

CREATE TRIGGER IF NOT EXISTS audit_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

-- ---------------------------------------------------------------------------
-- 安全事件（供告警与运营看板使用，与 audit_log 分离以便高频查询）
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_events (
    id         TEXT PRIMARY KEY,
    ts         INTEGER NOT NULL,
    severity   TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    kind       TEXT NOT NULL,
    user_id    TEXT,
    ip_hash    TEXT,
    detail     TEXT NOT NULL DEFAULT '{}',
    handled_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sev ON security_events(severity, handled_at);

-- ---------------------------------------------------------------------------
-- 审计链锚点
-- 哈希链只能证明「中间没被改」，挡不住「有库写权限的人从头重算整条链」。
-- 锚点把「某一时刻的链头」落到库外（append-only 文件 / 对象存储合规锁 / 日志系统），
-- 攻击者要抹掉一条记录，就得同时改掉库外那一串锚点 —— 那是另一套权限边界。
-- 表内锚点用于「事后对照」，anchor_hash 自身也串成链，防止锚点行被单独删改。
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_anchors (
    seq          INTEGER NOT NULL,                 -- 被锚定的审计记录序号
    entry_hash   TEXT NOT NULL,                    -- 该记录的哈希（链头）
    created_at   INTEGER NOT NULL,
    source       TEXT NOT NULL DEFAULT 'cli',      -- cli | cron | kms | oss
    prev_anchor  TEXT NOT NULL DEFAULT '',         -- 上一条锚点的 anchor_hash
    anchor_hash  TEXT NOT NULL,
    PRIMARY KEY (seq, entry_hash)
);

-- ---------------------------------------------------------------------------
-- 数据库版本
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL,
    note       TEXT
);
