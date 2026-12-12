# 统一身份认证方案设计

> 版本 1.0 ｜ 对应实现：`uaa/` ｜ 对应测试：`tests/`（52 项）

## 1. 目标与非目标

**目标**

1. 一个用户、一套凭据，安全地登录所有接入系统（门户、WebVPN、业务系统、CAS 存量应用）。
2. 认证层不成为「单点故障放大器」：任何一个环节被突破，损失可被限制、可被发现、可被止损。
3. 安全强度可分级：查课表和高权限运维不能要求同一把钥匙。
4. 安全路径就是默认路径——否则用户会绕回不安全的旧通道，收敛全部作废。

**非目标**

- 不做授权决策（只发「你是谁、你刚才怎么证明的」，权限由业务系统自己判）。
- 不做网络层接入（WebVPN/零信任网关是独立组件，通过 OIDC/CAS 与本服务对接）。
- 不追求成为通用 IdP 产品（不实现 SAML IdP、不做多租户 SaaS 计费）。

## 2. 威胁模型

| 维度 | 假设 |
|---|---|
| 攻击者能力 | 可公网访问认证端点；可钓鱼、可爆破、可重放截获的令牌；可拿到数据库副本；可控制用户终端上的恶意软件 |
| 攻击者不能 | 不能读取服务端内存/密钥（KMS 与进程隔离成立）；不能同时攻破 Passkey 认证器与 IdP |
| 信任边界 | 浏览器 ↔ IdP 之间不信任；IdP ↔ RP 之间基于签名与预注册回调建立信任；数据库视为「可能泄露」 |
| 关键不变量 | ①密码与 TOTP 种子永不出现在日志/URL ②任何票据只能消费一次 ③令牌可即时吊销 ④审计不可静默修改 |

明确的取舍：**不假设内网可信**。调研中多起事故（借 WebVPN 源地址探测 CAS）正是「内网即可信」假设的产物。

## 3. 认证方法

### 3.1 角色与信任关系

```
用户浏览器 ──① 登录/Passkey──▶ IdP（本服务）──② 授权码──▶ RP（WebVPN/门户/业务系统）
                ▲                  │                              │
                └──③ 会话 Cookie ──┘        ④ 换取令牌 ◀─────────┘
```

- **IdP** 只做两件事：证明「你是谁」，以及「你这次用了什么强度的凭据」。
- **RP** 不再接收用户密码，也不再自行实现登录页——这是消灭「仿冒登录页」的结构性前提。

### 3.2 协议选型

| 方案 | 结论 | 理由 |
|---|---|---|
| OAuth 2.1 授权码 + PKCE(S256) | **主协议** | 令牌不经浏览器前台；PKCE 让「授权码被截获」也无法兑换；无需跨站 Cookie，天然适配第三方 Cookie 淘汰 |
| OIDC id_token（ES256） | 采用 | RP 可离线验签，IdP 的对称密钥不外泄给 RP；`acr`/`amr` 如实传递认证强度 |
| CAS v3 票据 | 兼容保留 | 存量应用改造周期长；但收紧为「service 必须预注册 + 票据 30s + 一次性」 |
| Implicit / Password 模式 | **不支持** | 令牌直接暴露给浏览器或让 RP 接触密码，无法吊销、无法分级 |
| SAML | 不实现 | 复杂度高、XML 签名规范化历史漏洞多；用 OIDC 覆盖同等场景 |

**为什么访问令牌不是 JWT**：自包含令牌一旦签发就无法收回。用户被盗后「一键下线」在 JWT 方案里等于无效。本项目用不透明随机串 + 库内哈希 + 实时会话校验，代价是每次多一次索引查询。

### 3.3 认证强度分级（AAL）

| 组合（amr） | AAL | 说明 |
|---|---|---|
| `pwd` | 1 | 仅单因子，只允许低敏感操作 |
| `passkey` | 2 | 抗钓鱼单因子，已达多因子等效强度 |
| `pwd + totp` | 2 | 经典双因子 |
| `pwd + passkey` / `passkey + totp` | 3 | 抗钓鱼 + 持有型双因子 |

敏感操作门槛（`policy.ACTION_REQUIRED_AAL`）：

| 操作 | 要求 | 原因 |
|---|---|---|
| 改密码 / 绑定新凭据 / 查看审计 / 一键下线 | AAL2 | 会话可能被临时借用 |
| **改绑手机/邮箱** | **AAL3** | 账号接管的头号入口，社工 + 语音克隆的最终目标 |
| 导出个人数据 / 管理端点 | AAL3 | 影响面最大 |

### 3.4 登录状态机

```
[匿名] --密码校验--> [半认证 pending] --第二因子--> [已登录 AAL2/3]
                          │                              │
                          └──5 分钟过期 / 换设备即失效────┘
```

**关键设计：密码通过后不直接建会话。** 半认证态存放在 AEAD 加密的 Cookie 里（`HttpOnly`、5 分钟、绑定设备指纹），不入 URL、不进日志。

理由：如果「密码正确」就立刻生成会话，那么任何能绕过第二因子的路径（比如 TOTP 接口的并发问题）都会直接变成「只有密码即可登录」。中间态让「凭证不足」在数据结构上就无法产生会话。

**登录失败处理**（`routers/auth.py:login_submit`）：

1. 三维限速预检（IP / 账号 / 设备指纹），超阈值直接 429 并记审计；
2. 用户不存在、账号停用、账号锁定、密码错误 —— 四种情况**返回完全相同的错误码、文案与计算成本**（都执行一次 dummy argon2）；
3. 失败同时累加「账号维度锁定计数」与「IP/设备维度限速计数」，避免单维绕过；
4. 登录成功清零计数，并对参数过期的哈希做透明升级。

### 3.5 会话与令牌三层

| 层 | 载体 | 生命周期 | 吊销粒度 |
|---|---|---|---|
| 会话 | `HttpOnly` Cookie `__Host-uaa_sid` | 绝对 12h / 空闲 30min | 单会话、全用户 |
| 访问令牌 | Bearer 不透明串 | 15min | 单令牌 / 按会话 / 按用户 |
| 刷新令牌 | 不透明串，一次性轮换 | 8h | 按族（复用检测即整族吊销） |

会话安全细节：

- 库内只存 `blake2b(sid)`，拖库不能冒用；
- 每次登录**重建 sid**（防会话固定）；
- 绑定 UA 哈希，UA 变化直接吊销（会话被复制到脚本/另一浏览器）；
- 绑定服务端计算的设备指纹（UA + Accept-Language + Sec-CH-UA），不信任前端上报；
- 并发会话上限 5，超出踢最旧并记安全事件；
- 访问令牌校验时**联查会话状态**，否则「强制下线」对已签发令牌无效。

### 3.6 敏感操作 step-up

不是重新登录（体验太差），而是在当前会话上临时提权：

1. 页面提示需要 AAL*n*；
2. 用户输入当前密码 + TOTP，或直接点 Passkey；
3. 成功后 `sessions.aal` 与 `auth_time` 更新，`sid` 不变（保持登录连续性）；
4. 提权有效期由 `auth_time` + `step_up_window` 控制。

> 实现中曾出现一个死锁：只启用 Passkey 的用户无法 step-up（step-up 只认密码+TOTP），于是永远达不到 AAL3，最终只能「关掉第二因子」才能改绑手机——**安全设计把人逼向更不安全的选择**。现已补齐 `/webauthn/step-up/*`。

### 3.7 身份信息变更（防账号接管）

改绑手机/邮箱是社工攻击的终点站，流程刻意做「慢」：

```
提交申请 → 冷却期 24h（期间向原手机 + 原邮箱双通道通知）→ 可随时撤销 → 到期后管理员复核生效
```

| 环节 | 防护对象 |
|---|---|
| 要求 AAL3 | 会话被劫持后无法直接改绑 |
| 24h 冷却 | 攻击者需要「持续控制账号一天」，大幅提高暴露概率 |
| 双通道通知旧联系方式 | 真正的持卡人有机会发现并撤销 |
| 变更值 AEAD 加密 + HMAC 指纹 | 待生效的新手机号不落明文 |
| 管理员复核 | 对抗「客服被骗」这类人因失效 |

### 3.8 Passkey 为什么是首选

调研里最刺眼的一幕：攻击者完整复制 WebVPN 登录页，用户输完密码「还能成功登录」。**只要让用户在页面里输入统一身份认证密码，这条路就永远堵不死。**

Passkey 从根上改变了这一点：

- 私钥不出认证器，IdP 侧没有可被拖走的共享秘密；
- 签名绑定 RP ID（域名），仿冒域名即使 1:1 复制页面，浏览器也不会用该凭据签名；
- 对用户是「按一下指纹」，比输密码更快 —— 安全与体验第一次不冲突。

实现上不依赖第三方库（`webauthn.py` 自研 CBOR/COSE 解析 + ES256/RS256 验签），并额外做了两件常被忽略的事：

1. **challenge 入库一次性消费**。部分平台（iCloud/Google 同步凭据）的 `signCount` 恒为 0，只靠计数器无法阻止断言重放；
2. **COSE `alg` 与 `kty` 交叉校验**，防止「声明 ES256 实际给 RSA 公钥」的算法混淆。

## 4. 数据库设计

### 4.1 表清单（19 张）

| 分组 | 表 | 关键点 |
|---|---|---|
| 主体 | `users` | `username_lower` 唯一防大小写重复注册；`pwd_pepper_kid` 支持 pepper 轮换 |
| 凭据 | `webauthn_credentials` / `totp_secrets` / `recovery_codes` | 公钥明文存储、TOTP 种子密文、恢复码只存哈希 |
| 会话 | `sessions` | 存 sid 哈希；`amr`/`aal`/`auth_time` 三元组决定能做什么 |
| 接入方 | `clients` | `redirect_uris` 为 JSON 数组，逐条精确匹配 |
| 票据 | `auth_codes` / `tickets` / `webauthn_challenges` | 全部「哈希主键 + `consumed_at` 原子消费」 |
| 流程上下文 | `used_ctx` | 授权信封的 `jti` 一次性消费，防 URL 重放换码（§8.1） |
| 令牌 | `access_tokens` / `refresh_tokens` | 刷新令牌带 `family_id`，支持复用检测整族吊销 |
| 密钥 | `key_registry` | 只登记元数据，密钥本体在 KMS/环境变量 |
| 风控 | `rate_limits` / `devices` / `security_events` | 限速键为哈希，避免明文账号堆积 |
| 流程 | `identity_change_requests` | 冷却期、复核人、生效时间 |
| 审计 | `audit_log` / `audit_anchors` | 哈希链 + 触发器禁止 UPDATE/DELETE；锚点把链头外送（§8.4） |

### 4.2 七个关键决策

1. **所有令牌类字段只存哈希。** 数据库泄露时，攻击者拿到的是不可重放的摘要。这是「假设数据库会泄露」的直接后果。
2. **一次性语义落在 SQL 里，不落在应用逻辑里。**
   ```sql
   UPDATE auth_codes SET consumed_at=? WHERE code_hash=? AND consumed_at IS NULL
   ```
   检查 `rowcount == 1` 才算成功。应用层「先查再改」在并发下必然出现双花。
3. **敏感值加密时绑定 AAD。** `AAD = "users:{id}:phone"`，把密文从 A 用户搬到 B 用户行上会直接认证失败。
4. **口令哈希前置 pepper。** `argon2id(HMAC-SHA256(pepper, NFKC(password)))`，pepper 在 KMS。DBA 拿到全库也无法离线爆破，且 pepper 可按 `pwd_pepper_kid` 平滑轮换。
5. **审计是哈希链。** `entry_hash = sha256(prev_hash || canonical_json(entry))`，改一条就要重算后续全部。附加手段是把每日链头外送到 WORM 存储（设计上支持，实现未内置）。
6. **限速键哈希化。** 限速表是高频写入表，不应该成为「谁在什么时候尝试登录过」的明文日志。
7. **所有时间戳为 UTC 秒级整数。** 避免时区与精度差异导致「票据看起来还有效」这类事故。

### 4.3 不变量（代码与测试共同保证）

| 不变量 | 验证方式 |
|---|---|
| 任一授权码/票据/挑战最多被消费一次 | `test_authorization_code_single_use` 等 |
| 任何令牌都随会话吊销立即失效 | `test_access_token_void_after_session_revoked` |
| 登录失败不泄露账号是否存在 | `test_unknown_user_indistinguishable_from_bad_password` |
| 审计不可改、不可删 | `test_audit_is_append_only_for_delete` |
| 密文不可跨记录搬移 | `test_aead_aad_binding` |
| 授权信封最多换出一次授权码 | `test_authorize_envelope_can_only_be_used_once` |
| 限速计数在并发下不丢 | `test_rate_limit_counts_without_lost_updates` |
| 审计尾部被裁剪可被发现（需锚点） | `test_audit_anchor_detects_truncation` |

## 5. 风险对照表

前一份 WebVPN 调研中列出的每一类问题，在本项目中的落点：

| # | 调研中的问题 | 本实现的对策 | 代码位置 | 回归测试 |
|---|---|---|---|---|
| 1 | 硬编码密钥 → 地址可构造、可枚举 | 密钥全外置、kid 多版本、轮换 + 吊销期；不存在「用加密当访问控制」的设计 | `crypto.py` `admin.py` | `test_jwt_unknown_kid_rejected` |
| 2 | 白名单含 IdP 自身域名 → 未登录借道探测 | 回调逐字符精确匹配；CAS service 必须命中已注册回调；禁止把 IdP 域加入任何白名单 | `policy.py` `oauth.py` | `test_cas_service_must_be_registered` |
| 3 | 仿冒登录页（反向代理钓鱼） | Passkey 绑 RP ID；CSP `frame-ancestors none`；登录页固定展示当前域名 | `webauthn.py` `app.py` `pages.py` | `test_passkey_rejects_wrong_origin` |
| 4 | 票据重放 | 一次性消费 + 短 TTL + 绑定 client/service + 重放触发全量下线 | `oauth.py` | `test_authorization_code_single_use` `test_cas_ticket_is_single_use` |
| 5 | 会话共享（一人登录多人用） | 会话绑 UA + 设备指纹；并发上限；活跃会话可见可踢 | `session.py` | `test_session_revoked_when_user_agent_changes` |
| 6 | 日志存着含 token 的完整 URL | 写入层强制脱敏（键名 + URL 参数 + Bearer 三重）；审计链防篡改 | `audit.py` | `test_audit_redacts_secrets` |
| 7 | 统一认证被爆破 | 三维限速 + 账号锁定 + 统一错误响应 + 恒时校验 | `ratelimit.py` `passwords.py` | `test_brute_force_triggers_rate_limit` |
| 8 | 弱口令 / 撞库 | 12 位起、弱口令库、禁含身份信息、禁生日；argon2id 64MiB | `passwords.py` | 策略单测 + `create_user` 强制 |
| 9 | CSRF / 点击劫持 | 双提交 Cookie + Origin 校验 + Referer 兜底；`X-Frame-Options: DENY` | `deps.py` `app.py` | `test_cross_origin_login_rejected` |
| 10 | 开放重定向 | 回调预注册 + 精确匹配 + 拒绝 fragment/userinfo；登录回跳用签名信封 | `policy.py` `deps.py` | `test_redirect_uri_prefix_trick_rejected` |
| 11 | 第三方 Cookie 淘汰导致 SSO 失效 | 授权码 + 顶层跳转，不依赖跨站 Cookie；支持 FedCM 演进 | `oauth.py` | `test_authorize_code_flow` |
| 12 | 身份恢复流程被社工/语音克隆攻破 | 改绑要求 AAL3 + 24h 冷却 + 双通道通知 + 人工复核 | `portal.py` `store.py` | `test_contact_change_requires_aal3` |
| 13 | 凭据收割（边界设备植入物） | 无敌意软件可读的共享秘密；Passkey 私钥不出认证器；密钥可轮换 | `webauthn.py` `crypto.py` | `test_passkey_register_then_login` |
| 14 | 审计缺失导致无法追溯 | 事件级审计 + 安全事件分级 + 链校验接口 | `audit.py` `admin.py` | `test_audit_chain_detects_tampering` |
| 15 | 内部人 / DBA 作恶 | pepper 外置、审计 append-only、管理员操作需 AAL3 且留痕 | `passwords.py` `admin.py` | `test_audit_is_append_only_for_delete` |

## 6. 部署与密钥管理

| 项 | 要求 |
|---|---|
| TLS | 必须；`Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` |
| Cookie | `__Host-` 前缀（强制 Secure + Path=/ + 无 Domain），防子域写入 |
| pepper / enc_key | 放 KMS 或 K8s Secret，**绝不进数据库、绝不进代码仓库**；轮换周期 90 天 |
| 签名密钥 | ES256；`kid` 多版本，轮换后旧钥保留验签至令牌自然过期；JWKS 供 RP 拉取 |
| 时钟 | 所有节点 NTP 同步；TOTP 窗口 ±1 已容忍 30s 漂移，超过即需排查 |
| 反向代理 | 仅当来自可信代理时才采信 `X-Forwarded-For`（`UAA_TRUST_PROXY=1`），否则 IP 限速可被伪造头绕过 |
| 数据清理 | `python -m uaa.maintenance --days 7`，建议 cron 每日 03:00 |
| 备份 | 备份加密；恢复演练需同时验证审计链完整性 |

## 7. 已知限制

诚实列出，便于后续迭代：

1. **单实例假设**：SQLite + 进程内密钥。多副本需换 PostgreSQL，并把限速计数迁到 Redis（接口已按「可替换存储」设计，但未抽象）。
2. **限速的分布形态**：计数已改为单条原子 SQL、落在共享库里，同一份库的多进程是全局生效的；
   但「每个副本各一份 SQLite」仍会按副本数放大限额，真正的多副本必须换 Redis/PG。
3. **审计链的边界**：能改库的攻击者可重算整条链。已提供 `audit anchor` 把链头写到库外
   （文件 + fsync，可挂合规锁桶），但它只覆盖「已锚定的历史」；
   锚点之后整段伪造仍可能，且锚点必须落在另一个权限边界内才有意义。
4. **attestation 策略**：只接受 `none`/`packed` 并做自校验，未校验证书链，因此无法断言「这是某厂商的正规设备」。
5. **SAML 不支持**：存量 SAML SP 需先转 OIDC 或加协议网关。
6. **无管理后台 UI**：管理操作是 API + CSRF 表单，缺少可视化运营界面。
7. **IP 变化未纳入风险评分**：仅在会话层记录，未做异地登录实时告警（移动网络误报率高，需按场景调参）。

## 8. 第二轮补充：把「残余风险」变成机制

上一轮把四条记为「已评估、暂不修复」。本轮全部落成代码，因为其中两条在真实攻防里
不是理论问题：重放只需要一次历史记录，时间差只需要一个能计时的脚本。

### 8.1 授权信封一次性（`used_ctx`）

登录流程要靠 URL 上的签名信封把「原始授权请求」带过登录页 —— 这段 URL 必然进
浏览器历史、Referer 与代理日志。信封因此必须是**一次性的**：

```
pack_ctx(payload)  →  {..., jti, _exp} + HMAC
_issue_code()      →  INSERT INTO used_ctx(jti) ON CONFLICT DO NOTHING
                     失败 → auth_envelope_replay 安全事件 + 400
```

两个实现细节值得记住：

1. **消费与开票分两个事务**。同一事务里抛错会把刚写的审计一起回滚，
   结果是「检测到攻击，但日志里什么都没有」。
2. **旧信封（无 jti）放行**。升级动作不能把正在登录的人卡死在半路。

### 8.2 等成本假校验

「账号不存在」必须付出与「口令错误」相同的计算量。做法不是「近似」而是「同路径」：

```
真实：verify_secret(stored_phc,   HMAC(pepper, password))
假  ：verify_secret(dummy_phc,    HMAC(pepper, password))
```

`dummy_phc` 在进程启动时预热（`create_app` 里调一次），否则第一个失败登录会因为
「生成假哈希」多付一次成本，反而形成新的时间差。实测 77ms vs 76ms。

### 8.3 原子限速

```
UPDATE rate_limits SET count = count + ? WHERE rl_key = ? RETURNING count
```

「读-加-写」在并发下必然丢计数 —— 浏览器一个登录页就会并发发出多个请求，
真实阈值被放大十几倍。窗口滚动做成带条件的单条语句（`WHERE window_start <= now - window`），
重复执行无副作用。

### 8.4 链头外锚（`audit_anchors` + 库外文件）

```
seq, entry_hash = head(conn)
anchor_hash = sha256(prev_anchor | seq | entry_hash | ts)
→ 追加写库外文件 + fsync → 再写库内对照行
```

顺序是「先文件后库」：外部文件才是权威证据，库内那条只用于日常查询。
`python -m uaa.maintenance verify --out <file>` 三方对照，
能发现「删尾部 + 重算」（链自校验永远通过，锚点对照必然失败）。
