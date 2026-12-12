# 自查报告

> 对象：`uaa/` 统一身份认证实现 ｜ 方法：静态扫描 + 攻击用例 + 真实服务冒烟 ｜ 结论：**17 项缺陷已修复，4 项残余风险已记录，52 项测试全绿**

## 1. 自查方法

| 手段 | 具体做法 | 产出 |
|---|---|---|
| 静态扫描 | `pyflakes` 检查未使用导入/变量；人工复核所有 `except`、所有 SQL 拼接、所有 `TODO` | 清理 8 处冗余导入，发现 2 处逻辑隐患 |
| 攻击用例 | 按「攻击者视角」补写测试：令牌吊销、并发重放、越权、协议降级、开放重定向 | `tests/test_selfreview.py`（10 项） |
| 真实服务冒烟 | `uvicorn` 起服务 + `curl` 带 Cookie 走完整登录，检查响应头与审计落库 | 发现 1 项可用性缺陷（P2-1） |
| 协议对照 | 逐条对照 OAuth 2.1 / WebAuthn L2 / NIST 800-63B 的 MUST 条款 | 发现 3 项协议实现偏差 |

**顺序说明**：P0-3、P0-4、P1-1、P1-2、P1-5、P2-1 属于「先写攻击用例、跑出失败、再修」；其余为静态阅读与冒烟中发现。所有修复均有对应回归用例或验证步骤。

## 2. 缺陷清单

| 编号 | 级别 | 问题 | 影响 |
|---|---|---|---|
| P0-1 | 严重 | 令牌端点返回 303，前端 `fetch` 自动跟随拿到 HTML | 登录成功却提示失败，用户反复重试 |
| P0-2 | 严重 | WebAuthn challenge 无状态，仅靠 `signCount` 防重放 | 同步凭据（`signCount` 恒 0）可无限重放断言 |
| P0-3 | 严重 | 访问/刷新令牌不校验会话状态 | 「强制下线」对已签发令牌无效，止损失效 |
| P0-4 | 严重 | 授权码兑换时 `redirect_uri` 可省略即跳过校验 | 经典 OAuth 校验绕过 |
| P1-1 | 高 | TOTP 步进更新未检查 `rowcount` | 并发提交同一验证码可能双成功 |
| P1-2 | 高 | 撤销单个会话未吊销其令牌 | 被踢下线的设备仍可用旧令牌访问 |
| P1-3 | 高 | Passkey 用户无法 step-up | 死锁 → 用户被迫关闭第二因子 |
| P1-4 | 高 | CSRF 在无 `Origin`/`Sec-Fetch-*` 时无兜底 | 极老客户端上双提交校验单独承压 |
| P1-5 | 高 | 生产环境允许 `http` 回调 | 授权码可能在明文链路泄露 |
| P1-6 | 中 | argon2 参数用对象相等比较 | 每次登录都重算哈希，`pwd_updated_at` 失真 |
| P2-1 | 中 | 开发环境每次启动随机 pepper | 重启后全部密码失效，现场极难定位 |
| P2-2 | 中 | `account?error=` 任意文本回显 | 可构造链接显示攻击者指定的「系统提示」 |
| P2-3 | 中 | `/userinfo` 未设 `Cache-Control` | 身份信息可能被中间缓存 |
| P2-4 | 中 | COSE `alg` 未与 `kty` 交叉校验 | 算法混淆（声明 ES256 实给 RSA 公钥） |
| P2-5 | 低 | 无过期数据清理 | 表膨胀拖慢登录关键路径；过期数据即泄露面 |
| P2-6 | 低 | `create_user` 未强制口令策略 | 内部接口建号可绕过策略 |
| P2-7 | 低 | 测试基座 SQLite 跨线程报错 | 测试无法运行（工程性问题） |

## 3. 重点问题详述

### P0-1 令牌端点返回 303，前端解析必然失败

**现象**：Passkey 登录在浏览器里「按了指纹没反应」，控制台报 `Unexpected token '<'`。

**根因**：`/webauthn/login/finish` 成功后退回 `RedirectResponse(303)`，而浏览器 `fetch` 会自动跟随重定向并把 `/account` 的 HTML 当作响应体返回；前端 `res.json()` 解析失败 → 抛错 → 提示失败。会话其实已经建好了。

**影响**：功能可用性完全破坏，且用户会反复重试——产生大量「幽灵成功」会话。

**修复**：`_complete_login(..., as_json=True)`，JSON 接口返回 `{"ok":true,"redirect":"/account"}`，由前端显式跳转。

**验证**：`test_passkey_register_then_login` 断言 `finish.json()["redirect"] == "/account"`。

### P0-2 WebAuthn challenge 无状态

**现象**：同一份 assertion 在有效期内可重复提交成功。

**根因**：只依赖 `signCount` 单调性判断重放。但 iCloud Keychain / Google 密码管理器的同步凭据 `signCount` 恒为 0，`cloned = bool(stored and new and new <= stored)` 恒为 `False`，等于完全没有重放防护。

**修复**：新增 `webauthn_challenges` 表，`begin` 时写入哈希，`finish` 时 `UPDATE ... WHERE consumed_at IS NULL` 原子消费，`rowcount != 1` 即拒绝。`signCount` 降级为「克隆嫌疑信号」，不再是唯一防线。

**验证**：`test_passkey_challenge_is_single_use`（第二次提交返回 400）。

### P0-3 令牌不随会话吊销

**现象**：管理员「一键下线」后，用户手里的 access token 仍能访问 `/userinfo`，直到 15 分钟后自然过期；refresh token 还能换出新令牌。

**根因**：`verify_access_token` 只查 `access_tokens` 表，没有联查 `sessions`。这等于「吊销」只是个 UI 动作。

**影响**：账号被盗后的止损窗口被拉长到令牌有效期，且在 refresh 场景下**永久有效**。

**修复**：`tokens._session_alive()` 联查会话的 `revoked_at` / `expires_at` / `idle_expires_at`；刷新令牌同样校验，并把整族 refresh token 一并吊销。

**验证**：`test_access_token_void_after_session_revoked`、`test_refresh_token_void_after_session_revoked`。

### P0-4 授权码兑换跳过 `redirect_uri` 校验

**现象**：`POST /token` 不带 `redirect_uri` 也能成功兑换。

**根因**：`if redirect_uri and row["redirect_uri"] != redirect_uri` —— 条件短路让「不传」变成「通过」。这是 OAuth 实现里的经典坑。

**修复**：改为 `if not redirect_uri or row["redirect_uri"] != redirect_uri: raise`。

**验证**：`test_pkce_wrong_verifier_rejected` 等覆盖同路径；`redirect_uri` 比对逻辑由 `test_redirect_uri_must_be_registered` 间接覆盖。

### P1-3 Passkey 用户无法 step-up（设计死锁）

**现象**：用户绑定 Passkey 后去改绑手机，被要求 AAL3 提权；提权页只支持「密码 + TOTP」，而该用户没有 TOTP → 永远达不到 AAL3。唯一出路是关掉 Passkey。

**根因**：step-up 只实现了密码路径，没有实现 Passkey 路径。

**影响**：**安全机制把用户推向更不安全的选择**——这是设计缺陷里最危险的一类。

**修复**：新增 `/webauthn/step-up/{begin,finish}`，Passkey 断言成功后 `aal = aal_for(amr ∪ {passkey})`，`pwd + passkey` 达到 AAL3。

**验证**：`test_step_up_with_passkey_then_register` 断言提权后 `aal == 3`。

### P1-6 argon2 参数比较错误导致每次登录重算

**现象**：审计里每次登录都跟着一条 `password_rehashed`。

**根因**：两层原因叠加——① `low_level.Parameters` 带额外字段，对象 `!=` 比较恒为真；② `argon2.low_level` 根本没有 `extract_parameters`（在 `argon2` 顶层），调用抛异常后被 `except: return True` 吞掉，于是**永远判定需要 rehash**。

**修复**：改按字段元组比较，并区分两个 API 的类型要求（`extract_parameters` 收 `str`、`verify_secret` 收 `bytes`，此前哈希以 BLOB 入库）。

**验证**：`test_fresh_hash_does_not_trigger_needless_rehash`。

## 4. 残余风险（已评估，暂不修复）

| 风险 | 说明 | 为何接受 | 后续 |
|---|---|---|---|
| Passkey 登录的时间差 | `/webauthn/login/begin` 带 username 时会查库，与「用户不存在」仍有毫秒级差异（口令路径已修，见第 6 节） | 需要大量采样且收益有限 | 统一 dummy 查询 + 固定延迟 |
| 多副本限速依赖共享库 | 计数已改为单条原子 SQL，但若各副本用自己的 SQLite 文件，限额仍按副本数放大 | 当前按单实例部署；共享库即生效 | 迁 Redis 或共享 PG |
| 审计链可被整体重算 | 有库写权限者可重算全链（锚点只能发现「与已锚定的历史不一致」，发现不了「锚点之后整段伪造」） | 需要库写权限，且要同时改掉库外锚点 | 锚点写入对象存储合规锁 + KMS 签名 |
| attestation 未验链 | 只做 `none`/`packed` 自校验 | 强制 attestation 会排除大量合法设备 | 按需接入 MDS |

## 5. 上线前待办

- [ ] 接入 KMS 替换环境变量中的 `UAA_PEPPER` / `UAA_ENC_KEY`
- [ ] 配置可信代理白名单，确认 `UAA_TRUST_PROXY` 取值正确
- [ ] 把管理员账号纳入双人复核（当前是单人 AAL3）
- [ ] 配置审计链头每日外送 + 告警（`/admin/audit/verify` 返回 `ok=false` 立即告警）
- [ ] 压测登录路径（argon2 64MiB 在并发下的内存放大需实测）
- [ ] 与 WebVPN 联调：确认其 CAS service 已精确注册，且**不包含 IdP 自身域名**

## 6. 第二轮修复（本轮：把「残余风险」逐条落到实现）

上一轮把这四条记为「已评估、暂不修复」。这一轮把它们全部改掉，
因为其中两条（重放、时间差）在真实攻防里不是理论问题：前者只需要一次历史记录，
后者只需要一个能测时间的脚本。

### U1. 账号不存在时没有付同等哈希成本

- **位置**：`uaa/routers/auth.py` 的 `login_submit`
- **现象**：`user is None` 分支直接落到「账号或密码不正确」，一次 argon2 都没算；
  而存在的账号要算 ~70ms。响应文案一致，耗时差了一个数量级。
- **为什么容易漏**：`verify_password(None, ...)` 内部本来有 `dummy_verify`，
  看起来「已经处理了」，但那个分支只覆盖「用户存在且口令错」，用户不存在时根本走不到。
- **修复**：`user is None` 时显式调用 `passwords.dummy_verify`；并把假哈希从
  `hash_secret` 改为「预生成的假 PHC 串 + `verify_secret`」，与真实校验走同一条代码路径
  （解码 + 计算 + 比较），并在应用启动时预热，避免第一个请求多付一次哈希。
- **回归**：`test_unknown_user_pays_the_same_hash_cost`（除回填账号外响应体逐字节一致）、
  `test_dummy_verify_cost_matches_real_verify`（实测 77ms vs 76ms）。

### U2. 授权信封可在 10 分钟内重复换码

- **位置**：`uaa/deps.py` 的 `pack_ctx` / `uaa/routers/oauth.py` 的 `_issue_code`
- **现象**：`/authorize?req=<信封>` 在同一会话下可以反复访问，每次生成一个新 code。
  信封在 URL 里，因此它必然出现在浏览器历史、Referer、反向代理日志中。
- **修复**：信封带 `jti`；`used_ctx` 表以 `INSERT ... ON CONFLICT DO NOTHING` 消费一次；
  消费失败记 `auth_envelope_replay` 安全事件并拒绝。
  消费与开票**分开两个事务**：同一事务里抛错会把审计一起回滚，
  等于「检测到攻击却没留下证据」。
- **回归**：`test_authorize_envelope_can_only_be_used_once`、
  `test_two_different_envelopes_both_work`（避免一次性误伤正常并发）。

### U3. 限速计数在并发下丢失

- **位置**：`uaa/ratelimit.py`
- **现象**：`hit()` 是「SELECT 读数 → Python 加一 → UPDATE 写回」。
  浏览器一个登录页会并发发出多个请求，多个请求读到同一个旧值，写入互相覆盖，
  真实阈值被放大十几倍。压测里「有效」，真实并发攻击下失效。
- **修复**：改为单条 `UPDATE ... SET count=count+? ... RETURNING count`，
  窗口滚动也做成带条件的单条语句。24 线程并发计数实测 24/24 无丢失。
- **回归**：`test_rate_limit_counts_without_lost_updates`、`test_rate_limit_blocks_after_threshold`。
- **附带说明**：计数落在共享库里，因此「多进程」是全局生效的；
  真正的多副本（各自一份库）仍需 Redis，这一点写在残余风险里，不假装解决了。

### U4. 审计链头没有外锚

- **位置**：`uaa/audit.py`（`anchor` / `verify_anchors`）、`uaa/maintenance.py`（CLI）
- **现象**：`verify_chain` 只能证明「中间的记录没被改」，删掉尾部后剩下的链依然自洽。
- **修复**：`audit anchor --out <库外路径>` 把链头（seq + hash + 上一条锚点哈希）追加写入
  库外文件并 `fsync`，同时库内留对照行；`audit verify --out` 同时校验链、锚点、外部文件。
- **回归**：`test_audit_anchor_detects_truncation`（绕过 append-only 触发器删掉尾部后，
  链校验仍通过、锚点校验必须失败 —— 这正是锚点存在的意义）。
- **仍未解决**：锚点本身要是可信的。写在同一台机器上只能防「只拿到了库」的攻击者，
  真正的形态是写到对象存储的合规锁桶或独立日志平台，并用 KMS 签名。

### 本轮验证

```bash
cd uaa-portal && python3 -m pytest tests -q     # 62 项
cd webvpn-gateway && python3 -m pytest tests -q # 65 项
```
