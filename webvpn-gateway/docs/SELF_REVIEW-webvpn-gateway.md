# 自查记录：这一轮修了什么、还剩什么

范围：WebVPN 网关（新增）+ 统一身份认证的 CAS 集成（加固）。
方法：先写攻击面用例，再起真实服务跑端到端，把「跑起来才发现」的问题逐条修掉。

共发现 **14 个缺陷**，其中 **6 个属于「防护失效或数据越界」级别**，
**5 个属于「功能静默失败」级别**（最难排查的一类：两侧日志都正常，只有用户侧不对劲）。

第二轮（本轮）针对上一轮记录的 9 条「剩余问题」逐条处置：6 条已修、
2 条改为「受限但安全的形态」、1 条明确不修并给出理由。详见第四节。

---

## 一、严重级（会导致安全属性失效或数据越界）

### S1. HTTP 客户端共享 cookie jar → 跨用户 Cookie 串号

- **位置**：`webvpn/app.py` 的 `httpx.AsyncClient`
- **现象**：上游下发一次 `Set-Cookie`，后续**任何用户、任何站点**的请求都会自动带上它。
- **成因**：httpx 的 Client 默认维护进程级 cookie jar，并在 `build_request` 时 merge 进请求头。
  这个 jar 跨越了两个安全边界：用户边界与站点边界。
- **修复**：换成丢弃型 `_NoCookieJar`（`extract_cookies` 空实现），并绕开会自动 merge 的
  `build_request`，改为直接构造 `httpx.Request`。
- **回归**：`tests/test_flow.py::test_cookie_jar_is_per_site`

> 这是本轮最值得记的一条：它不是「写错了」，而是**用了库的默认行为**。
> 默认行为在单用户场景下完全正确，在多租户网关里就是事故。

### S2. 站点子域读不到 apex 会话 Cookie → 鉴权死循环

- **位置**：`webvpn/app.py` 的 `handle_site`
- **现象**：进入站点后立刻被踢回登录，无限循环。
- **成因**：`__Host-vpn_sid` 是 host-only 的，浏览器不会把它发给 `s_x.vpn...`。
  最初站点子域仍按 `vpn_sid` 找会话，于是永远「未登录」。
- **修复**：站点子域完全由站点会话驱动：
  `站点 Cookie → site_sessions.session_id → sessions`。网关会话失效时级联清掉站点 Cookie。
- **回归**：`tests/test_flow.py::test_site_requires_its_own_session`

> 这条说明「一个安全设计（host-only Cookie）」会派生出「必须配套的会话模型」。
> 只做前者不做后者，功能直接不可用。

### S3. 认证强度不降级（IdP 侧）

- **位置**：`uaa/routers/oauth.py` 的 `cas_login`
- **现象**：要求 AAL2 的接入方，会拿到 AAL1 的票据。`aal_min` 字段形同装饰。
- **修复**：签发前比对 `sess.aal < svc.aal_min` → 跳 IdP 的 step-up（带 `need`），
  提权后仍不足则 **403 并给出可行动提示**（不能只做前半段，否则形成 renew 死循环）。
  校验阶段再比对一次（防「发票据后策略被调高」）。
- **回归**：`tests/test_oauth.py::test_cas_never_downgrades_aal`

### S4. service 路径归一化绕过（IdP 侧）

- **位置**：`uaa/cas.py` 的 `normalize_service`
- **现象**：`https://vpn.example.edu.cn/_cas/callback/../x` 可以注册成功。
- **后果**：不同组件（nginx / Python / 浏览器）对 `..`、`//`、`%00` 的归一化结果不同，
  于是「注册的是 A、实际访问的是 B」成立 —— 这是开放重定向与鉴权绕过共同的根。
- **修复**：结构校验直接拒绝（`.`/`..` 段、空段、控制字符、编码斜杠、userinfo、fragment），
  而不是先归一化再比较。正常接入方的回跳地址不会长这样，攻击者的一定会。
- **回归**：`tests/test_oauth.py::test_cas_rejects_idp_own_domain` + `casadmin` 手工验证

### S5. 自域白名单（调研事故的直接成因，两侧加固）

- **IdP 侧**：`cas_services` 独立建表，写入与校验两侧都做「指向 IdP 自身（含子域）即拒」。
- **网关侧**：站点指向 IdP 或网关自身时，出口校验按「自指环」拒绝，并记 `egress_blocked`。
- **为什么必须两侧**：只在一侧做，另一侧的一次误配就能让防护失效。

### S6. 客户端来源头伪造

- **位置**：`webvpn/proxy.py` 的 `SPOOFABLE`
- **现象**：客户端自带的 `X-Forwarded-For` / `Forwarded` / `X-Real-IP` 会被原样转发。
- **后果**：上游若信任这些头，攻击者可把来源伪造成任意 IP，绕过基于 IP 的限制，
  并把溯源指向别人。
- **修复**：一律剥离，不代填。
- **回归**：`tests/test_flow.py::test_client_xff_is_stripped`

---

## 二、功能静默失败级（两侧日志正常，只有用户侧不对劲）

### F1. 登录表单字段 `ctx` 与后端读取的 `req` 不一致（IdP 侧）

- **现象**：密码正确、页面正常跳转，但接入方**永远收不到票据**，用户被扔到 `/account`。
- **为什么难查**：IdP 日志显示「登录成功」，网关日志显示「未收到回调」，中间什么都没报错。
- **修复**：`form.get("req") or form.get("ctx") or query.get("req")`。
- **回归**：`tests/test_oauth.py::test_login_preserves_cas_context`

### F2. CAS 登录后一律跳 `/authorize`（IdP 侧）

- **现象**：CAS 接入方登录后被送进 OAuth 授权端点，报「缺少参数」。
- **修复**：按 ctx 类型分流（`cas_service` → 回 `/cas/login`；`client_id` → 回 `/authorize`）。

### F3. path 模式下 `__gw/sso` 被当上游路径（网关侧）

- **现象**：用户被代理到上游的 `/__gw/sso`，看到上游的 404。
- **修复**：控制面路由必须在代理分支**之前**匹配（`/s/<slug>/__gw/sso`）。
- **回归**：`tests/test_flow.py`（子域模式）+ 联调实测（path 模式）

### F4. path 模式落地页默认为 `/`（网关侧）

- **现象**：过了 SSO 却被送回门户，看起来像登录没生效。
- **修复**：落地默认值随模式变化（`/` vs `/s/<slug>/`）。

### F5. `next` 在 CAS 回跳中丢失（网关侧）

- **成因**：CAS 只回传 `ticket`，而 `service` 必须与注册值逐字符一致，不能把 `next` 拼进去。
  常见"解决办法"是把 service 改成前缀匹配 —— 那等于打开一个开放重定向。
- **修复**：用 10 分钟、HttpOnly、`SameSite=Lax` 的临时 Cookie 承载落点，回跳后即删。

---

## 三、加固级

| # | 项 | 处置 |
|---|---|---|
| H1 | 审计只记形状不记内容 | `audit.path_shape()`：ID 段折叠为 `{id}`，query 只留参数名；回归用例断言 `token=SECRET` 不进日志 |
| H2 | 审计哈希链 | append-only + 链校验；`cli audit verify` 可定位断点；同时明确它防不住「有写权限者重算」 |
| H3 | Cookie 罐 AEAD + AAD | AAD 绑定 `会话+站点+Cookie名`，密文挪行即认证失败 |
| H4 | 一次性票据落在 SQL | `UPDATE ... WHERE consumed_at IS NULL` + 检查 `rowcount==1` |
| H5 | 响应头覆盖 | 剥离上游 CSP/XFO/HSTS/Alt-Svc，注入 `frame-ancestors`、`nosniff`、`no-referrer` |
| H6 | `base` 与 `integrity` | 移除 `base`（改写后语义错乱）；移除 `integrity` 并计数（SRI 必然失败） |
| H7 | 页面内指向 IdP 的链接 | 不改写（会破坏真实 SLO 跳转），但记入审计 `external_auth_links` —— 这是钓鱼页的典型特征 |

---

## 四、剩余问题处置（本轮全部动手，不留「以后再说」）

上一轮这九条记为「未修」。本轮按「能不能在不破坏安全属性前提下修」逐条处置，
结果分三类：**已修**、**换成更安全但功能受限的形态**、**明确不修并写清理由**。

| # | 问题 | 本轮处置 | 证据 |
|---|---|---|---|
| R1 | 不支持 WebSocket | **已修**：新增可控 WS 通路（握手鉴权与 HTTP 同一套判断、连接级审计、消息量与时长上限） | `tests/test_ws.py` 5 项 |
| R2 | JS 拼绝对地址无法改写 | **不修**（结论不变）：任何「改写 JS」的方案都是图灵完备语言里的字符串替换，必然漏。改为在联调清单里显式列为已知限制，并要求上游改相对路径 | `docs/INTEROP.md` |
| R3 | 单实例限速 | **部分修**：计数改为单条原子 SQL 落库，同库多进程全局生效；多副本各库仍需 Redis | `test_session_rate_limit_returns_429` |
| R4 | 审计链头未外锚 | **已修**：`cli audit anchor --out` 把链头追加写入库外文件并 fsync，`audit verify` 交叉核对 | `cli` 实跑 + 设计文档 |
| R5 | 网关单点 | **不修**（架构问题）：被攻陷即全量会话与 Cookie 罐泄露。处置是运维侧的：最小权限、密钥进 KMS、出网限制、审计外送 | `DESIGN` 残余风险 |
| R6 | 上游失去「谁在访问」 | **已修**：可配置的签名身份头（`x-webvpn-user/-aal/-site/-ts/-sig`），上游用同一 HMAC 密钥离线校验；客户端自带的同名头一律剥离 | `test_gateway_signs_identity_when_key_configured`、`test_client_identity_headers_are_stripped` |
| R7 | 上游重定向到外部域原样放行 | **改为留痕不代管**：不套网关前缀（否则等于通用代理），但回注 `x-webvpn-external-redirect` 并记 `external_redirect` 审计（只记主机名） | `test_external_redirect_is_not_proxied_but_logged` |
| R8 | 大文件走内存 | **已修**：非 HTML/CSS 响应改为流式转发，内存与文件大小无关；已知 `content-length` 超限时在响应头之前就 502，避免用户拿到损坏文件 | `test_binary_response_is_streamed`、`test_oversized_response_is_refused_before_body` |
| R9 | slug 无生命周期 | **已修**：`retired_slugs` 表，停用即永久退役，复用请求直接拒绝 | `test_retired_slug_cannot_be_reused` |

## 五、第二轮修复详述

### W1. WebSocket：最容易「绕过 HTTP 校验」的入口

- **为什么不能只返回 501**：501 是诚实的，但它让「实时类应用」整体不可用；
  而现场常见的应对是「再开一个老式端口转发」，等于把网关白建了。
- **设计取舍**（每条都对应一种失效）：
  - 握手鉴权复用 HTTP 的全部判断：站点存在、站点会话、AAL、路径范围、限速；
  - 上游连接目标是**已校验的 IP**，域名只用于 Host 与 `server_hostname`（证书仍按域名验）；
  - 只做连接级审计（open / close / 字节数 / 时长 / 断开原因），不做消息级改写；
  - 单消息上限 = `max_body_bytes`，单连接上行总量上限，连接时长上限 1 小时；
  - 关闭时不转发压缩（`compression=None`）：压缩会引入 CRIME 类侧信道，
    而上游几乎没有必须依赖它的场景。
- **回归**：`tests/test_ws.py`（回声、未登录被拒、AAL 不足被拒、审计成对出现）。
- **仍然不做**：控制面（登录/门户）不提供 WS；不支持二进制内容识别；
  不支持 permessage-deflate。

### W2. 身份头：把「源 IP 信任」换成「签名身份」

- **问题**：网关是反向代理，上游看到的源 IP 永远相同。上游若按「源 IP 在白名单内」
  放行，等于任何登录用户都能访问全部内容 —— 这是把 WebVPN 用成「内网通行证」的根源。
- **做法**：`VPN_IDENTITY_KEY` 配置后，每个请求注入
  `x-webvpn-user / -user-id / -aal / -site / -ts / -sig`，
  `sig = HMAC(key, "user|user_id|aal|slug|ts")`。上游持有同一密钥即可离线校验，
  不需要回调网关（避免把网关变成每次请求都要问的单点）。
- **必须同时做的一半**：客户端带来的 `x-webvpn-*` 一律剥离。
  只注入不剥离，等于把「网关注入身份」变成「客户端自己声明身份」。
- **回归**：两条用例分别验证「注入正确」与「伪造被剥离」。

### W3. 流式转发与「超限就截断」的两难

- **现象**：原实现读满 `max_response_bytes` 再返回。一个 2GB 的镜像下载会把网关内存打爆，
  而大文件下载正是 WebVPN 最常见的用途之一。
- **做法**：非 HTML/CSS 一律流式；`content-length` 已知且超限 → 响应头之前 502；
  长度未知 → 边转发边计数，超限截断并记 `response_truncated` 审计。
- **为什么不一律截断**：静默截断会产生一个「看起来下载成功」的损坏文件，
  用户和运维都不知道发生了什么。能用 502 说清楚的场景就不要用截断。

### W4. 出口限速与「并发下限额被放大」

- **现象**：限速若写成「读-加-写」，浏览器一个页面并发十几个请求就能把阈值放大十几倍。
- **做法**：单条 `UPDATE ... RETURNING` 原子累加；按会话与来源两维独立计数；
  登录发起单独一维（防止把 IdP 当反射放大器）。
- **回归**：`test_session_rate_limit_returns_429`；UAA 侧另有 24 线程并发计数用例。

### W5. slug 退役

- **问题**：站点停用后 slug 会被回收。旧链接（收藏夹、聊天记录、打印的流程文档）
  会指向一个**新目标**：地址没变，内容变了。对攻击者这是一条不需要钓鱼的可信入口。
- **做法**：`retired_slugs` 永久保留，`site add --slug` 命中即拒。

### W6. 并发隔离的加强验证

- **上一轮只测到「单请求不串号」**，而串号往往发生在连接池复用 + 并发交错时。
- **本轮补测**：两个独立站点会话交替 + 并发打同一上游，上游把收到的 Cookie 回显，
  任一方向串号都会被抓到（`test_two_site_sessions_do_not_share_cookies`）。

### W7. 审计外锚

- `webvpn.cli audit anchor --out /var/log/webvpn/anchor.log`：链头 + 上一条锚点哈希，
  追加写入并 `fsync`；`audit verify` 同时校验链、锚点行、外部文件。
- **边界**：锚点写在同一台机器上，只能防「只拿到了数据库」的攻击者。

## 六、验证方式

```bash
# 网关：65 项
cd webvpn-gateway && python3 -m pytest tests -q

# 认证：62 项
cd uaa-portal && python3 -m pytest tests -q

# 端到端（真实起三个服务）
python3 scripts/interop_live.py --vpn http://localhost:8102
# 21 项：20 通过，1 警告（页面内指向 IdP 的链接 —— 这是预期行为，已记审计）
# 本轮实测（三进程真跑）：IdP 127.0.0.2:8101 / 网关 127.0.0.1:8102(path) / 上游 172.17.0.1:9101
#   → 20 通过 + 1 预期警告；身份头、流式、限速均在此链路上生效
```

测试刻意不用 mock 传输层。网关最关键的安全属性是「校验的 IP 就是连接的 IP」，
mock 掉它，这条属性就永远测不到。

## 七、下一步建议

1. **把联调清单做成 CI 门禁**：`scripts/interop_live.py` 起三进程跑一遍，
   比人工核对可靠；本轮已把它跑通，缺的只是流水线里的一个 job。
2. **站点级细粒度授权**：当前是「登录了就能进所有站点」。应接入 IdP 的属性/组，
   做成「哪个学院/部门能访问哪些站点」，并把判断放在 `enter_site` 与 `do_proxy` 两处
   （只在入口判断，深链接会绕过）。
3. **多副本形态**：限速外置（Redis）、会话表迁 PG、Cookie 罐加密密钥走 KMS。
   注意多副本会让「服务端 Cookie 罐」的读写变成跨节点问题，需要统一存储。
4. **WS 的消息级治理**：先定审计粒度（谁在什么时间往哪个应用发了多少字节），
   再谈消息内容检查 —— 现在只做到了连接级。
5. **上游应用改造指引**：把「信任签名身份头而不是源 IP」写成对接文档发给各业务系统，
   否则 R6 的修复只在网关侧生效，应用侧仍然在用 IP 判断。
