# 线上部署说明（deploy/）

一套代码，一个公开端口。目的是让「统一认证 + WebVPN 网关」这对系统在**真实网络条件**下被验证，
而不是只在 pytest 里。

```
                    ┌──────────────────────────────────────────┐
  浏览器 ──HTTPS──▶ │  uvicorn  0.0.0.0:$PORT                  │
                    │                                          │
                    │  /idp/*      → 统一认证（UAA）            │
                    │  /<slug>/*  → WebVPN 网关（路径模式）      │
                    │  /__cas/*    → 网关的 CAS 登录与回调       │
                    │  /git/*      → 代码托管（Gitea :3001）     │
                    │  /*          → 网关门户                   │
                    └───────────────┬──────────────────────────┘
                                    │ 反向代理（真实 HTTP 请求）
                                    ▼
                     内网系统 A :9101   内网系统 B :9102    Gitea :3001
                     （同一个演示应用，两个端口 → 两套独立 Cookie 罐）   （只监听回环）
```

## 为什么把两者放进同一个进程

线上只给了一个对外入口。但**它们仍然是两个通过 HTTP 通信的系统**：
网关调用 IdP 的 `/cas/login`、IdP 回调网关的 `/__cas/callback`、网关再服务端调用
`/cas/serviceValidate`。没有为了省事让网关直接调 UAA 的函数 —— 那样联调就失去意义了。

同域带来的好处是那些「只在同域才暴露」的问题能被如实测到：`__Host-` 前缀、Cookie 的
host-only 约束、同域下的路径隔离。

代价是自域判定必须升级：`uaa/cas.py` 的 `is_self_service` 从「同一个域名」改为
「同一域名上的统一认证**路径空间**」（`Settings.self_path`）。

## 路径前缀是怎么加上去的

UAA 内部有 41 处「以 / 开头」的地址。`deploy/prefix.py` 在**出口**统一重写，而不是逐处改源码：

| 类型 | 处理 |
|---|---|
| 响应头 `Location` | 只改写相对路径（`/account` → `/idp/account`）。**绝对地址一律不动** |
| `text/html` 响应体 | 改写 `href` / `action` / `src` / `formaction` 的绝对路径 |
| JavaScript | 改写 `api("/...")`（app.js 里唯一的请求入口） |

两条规则各自对应一次真实事故：

1. **绝对地址不能动**。CAS 回调是 `https://<同一个域名>/__cas/callback`，它和 IdP 完全同源，
   但它属于网关。按「同源」判断就会把它改成 `/idp/__cas/callback` → 浏览器 404，
   表现为「登录成功后白屏」，两侧日志都正常。
2. **不能设 `root_path`**。设成 `/idp` 后 Starlette 的 Mount 会再拼一段（`/idp/static`），
   而 StaticFiles 用「path 减 root_path」定位文件，于是去读 `static/static/app.css` ——
   所有 CSS/JS 404，页面变成无样式纯文本，但登录功能一切正常。

`prefix.self_check()` 在启动时扫描真实产物：改写规则一旦不再命中任何东西就直接拒绝启动，
避免「部署成功、但某个按钮点了没反应」这类静默失效。

### 第三类事故：转发给上游的请求头

站点入口从 `/s/<slug>/` 改成 `/<slug>/` 之后仍然「一直在跳登录页」，最后定位到
**网关把入口注入的头原样转给了上游**：

```
客户端 → 边缘：x-ags-internal-port: 3000   （边缘的路由指令，指定回源端口）
网关   → 上游：x-ags-internal-port: 3000   （原样转发）
边缘   看到该头 → 把这次「上游请求」又投回 3000（也就是网关自己）
网关   收到 / 没有会话 → 303 到 /idp/cas/login → 上游视角就是一个 303
浏览器 跟着 303 回登录页 → 登录成功 → 又回站点 → 又一次 303 ……
```

本地直连不带这些头，一切正常 —— 又一个「只在该环境复现」。修法是在
`proxy.INFRA_PREFIXES` 里按前缀剥掉平台头（`x-ags-` / `x-cube-` / `x-wb-` /
`x-agentwall-` / `x-stgw-` / `x-vtoa-`），并默认**不再透传 `Authorization`**
（入口在这一头放的是平台自己的令牌，转发出去等于把通行证交给每个被代理的应用；
确实需要透传时用 `VPN_FORWARD_AUTHORIZATION=1` 显式打开）。

排查时用过 `GET /__probe?slug=<slug>&path=/`（默认不注册，需 `VPN_ENABLE_PROBE=1`）：
它直接返回「代理最终请求的 URL / 上游状态码 / Location / 前 160 字节」，
比读日志快得多 —— 上面那条自指闭环就是它一句话说出来的。

### 第四类事故：入口改写了 `Origin`，登录永远「页面已过期」

浏览器打开登录页、填账号密码、点登录 → **「页面已过期，请重新输入」**，
而页面上的 CSRF 令牌与 `__Host-uaa_csrf` Cookie 完全一致。

抓包才看到：入口把 `Origin` 改写成了字面量 **`null`**（同时保留了浏览器原生的
`Sec-Fetch-Site: same-origin`）。原来的来源校验把 `null` 当成「来自 null 这个域」，
于是所有 POST 一律 403 —— 不只是登录，改密码、撤销会话、授权同意、admin 运维接口
全都一样。而 smoke 用 httpx 复现不出来，因为它不带 `Origin`，走的是另一条分支。

修法（`uaa/deps.py:check_csrf`）：`Origin: null` 与「Origin 缺失」同等处理，
改由 `Sec-Fetch-Site` 兜底（`cross-site` / `same-site` 一律拒绝），
再退到 `Referer`，最后只剩双提交令牌（`__Host-` Cookie 跨站读不到也写不了）。
安全强度没有下降：原来「Origin 缺失」时走的就是这条路径。

顺带修掉两个连带问题：

1. **域名提示显示成了 `127.0.0.1`**。入口把 `Host` 也改写了，而「请核对你正在访问的域名」
   直接抄了请求头 —— 一句防钓鱼提示，反过来让正常访问看起来像被劫持。
   现在取自配置（`deps.public_host`），请求头只在与配置一致时才采用。
2. **登录成功却看到「页面不存在」**。浏览器顺手请求了 `/favicon.ico`，网关把它当成本次
   导航目标写进落点 Cookie，登录完成后就跳到了 `/favicon.ico`。现在只把「文档导航」
   记为落点（`Sec-Fetch-Mode: navigate` 或 `Accept: text/html`），
   并且 `/favicon.ico`、`/robots.txt` 直接给安静的 204/文本，不再卷进登录流程。

### 第五类事故：登出只退一半

「点了退出，回到站点却又进去了」——这是两套系统各有各的会话时必然出现的问题：

```
统一认证登出 → uaa_sid 失效，但网关的 vpn_sid 还在
           → 回到站点，网关直接放行（它不知道 IdP 那边已经退了）
```

反方向同样：从门户退出只撤销网关会话，统一认证还活着，网关下次要票时 CAS 静默放行。

修法是**双向通知**，都靠共享密钥签名（`SLO_SECRET`，两侧同值）：

| 方向 | 端点 | 作用 |
|---|---|---|
| 统一认证 → 网关 | `POST /__gw/slo`（回环调用） | 按账号名撤销该用户全部网关会话 |
| 网关 → 统一认证 | `GET /idp/logout/complete?uid&ts&sig` | 一次点击把两边都退掉 |

两个容易踩的点，都写进代码注释了：

1. **账号标识要统一**。UAA 的 `user_id` 是 `usr_xxx`，网关从 CAS 拿到的是 `username`。
   第一版按 `user_id` 撤销，请求到了、验签也过了，但匹配 0 条 —— 日志显示「已处理」，
   实际一个人都没踢下线。
2. **不能在 async 端点里同步调自己**。两个系统在同一个进程、同一个事件循环里，
   同步等待等于把循环占住，对端永远排不上号，只能等到超时。所以 `logout_submit`
   用 `run_in_threadpool` 包一层再发请求。

同一个坑还有一面：`__Host-` 前缀 Cookie 删除时必须带 `Secure`。少了它，
浏览器会**整条丢弃**这条 `Set-Cookie` —— 服务端认为删了、会话也撤销了，
浏览器却还揣着旧 sid 一路带着走。

## 管理员的日志

`/idp/admin` 是给管理员看的审计日志页（导航栏「审计日志」入口只对 `UAA_ADMINS` 显示）：
统计卡片、筛选（事件 / 结果 / 最低风险 / 账号）、分页、CSV 导出，顶部一行给出哈希链校验结论。
网关侧对应 `/__gw/audit`（门户里的「访问日志」）。

权限上把「看」和「改」分开了：

| 动作 | 要求 | 为什么 |
|---|---|---|
| 看审计日志 | `UAA_VIEW_AUDIT_AAL`（默认 2，本演示设 1） | 只读、访问本身留痕；锁在 AAL3 之后的结果是**没人能看日志** |
| 轮换密钥 / 强制下线 / 审批身份变更 | AAL3 | 误操作就是事故 |

## 代码托管（Gitea）

`/git/` 是一个真实的 Gitea 实例（单二进制 + SQLite），用来演示「第三方应用」怎么和现有系统共处：

- 只监听 `127.0.0.1:3001`，对外由 `deploy/gitea_proxy.py` 在 `/git` 下转发。
  不另开端口是因为入口带着访问凭据，多开一个端口等于绕开它。
- Gitea 自己的 `ROOT_URL` 带子路径，所以**不需要改写响应体**，只剥前缀转发。
  唯一的改写是 `Set-Cookie` 的 `Path`：让它的 Cookie 老实待在 `/git` 下。
- 以 `git` 用户运行（Gitea 拒绝 root），配置与库都在 `deploy/data/gitea/`，
  由 `python3 -m deploy.gitea_setup` 幂等初始化。
- 门户首页多一张「代码托管」卡片，点进去就是 `/git/`。

网页端全部功能可用。命令行 `git clone` 需要带上入口的访问凭据（否则被平台挡成 403）：

```bash
curl -s -c ck.txt -o /dev/null "https://<域名>/?sharecode=<凭据>"
CK=$(python3 -c "import http.cookiejar as j; c=j.MozillaCookieJar('ck.txt'); c.load(); print('; '.join(f'{x.name}={x.value}' for x in c))")
git -c "http.extraHeader=Cookie: $CK" clone https://<域名>/git/<用户>/<仓库>.git
```

## 启动

```bash
PORT=3000 PUBLIC_ORIGIN=https://vpn.example.edu.cn bash deploy/run.sh
```

| 变量 | 说明 |
|---|---|
| `PORT` | 对外端口（发布平台注入） |
| `PUBLIC_ORIGIN` | 对外地址，决定 issuer / CAS service / 站点链接。为空时退回 `http://127.0.0.1:$PORT` |
| `UPSTREAM_HOST` | 演示内网系统的监听地址。缺省自动挑一个**私网**地址 |
| `UPSTREAM_PORTS` | 演示系统端口，默认 `9101,9102` |
| `DEMO_PASSWORD` | 演示账号口令 |
| `VPN_ENABLE_PROBE` | 设为 `1` 才注册 `/__probe` 排障端点（默认关闭，它相当于一个匿名探测口） |
| `VPN_FORWARD_AUTHORIZATION` | 设为 `1` 才把客户端的 `Authorization` 转发给上游（默认剥离） |
| `SLO_SECRET` | 单点登出密钥，`run.sh` 首次生成并持久化；缺省时退化为「两边各退各的」 |
| `UAA_VPN_SLO_URL` | 统一认证登出后回调的网关地址（默认回环 `/__gw/slo`） |
| `VPN_UAA_LOGOUT_URL` | 门户退出时跳转的统一认证登出端点（`/idp/logout/complete`） |
| `UAA_VIEW_AUDIT_AAL` | 查看审计日志要求的最低认证强度，默认 2，本演示设 1 |
| `GITEA_UPSTREAM` | 代码托管上游地址，`run.sh` 在有二进制时自动设为 `http://127.0.0.1:3001` |

`PUBLIC_ORIGIN` 变化时，`run.sh` 会重建 `deploy/data/*.db`（issuer 与 CAS service 都写进了库，
留着旧库会出现「新域名注册了新 service、旧 service 还在、票据却对不上」）。
密钥（`deploy/data/secrets.env`）不会重建 —— 密钥一变，所有账号密码立刻失效。

## 演示账号

| 账号 | 说明 |
|---|---|
| `alice` | 张同学（计算机学院） |
| `bob` | 李老师（人事处） |
| `admin` | 系统管理员。`/idp/admin` 是审计日志页；写操作（`/idp/admin/keys/rotate` 等）需要 AAL3，未 step-up 时返回 `403 step_up_required` |
| `gitadmin` | 代码托管（Gitea）管理员，走 Gitea 自己的账号体系 |

口令见 `DEMO_PASSWORD`，默认 `Wvpn#Start9x!Kq7Lm`。

## 这里能测到什么

| 想看什么 | 怎么看 |
|---|---|
| 统一认证 | 打开门户 → 被送到 `/idp/login`；登录页顶部显示当前域名（对着地址栏核对） |
| 地址改写 | 进站点后，页面里「写死 `http://<内网IP>` 的链接」被改成 `/<slug>/...`，点了能进 |
| 服务端 Cookie 罐 | 页面显示「收到的 Cookie」，但浏览器开发者工具里**找不到** `oa_session` |
| 身份签名 | 页面顶部显示「签名有效」：上游用同一密钥离线验签，不依赖源 IP |
| 会话隔离 | 两个站点各自独立的 Cookie 罐，互不覆盖 |
| 能力边界 | 未登录直接访问站点会被挡回登录页；伪造 ticket / 伪造站点 Cookie 都进不去 |
| 流式转发 | 8MB 下载能完整下载，且网关内存不随文件增大 |
| 长连接 | 站点里的「实时消息」页，握手时校验站点会话与认证强度 |
| 单点登出 | 在统一认证点「退出」，再访问站点会重新要求登录（网关会话已被撤销） |
| 管理员日志 | `admin` 登录 → 导航栏「审计日志」→ 筛选、看链校验、导出 CSV |
| 代码托管 | `/git/` → 用 `gitadmin` 登录，或自助注册；能建仓、浏览、克隆 |

一键自检（部署后跑，27 项）：

```bash
PYTHONPATH=/workspace python3 -m deploy.smoke --origin https://<域名>
```

## 已知限制（不是 bug，是选择）

- **Passkey**：RP ID 由 issuer 推导，因此线上可用；但需要浏览器与该域名配合，
  从 `127.0.0.1` 换到真实域名后已注册的凭据不再有效。
- **JS 里拼出来的绝对地址**改不了。这是「在语言里做字符串替换必然漏」的必然结果，
  正确做法是上游改相对路径。
- **单实例**：限速计数落在共享库里，多副本时按副本数放大；Cookie 罐也无法跨节点共享。
- **演示数据是易失的**：重建即重置，不适合承载真实数据。

## 重置

```bash
rm -rf deploy/data      # 库与密钥一起删，下次启动干净重建
```
