# WebVPN 网关

一个零客户端的内网访问网关：把「网络层可达」换成「应用层可达」。
用户不开客户端、不装驱动、不分配内网地址，用浏览器访问 `https://<站点>.vpn.example.edu.cn`。

它和常见的 WebVPN 实现有一个根本差别：**URL 里不含任何可推导的目标地址**。
目标地址只存在于服务端注册表，站点标识是随机串。密钥泄漏的后果是「泄露一张清单」，
而不是「泄露一把能打开任意内网地址的钥匙」。

## 快速开始

```bash
pip install -r requirements.txt

# 1) 注册一个内网站点（slug 随机生成，与目标地址没有可推导关系）
export VPN_HOST=vpn.example.edu.cn
python3 -m webvpn.cli site add oa.corp.example.edu.cn --label "办公系统" --aal 2
python3 -m webvpn.cli site add wiki.corp.example.edu.cn --path /wiki --label "知识库"
python3 -m webvpn.cli site list

# 审计：链校验 + 把链头锚定到库外（每日 cron 一次）
python3 -m webvpn.cli audit verify
python3 -m webvpn.cli audit anchor --out /var/log/webvpn/anchor.log

# 2) 在统一身份认证侧注册本网关的 service（必须逐字符一致）
cd ../uaa-portal
python3 -m uaa.casadmin add webvpn https://vpn.example.edu.cn/__cas/callback --aal 2

# 3) 自检
cd ../webvpn-gateway
python3 -m webvpn.cli interop -v

# 4) 启动
export VPN_ENV=prod VPN_DB_PATH=/var/lib/webvpn/webvpn.db
export VPN_JAR_KEY=$(python3 -c "import os,base64;print(base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('='))")
python3 -m uvicorn webvpn.app:create_app --factory --host 0.0.0.0 --port 8443 \
    --ssl-keyfile /etc/ssl/vpn.key --ssl-certfile /etc/ssl/vpn.crt
```

浏览器访问 `https://vpn.example.edu.cn/` → 跳统一认证 → 回门户 → 点站点进入。

## 三种访问形态

| 形态 | 地址 | 用途 |
|---|---|---|
| 子域模式（生产唯一选择） | `https://s_ab12cd34.vpn.example.edu.cn/path` | 每站点独立 Origin，Cookie 与同源策略天然隔离 |
| 路径模式（仅联调） | `https://vpn.example.edu.cn/s/s_ab12cd34/path` | 无泛域名证书时用；**生产环境拒绝启动** |
| 站内跳转 | `/__gw/jump/<slug>/path` | 页面里指向另一已注册站点的链接 |

## 目录

```
webvpn/
  config.py     配置；禁止段（元数据/回环/自指环）硬编码，不提供放开开关
  netguard.py   出口守卫：解析 → 逐个校验 → 返回已校验 IP（拒绝即整体拒绝）
  store.py      站点、会话、站点会话、Cookie 罐、票据
  rewrite.py    HTML/CSS 改写（只改写指向已知站点的地址）
  proxy.py      上游转发：IP pin + SNI/Host 分离、头部清洗、响应头覆盖
  cas.py        CAS 客户端（service 恒为常量、拒 DTD/实体）
  audit.py      结构化审计 + 哈希链 + 链头外锚（记形状不记内容）
  ratelimit.py  出口限速（单条原子 SQL，按会话与来源两维）
  wsproxy.py    WebSocket 转发（握手鉴权、消息量/时长上限、连接级审计）
  app.py        路由分派、会话、认证回跳、代理入口、WS 入口
  cli.py        站点管理、审计校验/锚定、配置自检
  schema.sql    数据模型
scripts/
  interop_live.py   对已部署服务做黑盒联调校验
  demo_upstream.py  联调用的示例内网应用
docs/
  DESIGN-webvpn-gateway.md  设计、威胁模型、残余风险
  SELF_REVIEW-webvpn-gateway.md  自查记录：本轮修了什么、还剩什么
  INTEROP.md    联调清单（含本次实测暴露的 7 个缺陷）
tests/          65 项，含 SSRF、跨站 Cookie、审计泄露、WS 绕过等攻击面用例
```

## 关键环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `VPN_ENV` | `dev` | `prod` 时对不安全配置直接拒绝启动 |
| `VPN_HOST` | `vpn.example.edu.cn` | 网关域；可带端口用于联调 |
| `VPN_MODE` | `subdomain` | `path` 仅限非生产 |
| `VPN_IDP_ISSUER` | `https://sso.example.edu.cn` | 统一认证地址 |
| `VPN_CAS_SERVICE` | `<scheme>://<host>/__cas/callback` | 必须与 IdP 注册值逐字符一致 |
| `VPN_ALLOW_CIDRS` | RFC1918 + CGNAT | 允许代理的网段；禁止段不受此影响 |
| `VPN_ALLOWED_PORTS` | `80,443,8080,8443` | 目标端口白名单 |
| `VPN_JAR_KEY` | 无（生产必填） | Cookie 罐的 AES-256 密钥，不入库 |
| `VPN_VERIFY_TLS` | `true` | 内网自签证书场景可关，但会失去中间人防护 |
| `VPN_IDENTITY_KEY` | 无（可选） | 配置后向上游注入签名身份头（`x-webvpn-*`），让应用按身份而不是源 IP 判断 |

## 这个实现刻意不做的事

- **不代理任意 URL。** 只有注册过的站点可访问；页面里指向未知外部域名的链接原样保留，
  网关不做代管 —— 否则它就是一个带凭据的开放代理。
- **不改写 JavaScript。** 在 JS 里做 URL 字符串替换必然漏，且出错时会静默破坏页面。
  依赖 JS 拼绝对地址的系统需要改成相对路径。
- **WebSocket 只做「握手鉴权 + 连接级治理」。** 鉴权判断与 HTTP 完全同一套，
  之后按连接审计字节数与时长；不做消息级改写或内容识别 —— 那需要理解每个上游的协议。
  控制面（登录/门户）不提供 WS。
- **不在日志里记内容。** 只有路径形状、状态码、字节数、耗时。

## 上游应用如何判断「谁在访问」

网关是反向代理，源 IP 永远是网关自己。配了 `VPN_IDENTITY_KEY` 后，每个请求带：

```
x-webvpn-user / x-webvpn-user-id / x-webvpn-aal / x-webvpn-site / x-webvpn-ts / x-webvpn-sig
x-webvpn-sig = HMAC-SHA256(key, "user|user_id|aal|slug|ts")
```

应用侧用同一密钥离线校验（建议 `|now-ts| < 300` 秒），**不要**再按源 IP 放行。
客户端自带的 `x-webvpn-*` 会被网关剥离，应用可以认为这些头只可能来自网关。

## 测试

```bash
python3 -m pytest tests -q      # 65 项
```

测试会真的起两个 HTTP 服务（上游应用与假 IdP），真的走 TCP。
刻意不用 mock 传输层：`「校验的 IP 就是连接的 IP」`这条属性，mock 掉就永远测不到。

## 已知限制

见 `docs/DESIGN-webvpn-gateway.md` 的「残余风险」与 `docs/INTEROP.md` 的「故障定位对照表」。
