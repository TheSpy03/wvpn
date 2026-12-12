# UAA —— 统一身份认证参考实现

一套**可以跑起来、可以自查**的统一身份认证服务：Passkey 优先、OAuth 2.1 授权码 + PKCE 为主协议、兼容 CAS 存量客户端，附带完整数据库结构与安全设计说明。

设计目标不是「功能齐全」，而是**把前一份 WebVPN 调研里所有被验证过的失效模式，在认证层逐条堵掉**。

## 快速开始

```bash
cd uaa-portal
python3 -m uaa.seed /tmp/uaa.db         # 建库 + 演示账号（alice / admin）
export UAA_DB_PATH=/tmp/uaa.db
export UAA_ISSUER=http://127.0.0.1:8099
export UAA_ADMINS=admin
python3 -m uvicorn uaa.app:app --port 8099
# 打开 http://127.0.0.1:8099/login ，账号 alice，密码 Wvpn#Start9x!Kq7Lm
```

生产必配（缺失会启动失败，不会「带病上线」）：

```bash
export UAA_ENV=prod
export UAA_PEPPER=$(python3 -c "import os,base64;print(base64.urlsafe_b64encode(os.urandom(32)).decode())")
export UAA_ENC_KEY=$(...同理...)
export UAA_SIG_KEYS_FILE=/etc/uaa/sig_keys.json   # 或接入 KMS
export UAA_ISSUER=https://sso.example.edu.cn
```

## 目录

| 路径 | 作用 |
|---|---|
| `uaa/schema.sql` | 数据库结构（19 张表，含约束、触发器、索引） |
| `uaa/config.py` | 配置装载与「弱配置 fail-fast」 |
| `uaa/crypto.py` | JWT 签名/验签、AEAD、令牌哈希、密钥轮换 |
| `uaa/passwords.py` | argon2id + pepper、口令策略、防枚举恒时校验 |
| `uaa/totp.py` | TOTP（含时间步重放防护） |
| `uaa/webauthn.py` | 自研 Passkey 验证（CBOR/COSE/ES256/RS256），无第三方依赖 |
| `uaa/session.py` | 会话创建/轮换/绑定/吊销 |
| `uaa/policy.py` | AAL 分级、接入方与回调校验、PKCE |
| `uaa/audit.py` | 审计哈希链 + 强制脱敏 + append-only + 链头外锚 |
| `uaa/ratelimit.py` | IP/账号/设备/客户端 四维限速 |
| `uaa/routers/*.py` | 登录、OAuth/CAS、账号中心、管理端点 |
| `uaa/maintenance.py` | 过期数据清理、审计链锚定与校验（建议 cron 每日执行） |
| `docs/DESIGN-uaa-portal.md` | 认证方法、数据库设计、风险对照表 |
| `docs/SELF_REVIEW-uaa-portal.md` | 自查记录：发现的问题、修复方式、残余风险 |
| `tests/` | 92 个测试，覆盖正常流程与攻击场景 |

## 对外接口

| 端点 | 说明 |
|---|---|
| `GET /authorize` | 授权请求（仅 code + PKCE S256） |
| `POST /token` | 授权码/刷新令牌换取令牌 |
| `GET /userinfo` `GET /jwks.json` | 身份信息与验签公钥 |
| `GET /cas/login` `GET/POST /cas/serviceValidate` | CAS 兼容（service 注册制 + 一次性票据） |
| `GET /login` `POST /login` `POST /login/totp` | 登录与第二因子 |
| `POST /webauthn/{login,2fa,register,step-up}/{begin,finish}` | Passkey 全流程 |
| `GET /account` 等 | 账号安全中心（会话、凭据、改密、改绑） |
| `POST /admin/*` | 密钥轮换、审计校验、强制下线（需 AAL3 + 管理员） |

发现文档 `/docs`、`/openapi.json` 已主动关闭——接口清单只应存在于内网。

## 运行测试

```bash
python3 -m pytest tests -q -p no:pylama
```

> 若本地 pytest 插件（如 pylama）报 `pkg_resources` 缺失，用 `-p no:pylama` 跳过即可，与代码无关。

## 与调研报告的对应关系

前一份报告指出的六类失效，在本实现中的处理位置：

| 调研中的失效 | 本实现的对策 | 位置 |
|---|---|---|
| 硬编码密钥导致「地址可构造」 | 密钥全部外置 + kid 多版本 + 90 天轮换 + 吊销 | `crypto.py` / `admin.py` |
| 白名单 IdP 自身域名，不登录即可借道 | 回调逐字符精确匹配，显式禁止指向 IdP 域 | `policy.py` |
| 反向代理复制登录页钓鱼 | Passkey 绑 RP ID，仿冒域名拿不到签名 | `webauthn.py` |
| 边界设备 0day / 凭据被收割 | 无共享秘密可收割；密钥可分权、可轮换 | `crypto.py` |
| 会话共享（一人登录多人用） | 会话绑 UA + 设备指纹 + 并发上限 | `session.py` |
| 日志里存着含令牌的完整 URL | 写入层强制脱敏 + 哈希链防篡改 | `audit.py` |

详细对照见 `docs/DESIGN-uaa-portal.md` 第 5 节，自查过程见 `docs/SELF_REVIEW-uaa-portal.md`。

## CAS 接入方（service）注册

CAS 的 service 走独立注册表，不复用 OIDC 客户端的 `redirect_uris`。
原因：两者信任语义不同，混在一张表最直接的后果是 **IdP 自己的回调地址顺带变成了合法
service** —— 于是网关可以借自己的源地址去探测统一认证（正文调研中湖北护网事故的成因）。

```bash
python3 -m uaa.casadmin add webvpn https://vpn.example.edu.cn/__cas/callback --aal 2
python3 -m uaa.casadmin list
python3 -m uaa.casadmin disable https://vpn.example.edu.cn/__cas/callback
```

写入与校验两侧都做「自域拒绝」：service 指向 issuer 或其任何子域都会被拒，
即便数据库被手工写入也同样拒绝。这一条无法靠"配置时注意"来保证，只能靠代码保证。

## 运维：审计与锚定

```bash
python3 -m uaa.maintenance purge --days 7                  # 清理过期数据
python3 -m uaa.maintenance anchor --out /var/log/uaa/anchor.log   # 每日一次
python3 -m uaa.maintenance verify --out /var/log/uaa/anchor.log   # 随时可查
```

`verify` 做三方对照：链自校验、库内锚点行、外部锚点文件。
只有它才能发现「删掉尾部记录并重算剩下部分」—— 链自校验对此永远是「通过」的。
锚点文件必须落在**另一个权限边界**（对象存储合规锁桶、独立日志平台），
写在同一个文件系统上只能防住「只拿到了数据库」的攻击者。
