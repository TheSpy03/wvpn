# uaa-webvpn —— 统一认证 + 零客户端内网访问网关

一对**可以真跑起来、也可以自查**的参考实现：一套统一身份认证服务（UAA），加一个不依赖客户端的内网访问网关（WebVPN），
再加一层把两者装进同一个进程的部署外壳。

重点不在「功能多」，而在**每一个安全断言都有对应的测试和一段说明**。仓库里的 `docs/SELF_REVIEW-*.md`
记录了实现过程中真实踩到的坑——包括设计错误、协议细节写反、以及只在真实浏览器里才暴露的故障。

```
浏览器 ──HTTPS──▶ 一个对外端口
                   ├── /idp/*     统一认证（OAuth 2.1 / CAS / Passkey）
                   ├── /<slug>/*  WebVPN 网关（URL 中不含目标地址）
                   └── /*         网关门户
```

## 三个部分

| 目录 | 是什么 | 测试 |
|---|---|---|
| [`uaa-portal/`](uaa-portal/) | 统一身份认证：Passkey 优先、OAuth 2.1 授权码 + PKCE、兼容 CAS 存量客户端 | 92 |
| [`webvpn-gateway/`](webvpn-gateway/) | 内网访问网关：URL 里不含可推导的目标地址，站点标识是随机串 | 79 |
| [`deploy/`](deploy/) | 组合部署：单端口、路径前缀重写、双向单点登出、线上冒烟脚本 | 39 项冒烟 |

两套系统**各自独立可跑**，`deploy/` 只是把它们装在一起并通过真实 HTTP 互相调用——
没有为了省事让网关直接调 UAA 的函数，那样联调就失去了意义。

## 快速开始

### 只跑认证服务

```bash
cd uaa-portal
pip install -r requirements.txt
python3 -m uaa.seed /tmp/uaa.db          # 建库 + 演示账号
export UAA_DB_PATH=/tmp/uaa.db UAA_ISSUER=http://127.0.0.1:8099 UAA_ADMINS=admin
python3 -m uvicorn uaa.app:app --port 8099
# 浏览器打开 http://127.0.0.1:8099/login
```

### 只跑网关

```bash
cd webvpn-gateway
pip install -r requirements.txt
export VPN_HOST=vpn.example.edu.cn
python3 -m webvpn.cli site add oa.corp.example.edu.cn --label "办公系统" --aal 2
python3 -m webvpn.cli interop -v         # 与认证服务的互通自检
```

### 一起跑（单端口）

```bash
PORT=3000 PUBLIC_ORIGIN=http://127.0.0.1:3000 bash deploy/run.sh
```

`run.sh` 会生成运行密钥、初始化两个库、创建演示账号，然后起一个进程。
细节和事故复盘见 [`deploy/README-deploy.md`](deploy/README-deploy.md)。

> **演示口令只用于 `127.0.0.1` 试用。** 从 `uaa/seed.py` 的 `DEMO_PASSWORD` 读取，
> 部署到任何可达地址前务必用环境变量覆盖它。

## 设计上真正在意的东西

| 问题 | 做法 | 位置 |
|---|---|---|
| 网关 URL 泄漏 = 内网拓扑泄漏 | 目标地址只存在服务端注册表，slug 随机且不可推导 | `webvpn/store.py` |
| SSRF / 打穿到元数据服务 | 出口守卫：解析→逐项校验→返回**已校验 IP**，任一不合法则整体拒绝，不「挑合法的那个连」 | `webvpn/netguard.py` |
| 反向代理被复制成钓鱼页 | Passkey 绑定 RP ID，仿冒域名拿不到签名 | `uaa/webauthn.py` |
| 会话共享（一人登录多人用） | 会话绑 UA + 设备指纹 + 并发上限 | `uaa/session.py` |
| 日志里存着含令牌的完整 URL | 写入层强制脱敏 + 哈希链防篡改 | `*/audit.py` |
| 审计链被「删尾巴重算」 | 链自校验 + 库内锚点 + **库外**锚点文件三方对照 | `uaa/maintenance.py` |
| 登出只退一半（两个系统各有会话） | 双向单点登出，共享密钥 HMAC 双向通知 | `uaa/slo.py`、`webvpn/slo.py` |
| `__Host-` Cookie 删不掉 | 删除时的属性必须与写入对称，否则浏览器整条丢弃 | `uaa/session.py` |

每条断言在上表对应的 `docs/DESIGN-*.md` 里有更完整的论证，在 `docs/SELF_REVIEW-*.md` 里有对应的失败记录。

## 目录

```
uaa-portal/
  uaa/                认证服务（schema.sql / crypto / webauthn / session / routers / ...）
  docs/               设计说明与自查记录
  tests/              92 个测试
webvpn-gateway/
  webvpn/             网关（netguard / rewrite / proxy / wsproxy / cas / audit）
  docs/               设计说明、互通约定、自查记录
  tests/              79 个测试
deploy/
  app.py              组合应用（路径前缀分流）
  prefix.py           出口侧统一重写 URL 前缀
  gitea_proxy.py      把 Gitea 挂在 /git 子路径下的反代（子路径部署范例）
  smoke.py            线上冒烟，39 项
  README-deploy.md    部署说明与线上事故复盘
```

## 运行测试

```bash
cd uaa-portal      && python3 -m pytest tests -q -p no:pylama
cd ../webvpn-gateway && python3 -m pytest tests -q -p no:pylama
```

> `-p no:pylama` 只用于绕开某些环境里损坏的 pytest 插件，与代码无关。

## 边界说明

这是参考实现，不是开箱即用的产品。上生产前至少需要：把密钥换到 KMS、审计锚点落到另一个权限边界、
网关换成泛域名证书的子域模式（路径模式仅用于联调，生产会拒绝启动）、以及把演示账号全部清掉。

## 许可证

[Apache-2.0](LICENSE)。
