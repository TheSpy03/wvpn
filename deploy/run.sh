#!/usr/bin/env bash
# 线上启动：一个公开端口同时承载统一认证、WebVPN 网关与两个演示内网系统。
#
# 为什么是「一个端口」：线上只给了一个对外入口。统一认证挂 /idp，网关占其余路径，
# 两者仍在同一个域名下，因此 Cookie 的域与 __Host- 前缀约束都能如实体现 ——
# 如果拆到两个域名，很多与「同域」相关的行为（Cookie 隔离、子域覆盖）就测不到了。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA="$ROOT/deploy/data"
mkdir -p "$DATA"
export PYTHONPATH="$ROOT:$ROOT/uaa-portal:$ROOT/webvpn-gateway"

# 所有配置都要 export：bootstrap 与两个 uvicorn 都是子进程，
# 少 export 一个变量就会得到「进程起来了但功能静默失效」这种最难查的状态。
set -a
PORT="${PORT:-3000}"
PUBLIC_ORIGIN="${PUBLIC_ORIGIN:-http://127.0.0.1:$PORT}"
PUBLIC_ORIGIN="${PUBLIC_ORIGIN%/}"
UPSTREAM_PORTS="${UPSTREAM_PORTS:-9101,9102}"

# 网关的 SSRF 防护禁止回环，也禁止 link-local（169.254/16 是云元数据地址，
# 放行等于把实例凭据交给任何能发请求的人）。因此演示上游必须监听一个**私网**地址。
if [ -z "${UPSTREAM_HOST:-}" ]; then
  UPSTREAM_HOST="$(ip -4 -o addr show scope global 2>/dev/null \
    | awk '{print $4}' | cut -d/ -f1 \
    | grep -E '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' | head -1)"
fi
if [ -z "$UPSTREAM_HOST" ]; then
  echo "[run] 找不到私网地址，回退到 hostname -I 的第一个" >&2
  UPSTREAM_HOST="$(hostname -I 2>/dev/null | awk '{print $1}')"
fi
if [ -z "$UPSTREAM_HOST" ]; then
  echo "[run] 无法确定上游监听地址，退出" >&2
  exit 1
fi

# 密钥：首次生成后持久化。绝不能每次启动随机 —— 那会导致重启后「密码明明没错却登不进去」，
# 以及所有 Cookie 罐不可解。丢了只影响重登，不影响正确性。
if [ ! -f "$DATA/secrets.env" ]; then
  python3 - "$DATA/secrets.env" <<'PY'
import base64, os, sys
def k() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    for name in ("UAA_PEPPER", "UAA_ENC_KEY", "VPN_JAR_KEY", "VPN_IDENTITY_KEY",
                 "SLO_SECRET"):
        fh.write(f"{name}={k()}\n")
PY
  chmod 600 "$DATA/secrets.env"
fi
set +a

# 老部署的 secrets.env 里没有 SLO_SECRET（单点登出是后加的）。就地补一条：
# 缺了它不会崩，只会静默退化成「两边各退各的」—— 这种退化最难被注意到，
# 因为界面上明明显示「已退出」，回手点站点却又进去了。
if ! grep -q '^SLO_SECRET=' "$DATA/secrets.env" 2>/dev/null; then
  python3 -c 'import base64,os,sys;open(sys.argv[1],"a").write("SLO_SECRET=%s\n" % base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="))' "$DATA/secrets.env"
  echo "[run] secrets.env 已补 SLO_SECRET（单点登出密钥）"
fi

# shellcheck disable=SC1091
set -a
. "$DATA/secrets.env"
set +a

case "$PUBLIC_ORIGIN" in
  https://*) APP_ENV=prod; SECURE=true ;;
  *)         APP_ENV=dev;  SECURE=false ;;
esac

export UAA_ENV="$APP_ENV"
export UAA_DB_PATH="$DATA/uaa.db"
export UAA_ISSUER="$PUBLIC_ORIGIN/idp"
export UAA_TRUSTED_ORIGINS="$PUBLIC_ORIGIN"
export UAA_SIG_KEYS_FILE="$DATA/sig-keys.json"
export UAA_DEV_SECRETS="$DATA/dev_secrets.json"
export UAA_COOKIE_SECURE="$SECURE"
export UAA_ADMINS="admin"
# 演示环境：同一出口后面可能坐着多个人，IP 维度的额度需要放宽，
# 账号维度的额度保持严格（它才是防猜口令的那一道）。
export UAA_RL_IP_LOGIN="${UAA_RL_IP_LOGIN:-60,300,60}"
export UAA_RL_ACCT_LOGIN="${UAA_RL_ACCT_LOGIN:-12,900,120}"
# 统一认证登出后，通知网关撤销它那边的会话。走回环是刻意的：
# 这是一次服务端内部的「撤销这个人」，不该绕公网，也不该被入口的访问凭据拦住。
export UAA_SLO_SECRET="$SLO_SECRET"
export UAA_VPN_SLO_URL="http://127.0.0.1:$PORT/__gw/slo"
# 演示环境把「看审计日志」降到 AAL1（只输密码就能看）。
# 生产应保持默认的 AAL2：日志里有 IP 哈希、账号与失败原因，属于内部信息。
export UAA_VIEW_AUDIT_AAL="${UAA_VIEW_AUDIT_AAL:-1}"

export VPN_ENV="$APP_ENV"
export VPN_DB_PATH="$DATA/vpn.db"
export VPN_HOST="${PUBLIC_ORIGIN#*://}"
export VPN_SCHEME="${PUBLIC_ORIGIN%%://*}"
export VPN_MODE=path
export VPN_ALLOW_CIDRS="$UPSTREAM_HOST/32"
export VPN_ALLOWED_PORTS="$UPSTREAM_PORTS"
export VPN_IDP_ISSUER="$PUBLIC_ORIGIN/idp"
export VPN_CAS_SERVICE="$PUBLIC_ORIGIN/__cas/callback"
# 票据校验是「网关 → IdP」的服务端调用，走本地回环而不是绕公网：
#   1) 线上入口前面可能有访问凭据/网关，服务端请求带不上浏览器那套 Cookie，会被拦成 403；
#   2) 绕公网一圈等于把内网调用暴露在链路上，还多了一次外部依赖。
# 注意只有**调用地址**走内网，`service` 仍然是公网地址 —— 它必须与注册值逐字符一致。
export VPN_CAS_VALIDATE_URL="http://127.0.0.1:$PORT/idp/cas/serviceValidate"
export VPN_COOKIE_SECURE="$SECURE"
export VPN_RL_LOGIN_IP="${VPN_RL_LOGIN_IP:-120,300,60}"
# 线上只有单域名，没有泛域名证书，因此只能走路径模式。这确实丢掉了站点间的同源隔离：
# Cookie 已经由服务端罐托管（浏览器拿不到），但 localStorage / IndexedDB 仍然共享。
# 显式打开这个开关＝承认这个代价，而不是把环境改成 dev 来顺手关掉所有生产检查。
export VPN_ALLOW_SHARED_ORIGIN=1
# 门户点「退出」时把浏览器送到统一认证的登出端点（带签名），一次点击两边都退。
export VPN_SLO_SECRET="$SLO_SECRET"
export VPN_UAA_LOGOUT_URL="$PUBLIC_ORIGIN/idp/logout/complete"
export UPSTREAM_PORTS

# 对外地址变了就重建演示数据：issuer / CAS service 都写进了库，
# 留着旧库会出现「新域名注册了新 service、旧 service 还在、票据却对不上」的混乱。
# 只丢数据文件，不丢密钥（密钥一变，所有账号密码立刻失效）。
PREV_ORIGIN=""
[ -f "$DATA/origin.txt" ] && PREV_ORIGIN="$(cat "$DATA/origin.txt")"
if [ -n "$PREV_ORIGIN" ] && [ "$PREV_ORIGIN" != "$PUBLIC_ORIGIN" ]; then
  echo "[run] 对外地址 ${PREV_ORIGIN} → ${PUBLIC_ORIGIN}，重建演示数据"
  rm -f "$DATA"/*.db
fi
echo "$PUBLIC_ORIGIN" > "$DATA/origin.txt"

if [ "$VPN_MODE" = "path" ]; then
  echo "[run] 注意：路径模式下所有站点共用一个 Origin，站点之间没有同源隔离。"
  echo "[run]       Cookie 由服务端罐托管（浏览器读不到），但 localStorage/IndexedDB 共享，"
  echo "[run]       因此不要在同一实例上代理互不信任的站点。生产形态应使用 subdomain 模式。"
fi

python3 -m deploy.bootstrap

# 代码托管（Gitea）：单二进制 + SQLite，只监听回环，对外由组合应用在 /git 下转发。
# 之所以不直接开第二个端口：线上只给了一个入口，而且那个入口带着访问凭据（sharecode），
# 多开端口等于把这层凭据绕开。
GITEA_DIR="$DATA/gitea"
if [ -x "$GITEA_DIR/gitea" ]; then
  python3 -m deploy.gitea_setup || echo "[run] Gitea 初始化失败，/git 将不可用"
  if [ "$(id -u)" = "0" ]; then
    GITEA_CMD=(su -s /bin/bash git -c "GITEA_WORK_DIR=$GITEA_DIR/data $GITEA_DIR/gitea web --config $GITEA_DIR/data/custom/conf/app.ini")
  else
    GITEA_CMD=("$GITEA_DIR/gitea" web --config "$GITEA_DIR/data/custom/conf/app.ini")
  fi
  "${GITEA_CMD[@]}" > "$DATA/gitea.log" 2>&1 &
  for _ in $(seq 1 40); do
    if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.3); sys.exit(0 if s.connect_ex(('127.0.0.1',3001))==0 else 1)"; then
      echo "[run] Gitea 已就绪：$PUBLIC_ORIGIN/git/"
      break
    fi
    sleep 0.5
  done
  export GITEA_UPSTREAM="http://127.0.0.1:3001"
else
  echo "[run] 未发现 Gitea 二进制，/git 不启用"
fi

for port in ${UPSTREAM_PORTS//,/ }; do
  UPSTREAM_SELF="http://$UPSTREAM_HOST:$port" \
    python3 -m uvicorn deploy.intranet:app --host "$UPSTREAM_HOST" --port "$port" \
      --log-level warning &
done

exec python3 -m uvicorn deploy.app:app --factory --host 0.0.0.0 --port "$PORT" \
  --log-level info
