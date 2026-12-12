"""把 Gitea 准备到「可以直接用」的状态（幂等）。

单独成一个脚本而不是塞进 run.sh，是因为这里每一步都要求幂等且可重复：
配置要跟随对外域名变化重建、库要迁移到最新、管理员账号要存在。
写成 shell 里的一串 `if` 会很难读，也很难在出错时给出准确的原因。

调用：`python3 -m deploy.gitea_setup`
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

BASE = pathlib.Path(__file__).resolve().parent
DATA = BASE / "data"
GITEA_DIR = DATA / "gitea"
BIN = GITEA_DIR / "gitea"
WORK = GITEA_DIR / "data"
CONF = WORK / "custom" / "conf" / "app.ini"
TPL = GITEA_DIR / "app.ini.tpl"

ADMIN_USER = os.environ.get("GITEA_ADMIN_USER", "gitadmin")
ADMIN_PASS = os.environ.get("DEMO_PASSWORD", "Wvpn#Start9x!Kq7Lm")
ADMIN_MAIL = os.environ.get("GITEA_ADMIN_MAIL", "gitadmin@example.edu.cn")

TEMPLATE = """APP_NAME = 内网代码托管
RUN_USER = git
RUN_MODE = prod
WORK_PATH = {work}

[server]
PROTOCOL = http
HTTP_ADDR = 127.0.0.1
HTTP_PORT = 3001
# 对外地址带子路径：Gitea 生成的所有链接（克隆地址、静态资源、API、Location）
# 都以它为前缀，反向代理只要剥掉 /git 再转发即可，不用改响应体。
DOMAIN = {host}
ROOT_URL = {origin}/git/
SSH_DOMAIN = {host}
DISABLE_SSH = true
START_SSH_SERVER = false
OFFLINE_MODE = true
ENABLE_GZIP = false

[repository]
ROOT = {work}/gitea-repositories

[database]
DB_TYPE = sqlite3
PATH = {work}/gitea.db
SQLITE_TIMEOUT = 30
SQLITE_JOURNAL_MODE = WAL

[security]
INSTALL_LOCK = true
# 演示允许自助注册；生产应关闭，改走统一认证（OAuth2）登录。
DISABLE_REGISTRATION = false

[session]
PROVIDER = file
PROVIDER_CONFIG = {work}/sessions

[log]
MODE = console
LEVEL = warn

[service]
ENABLE_NOTIFY_MAIL = false

[ui]
DEFAULT_THEME = gitea-auto
SHOW_USER_EMAIL = false

[openid]
ENABLE_OPENID_SIGNIN = false
ENABLE_OPENID_SIGNUP = false
"""


def log(msg: str) -> None:
    print(f"[gitea] {msg}", flush=True)


def run(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    """以 git 身份执行 gitea 子命令。

    Gitea 硬性拒绝以 root 运行（它会把文件写成 root 所有，之后自己都读不了），
    所以这里统一 `su git`，并把 --config 显式传进去：Gitea 只在 GOPATH 式布局里
    才自动找 custom/conf，我们这种自选目录必须自己指路。
    """
    import shlex

    quoted = " ".join(shlex.quote(a) for a in (str(BIN), *args, "--config", str(CONF)))
    cmd = ["su", "-s", "/bin/bash", "git", "-c", f"GITEA_WORK_DIR={WORK} {quoted}"]
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def ensure_config(origin: str) -> bool:
    host = origin.split("//")[-1]
    want = TEMPLATE.format(work=WORK, host=host, origin=origin)
    if CONF.exists() and CONF.read_text(encoding="utf-8") == want:
        return False
    CONF.parent.mkdir(parents=True, exist_ok=True)
    CONF.write_text(want, encoding="utf-8")
    return True


def main() -> int:
    if not BIN.exists():
        log("未安装（缺少二进制），跳过")
        return 0
    origin = os.environ.get("PUBLIC_ORIGIN", "").rstrip("/")
    if not origin:
        log("PUBLIC_ORIGIN 未设置，跳过")
        return 0

    changed = ensure_config(origin)
    WORK.mkdir(parents=True, exist_ok=True)
    subprocess.run(["chown", "-R", "git:git", str(GITEA_DIR)], check=False)
    if changed:
        log(f"配置已按 {origin} 重写")

    r = run("migrate")
    if r.returncode != 0:
        log("数据库迁移失败：\n" + (r.stderr or r.stdout)[-800:])
        return 1

    # 管理员账号：已存在时 create 会失败，这是预期的，不算错误
    r = run("admin", "user", "create", "--username", ADMIN_USER,
            "--password", ADMIN_PASS, "--email", ADMIN_MAIL,
            "--admin", "--must-change-password=false", check=False)
    if r.returncode == 0:
        log(f"已创建管理员 {ADMIN_USER}")
    elif "already exists" in (r.stderr or "") + (r.stdout or ""):
        log(f"管理员 {ADMIN_USER} 已存在")
    else:
        log("创建管理员失败：\n" + (r.stderr or r.stdout)[-500:])
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
