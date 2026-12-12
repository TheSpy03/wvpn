"""测试基座：独立数据库 + 固定密钥 + 演示账号。"""
from __future__ import annotations

import base64
import secrets
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from uaa import cas, db, store  # noqa: E402
from uaa.app import create_app  # noqa: E402
from uaa.config import load_settings  # noqa: E402

PASSWORD = "Wvpn#Start9x!Kq7Lm"
CAS_SERVICE = "https://webvpn.example.edu.cn/__cas/callback"


def _key() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")


@pytest.fixture()
def settings(tmp_path, monkeypatch):
    monkeypatch.setenv("UAA_SIG_KEYS_FILE", str(tmp_path / "sig_keys.json"))
    monkeypatch.setenv("UAA_PEPPER", _key())
    monkeypatch.setenv("UAA_ENC_KEY", _key())
    monkeypatch.setenv("UAA_ADMINS", "admin")
    monkeypatch.setenv("UAA_ARGON2_T", "1")
    monkeypatch.setenv("UAA_ARGON2_M", "8192")
    monkeypatch.setenv("UAA_ARGON2_P", "1")
    return load_settings(env="test", db_path=str(tmp_path / "uaa.db"),
                         issuer="http://localhost:8000")


@pytest.fixture()
def app(settings):
    application = create_app(settings)
    conn = db.connect(settings.db_path)
    try:
        store.create_client(conn, client_id="portal-app", name="统一门户",
                            redirect_uris=["http://localhost:8000/callback"],
                            post_logout_uris=["http://localhost:8000/"],
                            scopes="openid profile offline_access", aal_min=1)
        store.create_client(conn, client_id="webvpn", name="WebVPN 网关",
                            redirect_uris=[], scopes="openid profile", aal_min=1)
        # CAS service 独立注册：不进 redirect_uris，避免 IdP 自己的回调混进白名单
        cas.register(conn, settings, client_id="webvpn", service=CAS_SERVICE, aal_min=1)
        store.create_user(conn, settings, username="admin", password=PASSWORD,
                          display_name="系统管理员", email="admin@example.edu.cn")
        store.create_user(conn, settings, username="alice", password=PASSWORD,
                          display_name="张同学", email="alice@example.edu.cn")
    finally:
        conn.close()
    return application


@pytest.fixture()
def client(app):
    with TestClient(app) as c:
        yield c


def csrf_of(client) -> str:
    token = client.cookies.get("uaa_csrf")
    if not token:
        client.get("/login")
        token = client.cookies.get("uaa_csrf")
    return token


def login(client, username: str = "alice", password: str = PASSWORD):
    token = csrf_of(client)
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": token}, follow_redirects=False)


def current_conn(app):
    return db.connect(app.state.s.db_path)
