"""授权码 / 令牌 / CAS 端点测试。"""
from __future__ import annotations

import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlparse

from .conftest import CAS_SERVICE, PASSWORD, csrf_of


def pkce_pair():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


def start_authorize(client, *, redirect_uri="http://localhost:8000/callback",
                    client_id="portal-app", scope="openid profile", state="st-123",
                    challenge=None):
    verifier, auto = pkce_pair()
    challenge = challenge or auto
    url = (f"/authorize?client_id={client_id}&redirect_uri={redirect_uri}"
           f"&response_type=code&scope={scope.replace(' ', '%20')}&state={state}"
           f"&code_challenge={challenge}&code_challenge_method=S256")
    return client.get(url, follow_redirects=False), verifier


def full_login(client, *, req=None):
    token = csrf_of(client)
    data = {"username": "alice", "password": PASSWORD, "csrf_token": token}
    if req:
        data["req"] = req
    return client.post("/login", data=data, follow_redirects=False)


def authorize_and_get_code(client, **kwargs):
    resp, verifier = start_authorize(client, **kwargs)
    assert resp.status_code == 303
    location = resp.headers["location"]
    assert location.startswith("/login")
    req = parse_qs(urlparse(location).query)["req"][0]

    resp = full_login(client, req=req)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/authorize")

    resp = client.get(resp.headers["location"], follow_redirects=False)
    assert resp.status_code == 303
    query = parse_qs(urlparse(resp.headers["location"]).query)
    return query["code"][0], verifier, query.get("state", [""])[0]


def test_authorize_code_flow(client):
    code, verifier, state = authorize_and_get_code(client)
    assert state == "st-123"

    resp = client.post("/token", data={
        "grant_type": "authorization_code", "client_id": "portal-app",
        "code": code, "code_verifier": verifier,
        "redirect_uri": "http://localhost:8000/callback",
    })
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["token_type"] == "Bearer"
    assert body["id_token"].count(".") == 2

    info = client.get("/userinfo", headers={"authorization": f"Bearer {body['access_token']}"})
    assert info.status_code == 200
    assert info.json()["sub"].startswith("usr_")


def test_authorization_code_single_use(client):
    code, verifier, _ = authorize_and_get_code(client)
    payload = {"grant_type": "authorization_code", "client_id": "portal-app",
               "code": code, "code_verifier": verifier,
               "redirect_uri": "http://localhost:8000/callback"}
    assert client.post("/token", data=payload).status_code == 200
    replay = client.post("/token", data=payload)
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"


def test_redirect_uri_must_be_registered(client):
    resp, _ = start_authorize(client, redirect_uri="https://evil.example.com/cb")
    assert resp.status_code == 400
    assert "未注册" in resp.text or resp.status_code == 400


def test_redirect_uri_prefix_trick_rejected(client):
    resp, _ = start_authorize(client, redirect_uri="http://localhost:8000/callback/../evil")
    assert resp.status_code == 400


def test_pkce_wrong_verifier_rejected(client):
    code, _, _ = authorize_and_get_code(client)
    resp = client.post("/token", data={
        "grant_type": "authorization_code", "client_id": "portal-app",
        "code": code, "code_verifier": "x" * 50,
        "redirect_uri": "http://localhost:8000/callback",
    })
    assert resp.status_code == 400


def test_pkce_required_for_public_client(client):
    verifier, challenge = pkce_pair()
    resp = client.get(
        f"/authorize?client_id=portal-app&redirect_uri=http://localhost:8000/callback"
        f"&response_type=code&scope=openid&state=s", follow_redirects=False)
    assert resp.status_code == 400


def test_implicit_flow_rejected(client):
    resp = client.get(
        "/authorize?client_id=portal-app&redirect_uri=http://localhost:8000/callback"
        "&response_type=token&scope=openid&code_challenge=" + "a" * 43,
        follow_redirects=False)
    assert resp.status_code == 400


def test_cas_service_must_be_registered(client):
    resp = client.get("/cas/login?service=https://attacker.example.com/", follow_redirects=False)
    assert resp.status_code == 400


def test_cas_ticket_is_single_use(client):
    full_login(client)
    service = CAS_SERVICE
    resp = client.get(f"/cas/login?service={service}", follow_redirects=False)
    assert resp.status_code == 303
    ticket = parse_qs(urlparse(resp.headers["location"]).query)["ticket"][0]

    ok = client.get(f"/cas/serviceValidate?service={service}&ticket={ticket}")
    assert "authenticationSuccess" in ok.text
    again = client.get(f"/cas/serviceValidate?service={service}&ticket={ticket}")
    assert "authenticationFailure" in again.text


def test_cas_ticket_bound_to_service(client):
    full_login(client)
    service = CAS_SERVICE
    resp = client.get(f"/cas/login?service={service}", follow_redirects=False)
    ticket = parse_qs(urlparse(resp.headers["location"]).query)["ticket"][0]
    # 用同一票据去换另一个（未注册的）service，必须失败
    other = client.get(f"/cas/serviceValidate?service=https://evil.example.com/&ticket={ticket}")
    assert "authenticationFailure" in other.text


def test_id_token_algorithm_confusion_rejected(client):
    from uaa.crypto import CryptoError, b64u_decode, b64u_encode, jwt_decode

    code, verifier, _ = authorize_and_get_code(client)
    body = client.post("/token", data={
        "grant_type": "authorization_code", "client_id": "portal-app",
        "code": code, "code_verifier": verifier,
        "redirect_uri": "http://localhost:8000/callback"}).json()

    header_b64, payload_b64, _ = body["id_token"].split(".")
    forged_header = b64u_encode(b'{"alg":"none","typ":"JWT"}')
    forged = f"{forged_header}.{payload_b64}."

    import pytest

    from .conftest import current_conn

    conn = current_conn(client.app)
    try:
        with pytest.raises(CryptoError):
            jwt_decode(forged, client.app.state.s.sig_keys)
    finally:
        conn.close()


def test_cas_rejects_idp_own_domain(client):
    """把统一认证自身域名注册成 service 必须被拒。

    这是「不登录也能借 WebVPN 探测 CAS」事故的唯一有效防线：事故根因不是写错代码，
    而是「把 IdP 加进白名单」在当时看起来完全合理。
    """
    import pytest

    from uaa import cas
    from uaa.errors import InvalidRequest

    from .conftest import current_conn

    conn = current_conn(client.app)
    try:
        self_host = client.app.state.s.self_hosts[0]
        for url in (f"https://{self_host}/cas/callback",
                    f"https://{self_host}@evil.example.com/cb",
                    f"https://sub.{self_host}/cb"):
            with pytest.raises(InvalidRequest):
                cas.register(conn, client.app.state.s, client_id="webvpn", service=url)
    finally:
        conn.close()


def test_cas_never_downgrades_aal(client):
    """接入方要求 AAL2 时，AAL1 会话既不能拿到票据，也不能靠参数绕过。"""
    from uaa import cas

    from .conftest import current_conn

    high = "https://webvpn.example.edu.cn/__cas/high"
    conn = current_conn(client.app)
    try:
        cas.register(conn, client.app.state.s, client_id="webvpn", service=high, aal_min=2)
    finally:
        conn.close()

    full_login(client)                        # 密码登录，AAL1

    r = client.get(f"/cas/login?service={high}", follow_redirects=False)
    assert r.status_code == 303
    assert "/step-up" in r.headers["location"]
    assert "need=2" in r.headers["location"]

    # 提权后仍不足时，必须明确拒绝而不是发一张低强度票据 —— 否则 aal_min 只是装饰
    r2 = client.get(f"/cas/login?retry=1&service={high}", follow_redirects=False)
    assert r2.status_code == 403
    assert r2.json()["error"] == "insufficient_aal"


def test_login_preserves_cas_context(client):
    """未登录访问 /cas/login，登录后必须回到 /cas/login 并最终拿到票据。

    回归：登录表单字段名是 `ctx`，而处理后端只读 `req`，导致上下文丢失、
    用户被扔到 /account，接入方永远收不到 ticket。
    """
    import re

    resp = client.get(f"/cas/login?service={CAS_SERVICE}", follow_redirects=False)
    assert resp.status_code == 303
    login_url = resp.headers["location"]
    assert "/login?req=" in login_url

    page = client.get(login_url)
    assert page.status_code == 200
    token = re.search(r'name="csrf_token"[^>]*value="([^"]*)"', page.text).group(1)
    ctx = re.search(r'name="ctx" value="([^"]*)"', page.text).group(1)

    posted = client.post("/login", data={"username": "alice", "password": PASSWORD,
                                         "csrf_token": token, "ctx": ctx},
                         follow_redirects=False)
    assert posted.status_code == 303
    assert "/cas/login" in posted.headers["location"], posted.headers["location"]

    final = client.get(posted.headers["location"], follow_redirects=False)
    assert final.status_code == 303
    assert "ticket=ST-" in final.headers["location"]
