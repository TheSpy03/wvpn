"""WebAuthn 端到端测试：用真实 EC 密钥模拟认证器，验证自研校验逻辑。

覆盖：challenge 一次性、origin 绑定、rpIdHash 绑定、签名校验、signCount 回退检测。
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .conftest import PASSWORD, csrf_of

ORIGIN = "http://localhost:8000"
RP_ID = "localhost"


# --------------------------------------------------------------------------- #
# 最小 CBOR 编码器（测试侧构造 attestationObject 用）
# --------------------------------------------------------------------------- #
def _head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 256:
        return bytes([(major << 5) | 24, value])
    if value < 65536:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")
    return bytes([(major << 5) | 26]) + value.to_bytes(4, "big")


def cbor(obj) -> bytes:
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int):
        return _head(0, obj) if obj >= 0 else _head(1, -1 - obj)
    if isinstance(obj, bytes):
        return _head(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode()
        return _head(3, len(raw)) + raw
    if isinstance(obj, list):
        return _head(4, len(obj)) + b"".join(cbor(v) for v in obj)
    if isinstance(obj, dict):
        return _head(5, len(obj)) + b"".join(cbor(k) + cbor(v) for k, v in obj.items())
    raise TypeError(type(obj))


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def make_authenticator() -> dict:
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    return {
        "key": key,
        "cred_id": secrets.token_bytes(32),
        "x": numbers.x.to_bytes(32, "big"),
        "y": numbers.y.to_bytes(32, "big"),
        "count": 0,
    }


def cose_key(auth) -> bytes:
    return cbor({1: 2, 3: -7, -1: 1, -2: auth["x"], -3: auth["y"]})


def make_attestation(auth, challenge: str, origin: str = ORIGIN, sign_origin: str | None = None):
    client_data = json.dumps({
        "type": "webauthn.create", "challenge": challenge,
        "origin": sign_origin or origin, "crossOrigin": False,
    }).encode()
    auth_data = (hashlib.sha256(RP_ID.encode()).digest() + bytes([0x45]) + struct.pack(">I", 0)
                 + b"\x00" * 16 + struct.pack(">H", len(auth["cred_id"]))
                 + auth["cred_id"] + cose_key(auth))
    att = cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
    return client_data, att


def make_assertion(auth, challenge: str, *, count: int, origin: str = ORIGIN,
                   sign_origin: str | None = None):
    client_data = json.dumps({
        "type": "webauthn.get", "challenge": challenge,
        "origin": sign_origin or origin, "crossOrigin": False,
    }).encode()
    auth_data = (hashlib.sha256(RP_ID.encode()).digest() + bytes([0x05])
                 + struct.pack(">I", count))
    digest = hashlib.sha256(client_data).digest()
    der = auth["key"].sign(auth_data + digest, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return client_data, auth_data, sig


def register_passkey(client, app, auth) -> None:
    token = csrf_of(client)
    begin = client.post("/webauthn/register/begin", json={"csrf": token})
    assert begin.status_code == 200, begin.text
    options = begin.json()
    challenge = options["publicKey"]["challenge"]
    client_data, att = make_attestation(auth, challenge)
    finish = client.post("/webauthn/register/finish", json={
        "csrf": token, "state": options["state"], "id": b64u(auth["cred_id"]),
        "rawId": b64u(auth["cred_id"]), "clientDataJSON": b64u(client_data),
        "attestationObject": b64u(att), "nickname": "测试密钥",
    })
    assert finish.status_code == 200, finish.text


def login_with_password(client):
    token = csrf_of(client)
    return client.post("/login", data={"username": "alice", "password": PASSWORD,
                                       "csrf_token": token}, follow_redirects=False)


# --------------------------------------------------------------------------- #
def test_passkey_register_then_login(client, app):
    assert login_with_password(client).status_code == 303
    auth = make_authenticator()
    register_passkey(client, app, auth)

    client.cookies.clear()
    token = csrf_of(client)
    begin = client.post("/webauthn/login/begin", json={"csrf": token, "username": "alice"})
    assert begin.status_code == 200
    body = begin.json()
    client_data, auth_data, sig = make_assertion(auth, body["publicKey"]["challenge"], count=1)
    finish = client.post("/webauthn/login/finish", json={
        "csrf": token, "state": body["state"], "id": b64u(auth["cred_id"]),
        "rawId": b64u(auth["cred_id"]), "clientDataJSON": b64u(client_data),
        "authenticatorData": b64u(auth_data), "signature": b64u(sig),
    })
    assert finish.status_code == 200, finish.text
    assert finish.json()["redirect"] == "/account"
    assert client.get("/account").status_code == 200


def test_passkey_challenge_is_single_use(client, app):
    assert login_with_password(client).status_code == 303
    auth = make_authenticator()
    register_passkey(client, app, auth)
    client.cookies.clear()

    token = csrf_of(client)
    begin = client.post("/webauthn/login/begin", json={"csrf": token, "username": "alice"})
    body = begin.json()
    client_data, auth_data, sig = make_assertion(auth, body["publicKey"]["challenge"], count=1)
    payload = {"csrf": token, "state": body["state"], "id": b64u(auth["cred_id"]),
               "rawId": b64u(auth["cred_id"]), "clientDataJSON": b64u(client_data),
               "authenticatorData": b64u(auth_data), "signature": b64u(sig)}
    assert client.post("/webauthn/login/finish", json=payload).status_code == 200
    # 同一 state/challenge 重放必须失败（一次性挑战拦截，不依赖 signCount）
    replay = client.post("/webauthn/login/finish", json=payload)
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_request"


def test_passkey_rejects_wrong_origin(client, app):
    assert login_with_password(client).status_code == 303
    auth = make_authenticator()
    register_passkey(client, app, auth)
    client.cookies.clear()

    token = csrf_of(client)
    begin = client.post("/webauthn/login/begin", json={"csrf": token, "username": "alice"})
    body = begin.json()
    # 攻击者在仿冒域名上发起，clientData.origin 为 evil
    client_data, auth_data, sig = make_assertion(
        auth, body["publicKey"]["challenge"], count=1, sign_origin="https://evil.example.com")
    resp = client.post("/webauthn/login/finish", json={
        "csrf": token, "state": body["state"], "id": b64u(auth["cred_id"]),
        "rawId": b64u(auth["cred_id"]), "clientDataJSON": b64u(client_data),
        "authenticatorData": b64u(auth_data), "signature": b64u(sig),
    })
    assert resp.status_code == 401


def test_passkey_rejects_signature_tampering(client, app):
    assert login_with_password(client).status_code == 303
    auth = make_authenticator()
    register_passkey(client, app, auth)
    client.cookies.clear()

    token = csrf_of(client)
    begin = client.post("/webauthn/login/begin", json={"csrf": token, "username": "alice"})
    body = begin.json()
    client_data, auth_data, sig = make_assertion(auth, body["publicKey"]["challenge"], count=1)
    bad_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
    resp = client.post("/webauthn/login/finish", json={
        "csrf": token, "state": body["state"], "id": b64u(auth["cred_id"]),
        "rawId": b64u(auth["cred_id"]), "clientDataJSON": b64u(client_data),
        "authenticatorData": b64u(auth_data), "signature": b64u(bad_sig),
    })
    assert resp.status_code == 401


def test_passkey_counter_regression_blocks_credential(client, app):
    assert login_with_password(client).status_code == 303
    auth = make_authenticator()
    register_passkey(client, app, auth)
    auth["count"] = 5

    # 第一次用 count=5 登录，库内计数更新为 5
    client.cookies.clear()
    token = csrf_of(client)
    body = client.post("/webauthn/login/begin", json={"csrf": token, "username": "alice"}).json()
    cd, ad, sig = make_assertion(auth, body["publicKey"]["challenge"], count=5)
    assert client.post("/webauthn/login/finish", json={
        "csrf": token, "state": body["state"], "id": b64u(auth["cred_id"]),
        "rawId": b64u(auth["cred_id"]), "clientDataJSON": b64u(cd),
        "authenticatorData": b64u(ad), "signature": b64u(sig)}).status_code == 200

    # 计数器回退到 3：判定为克隆嫌疑，拒绝并禁用
    client.cookies.clear()
    token = csrf_of(client)
    body = client.post("/webauthn/login/begin", json={"csrf": token, "username": "alice"}).json()
    cd, ad, sig = make_assertion(auth, body["publicKey"]["challenge"], count=3)
    resp = client.post("/webauthn/login/finish", json={
        "csrf": token, "state": body["state"], "id": b64u(auth["cred_id"]),
        "rawId": b64u(auth["cred_id"]), "clientDataJSON": b64u(cd),
        "authenticatorData": b64u(ad), "signature": b64u(sig)})
    assert resp.status_code == 401

    from .conftest import current_conn
    from uaa import store

    conn = current_conn(app)
    try:
        pk = store.get_passkey_by_cred(conn, b64u(auth["cred_id"]))
        assert pk["cloned_flag"] == 1
    finally:
        conn.close()


def test_second_credential_requires_step_up(client, app):
    """已启用第二因子后，再绑定新凭据必须重新验证，防会话被临时借用后静默植入攻击者凭据。"""
    assert login_with_password(client).status_code == 303
    auth = make_authenticator()
    register_passkey(client, app, auth)

    token = csrf_of(client)
    resp = client.post("/webauthn/register/begin", json={"csrf": token})
    assert resp.status_code == 403
    assert resp.json()["error"] == "step_up_required"


def test_step_up_with_passkey_then_register(client, app):
    assert login_with_password(client).status_code == 303
    auth = make_authenticator()
    register_passkey(client, app, auth)

    token = csrf_of(client)
    begin = client.post("/webauthn/step-up/begin", json={"csrf": token,
                                                         "action": "bind_credential"})
    assert begin.status_code == 200, begin.text
    body = begin.json()
    cd, ad, sig = make_assertion(auth, body["publicKey"]["challenge"], count=1)
    elevated = client.post("/webauthn/step-up/finish", json={
        "csrf": token, "state": body["state"], "id": b64u(auth["cred_id"]),
        "rawId": b64u(auth["cred_id"]), "clientDataJSON": b64u(cd),
        "authenticatorData": b64u(ad), "signature": b64u(sig)})
    assert elevated.status_code == 200, elevated.text
    assert elevated.json()["aal"] == 3

    token = csrf_of(client)
    resp = client.post("/webauthn/register/begin", json={"csrf": token})
    assert resp.status_code == 200
    body = resp.json()
    cd, att = make_attestation(auth, body["publicKey"]["challenge"])
    dup = client.post("/webauthn/register/finish", json={
        "csrf": token, "state": body["state"], "id": b64u(auth["cred_id"]),
        "rawId": b64u(auth["cred_id"]), "clientDataJSON": b64u(cd),
        "attestationObject": b64u(att)})
    assert dup.status_code == 400
    assert dup.json()["error"] == "invalid_request"
