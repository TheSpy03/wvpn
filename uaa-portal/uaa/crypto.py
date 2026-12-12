"""密码学原语：JWT 签名/验签、AEAD 加密、令牌哈希。

设计约束（针对调研中发现的失效模式）：
1. 禁止硬编码密钥：密钥来自 KMS/环境变量或受权限保护的密钥文件，启动即校验强度。
2. 禁止 alg confusion：验签时 alg 必须与 kid 绑定的算法严格一致，且只接受白名单算法。
3. 禁止把「加密」当「访问控制」：密文只用于保护存储，不作为鉴权凭据。
4. 所有令牌在库里只存哈希，泄露数据库无法重放。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CryptoError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# 编码工具
# --------------------------------------------------------------------------- #
def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def b64u_decode(text: str) -> bytes:
    if not isinstance(text, str):
        raise CryptoError("base64url 输入类型错误")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def hash_token(token: str) -> str:
    """令牌入库前的一向哈希。用 blake2b 而非裸 sha256：无长度扩展问题，速度快。"""
    return hashlib.blake2b(token.encode(), digest_size=32, person=b"uaa-token").hexdigest()


def hmac_hex(key: bytes, msg: str) -> str:
    return hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()


def ct_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def new_id(prefix: str = "") -> str:
    return f"{prefix}{secrets.token_urlsafe(18)}"


# --------------------------------------------------------------------------- #
# 对称加密（敏感字段：TOTP 种子、手机号、邮箱、待改绑值）
# AAD 绑定「用途 + 记录标识」，防止把 A 用户的密文搬到 B 用户行上
# --------------------------------------------------------------------------- #
def aead_encrypt(key: bytes, plaintext: str, *, aad: str, kid: str = "enc-1") -> str:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode(), aad.encode())
    return f"{kid}:{b64u_encode(nonce + ct)}"


def aead_decrypt(key: bytes, blob: str, *, aad: str) -> str:
    try:
        kid, payload = blob.split(":", 1)
    except ValueError as exc:
        raise CryptoError("密文格式非法") from exc
    raw = b64u_decode(payload)
    if len(raw) < 13:
        raise CryptoError("密文长度非法")
    try:
        return AESGCM(key).decrypt(raw[:12], raw[12:], aad.encode()).decode()
    except InvalidSignature as exc:  # AESGCM 认证失败在部分版本抛 InvalidSignature
        raise CryptoError(f"密文认证失败（kid={kid}）") from exc
    except Exception as exc:
        raise CryptoError(f"密文认证失败（kid={kid}）") from exc


# --------------------------------------------------------------------------- #
# 签名密钥管理
# --------------------------------------------------------------------------- #
_ALLOWED_SIG_ALGS = {"ES256", "HS256"}


def _gen_es256() -> tuple[object, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return key, pem


def _load_key(pem: str, alg: str):
    if alg == "HS256":
        # 对称密钥以 base64url 存放，长度至少 32 字节
        raw = b64u_decode(pem)
        if len(raw) < 32:
            raise CryptoError("HS256 密钥长度不足 32 字节")
        return raw
    key = serialization.load_pem_private_key(pem.encode(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise CryptoError("签名密钥类型与 alg 不匹配")
    return key


def load_or_create_sig_keys(*, env: str) -> tuple[list[dict], str]:
    """加载或生成签名密钥。返回 (keys, active_kid)。

    密钥文件默认 ./keys/uaa_sig_keys.json，权限应为 0600；生产环境建议改为从 KMS 拉取。
    """
    path = Path(os.environ.get("UAA_SIG_KEYS_FILE", "./keys/uaa_sig_keys.json"))
    data: dict
    if path.exists():
        data = json.loads(path.read_text())
    else:
        if env == "prod" and not os.environ.get("UAA_ALLOW_GENERATE_KEYS"):
            raise ConfigError_prod()
        kid = f"sig-{int(time.time())}"
        key, pem = _gen_es256()
        data = {"active": kid, "keys": [{"kid": kid, "alg": "ES256", "pem": pem,
                                        "status": "active", "created_at": int(time.time())}]}
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        print(f"[crypto][WARN] 已生成新的签名密钥 {kid} -> {path}，请妥善备份", file=sys.stderr)

    keys: list[dict] = []
    for item in data["keys"]:
        if item.get("status") == "revoked":
            continue
        alg = item["alg"]
        if alg not in _ALLOWED_SIG_ALGS:
            raise CryptoError(f"不支持的签名算法 {alg}")
        keys.append({"kid": item["kid"], "alg": alg, "key": _load_key(item["pem"], alg)})
    if not keys:
        raise CryptoError("没有可用的签名密钥")
    return keys, data["active"]


def ConfigError_prod() -> RuntimeError:
    from .config import ConfigError

    return ConfigError("生产环境不得自动生成签名密钥，请预置 UAA_SIG_KEYS_FILE 或接入 KMS")


def rotate_sig_key() -> str:
    """生成新密钥并置为 active；旧密钥保留用于验签（retiring）。"""
    path = Path(os.environ.get("UAA_SIG_KEYS_FILE", "./keys/uaa_sig_keys.json"))
    data = json.loads(path.read_text()) if path.exists() else {"active": None, "keys": []}
    kid = f"sig-{int(time.time())}-{secrets.token_hex(2)}"
    _, pem = _gen_es256()
    for item in data["keys"]:
        if item.get("status") == "active":
            item["status"] = "retiring"
            item["retired_at"] = int(time.time())
    data["keys"].append({"kid": kid, "alg": "ES256", "pem": pem,
                         "status": "active", "created_at": int(time.time())})
    data["active"] = kid
    path.write_text(json.dumps(data, indent=2))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return kid


def public_jwks(keys: list[dict]) -> dict:
    """输出 JWKS，供 RP 离线验签。对称密钥绝不出现在 JWKS 中。"""
    out = []
    for item in keys:
        if item["alg"] != "ES256":
            continue
        pub = item["key"].public_key().public_numbers()
        out.append({
            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": item["kid"],
            "x": b64u_encode(pub.x.to_bytes(32, "big")),
            "y": b64u_encode(pub.y.to_bytes(32, "big")),
        })
    return {"keys": out}


# --------------------------------------------------------------------------- #
# 精简 JWT（只实现安全所需子集，避免库默认行为带来的算法混淆）
# --------------------------------------------------------------------------- #
def _sig_bytes(der_sig: bytes) -> bytes:
    r, s = decode_dss_signature(der_sig)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _der_bytes(raw_sig: bytes) -> bytes:
    if len(raw_sig) != 64:
        raise CryptoError("ES256 签名长度非法")
    return encode_dss_signature(int.from_bytes(raw_sig[:32], "big"),
                                int.from_bytes(raw_sig[32:], "big"))


def jwt_encode(payload: dict, *, kid: str, alg: str, key) -> str:
    header = {"alg": alg, "kid": kid, "typ": "JWT"}
    h = b64u_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    p = b64u_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    signing_input = f"{h}.{p}".encode()
    if alg == "HS256":
        sig = hmac.new(key, signing_input, hashlib.sha256).digest()
    elif alg == "ES256":
        sig = _sig_bytes(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    else:
        raise CryptoError(f"不支持的签名算法 {alg}")
    return f"{h}.{p}.{b64u_encode(sig)}"


def jwt_decode(token: str, keys: list[dict], *, allowed_algs=("ES256",),
               leeway: int = 30) -> dict:
    """严格验签：kid 必须存在、alg 必须与密钥绑定一致、必须属于白名单。"""
    parts = token.split(".")
    if len(parts) != 3:
        raise CryptoError("令牌格式非法")
    h_b64, p_b64, s_b64 = parts
    try:
        header = json.loads(b64u_decode(h_b64))
        payload = json.loads(b64u_decode(p_b64))
        sig = b64u_decode(s_b64)
    except Exception as exc:
        raise CryptoError("令牌解码失败") from exc

    alg = header.get("alg")
    kid = header.get("kid")
    if alg not in allowed_algs or alg not in _ALLOWED_SIG_ALGS:
        raise CryptoError("签名算法不在白名单")
    if header.get("typ") not in (None, "JWT"):
        raise CryptoError("typ 非法")

    matched = [k for k in keys if k["kid"] == kid]
    if not matched:
        raise CryptoError("未知 kid")
    key_entry = matched[0]
    if key_entry["alg"] != alg:          # 关键：alg 与密钥类型强绑定
        raise CryptoError("alg 与密钥不匹配")

    signing_input = f"{h_b64}.{p_b64}".encode()
    if alg == "HS256":
        expect = hmac.new(key_entry["key"], signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(expect, sig):
            raise CryptoError("签名校验失败")
    else:
        try:
            key_entry["key"].public_key().verify(_der_bytes(sig), signing_input,
                                                 ec.ECDSA(hashes.SHA256()))
        except InvalidSignature as exc:
            raise CryptoError("签名校验失败") from exc
        except Exception as exc:
            raise CryptoError("签名校验失败") from exc

    now = int(time.time())
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp + leeway < now:
        raise CryptoError("令牌已过期")
    nbf = payload.get("nbf")
    if isinstance(nbf, int) and nbf > now + leeway:
        raise CryptoError("令牌尚未生效")
    return payload
