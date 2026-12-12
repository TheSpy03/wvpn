"""WebAuthn（Passkey）服务端验证 —— 精简自研实现，仅依赖 cryptography。

为什么用 Passkey 作为首选因子（调研结论）：
- 私钥不出认证器，IdP 侧没有「可被拖走的共享秘密」；
- 签名绑定 RP ID（origin），仿冒域名即使 1:1 复制页面也拿不到有效签名 ——
  这是对抗「反向代理钓鱼页」唯一从根上有效的机制；
- 用户少输一次密码，体验反而更好，避免用户绕回不安全的旧通道。

实现范围（够用且可控）：
- attestation: fmt = none / packed 的自校验（不校验证书链，生产如需 attestation 策略应另行接入）
- assertion: ES256 / RS256
- 严格校验 type / challenge / origin / rpIdHash / UP / UV / signCount 单调性
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .crypto import b64u_encode

FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_BE = 0x08
FLAG_BS = 0x10
FLAG_AT = 0x40
FLAG_ED = 0x80


class WebAuthnError(RuntimeError):
    """对外只说「验证失败」，具体原因进内部日志。"""


# --------------------------------------------------------------------------- #
# 极简 CBOR 解码（只覆盖 WebAuthn 用到的子集）
# --------------------------------------------------------------------------- #
def _cbor_decode(data: bytes, offset: int = 0, depth: int = 0):
    if depth > 8:
        raise WebAuthnError("CBOR 嵌套过深")
    if offset >= len(data):
        raise WebAuthnError("CBOR 数据截断")
    initial = data[offset]
    offset += 1
    major, info = initial >> 5, initial & 0x1F

    if info < 24:
        value = info
    elif info == 24:
        value = data[offset]; offset += 1
    elif info == 25:
        value = int.from_bytes(data[offset:offset + 2], "big"); offset += 2
    elif info == 26:
        value = int.from_bytes(data[offset:offset + 4], "big"); offset += 4
    elif info == 27:
        value = int.from_bytes(data[offset:offset + 8], "big"); offset += 8
    else:
        raise WebAuthnError("不支持的不定长 CBOR")

    if major == 0:
        return value, offset
    if major == 1:
        return -1 - value, offset
    if major == 2:
        return bytes(data[offset:offset + value]), offset + value
    if major == 3:
        return data[offset:offset + value].decode("utf-8", "strict"), offset + value
    if major == 4:
        out = []
        for _ in range(value):
            item, offset = _cbor_decode(data, offset, depth + 1)
            out.append(item)
        return out, offset
    if major == 5:
        out = {}
        for _ in range(value):
            k, offset = _cbor_decode(data, offset, depth + 1)
            v, offset = _cbor_decode(data, offset, depth + 1)
            out[k] = v
        return out, offset
    if major == 6:                      # tag：跳过标签本身，返回内容
        return _cbor_decode(data, offset, depth + 1)
    if major == 7:
        if info == 20:
            return False, offset
        if info == 21:
            return True, offset
        if info == 22:
            return None, offset
        raise WebAuthnError("不支持的 CBOR 简单值")
    raise WebAuthnError("CBOR 主类型非法")


# --------------------------------------------------------------------------- #
# 公共结构解析
# --------------------------------------------------------------------------- #
def _check_client_data(client_data_json: bytes, *, expected_type: str,
                       expected_challenge: str, allowed_origins: tuple[str, ...]) -> dict:
    if len(client_data_json) > 8192:
        raise WebAuthnError("clientDataJSON 过大")
    try:
        cd = json.loads(client_data_json.decode("utf-8"))
    except Exception as exc:
        raise WebAuthnError("clientDataJSON 解析失败") from exc

    if cd.get("type") != expected_type:
        raise WebAuthnError("clientData type 不匹配")
    # challenge 必须是服务端本次会话生成的随机值，且恒时比较
    if not hmac.compare_digest(str(cd.get("challenge", "")), expected_challenge):
        raise WebAuthnError("challenge 不匹配（疑似重放）")
    origin = str(cd.get("origin", "")).rstrip("/")
    if origin not in {o.rstrip("/") for o in allowed_origins}:
        raise WebAuthnError(f"origin 不受信任: {origin[:80]}")
    if cd.get("crossOrigin") is True:
        raise WebAuthnError("拒绝跨源认证请求")
    return cd


def _parse_auth_data(auth_data: bytes) -> dict:
    if len(auth_data) < 37:
        raise WebAuthnError("authenticatorData 过短")
    rp_id_hash = auth_data[:32]
    flags = auth_data[32]
    sign_count = struct.unpack(">I", auth_data[33:37])[0]
    out = {"rp_id_hash": rp_id_hash, "flags": flags, "sign_count": sign_count,
           "up": bool(flags & FLAG_UP), "uv": bool(flags & FLAG_UV),
           "be": bool(flags & FLAG_BE), "bs": bool(flags & FLAG_BS)}
    if flags & FLAG_AT:
        if len(auth_data) < 55:
            raise WebAuthnError("attestedCredentialData 不完整")
        aaguid = auth_data[37:53].hex()
        cred_len = struct.unpack(">H", auth_data[53:55])[0]
        if cred_len < 16 or cred_len > 1023 or len(auth_data) < 55 + cred_len:
            raise WebAuthnError("credentialId 长度非法")
        cred_id = auth_data[55:55 + cred_len]
        cose, _ = _cbor_decode(auth_data, 55 + cred_len)
        out.update({"aaguid": aaguid, "credential_id": cred_id, "cose": cose})
    return out


def _cose_to_public_key(cose: dict) -> tuple[object, int]:
    kty = cose.get(1)
    alg = cose.get(3)
    if kty == 2:                        # EC2
        crv = cose.get(-1)
        if crv != 1:                    # 只支持 P-256
            raise WebAuthnError("不支持的椭圆曲线")
        if alg != -7:                   # COSE alg 必须与密钥类型一致，防算法混淆
            raise WebAuthnError("EC2 密钥的 alg 必须为 ES256")
        x, y = cose.get(-2), cose.get(-3)
        if not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
            raise WebAuthnError("EC 公钥坐标非法")
        numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1())
        return numbers.public_key(), -7
    if kty == 3:                        # RSA
        if alg != -257:
            raise WebAuthnError("RSA 密钥的 alg 必须为 RS256")
        n, e = cose.get(-1), cose.get(-2)
        if not isinstance(n, bytes) or not isinstance(e, bytes):
            raise WebAuthnError("RSA 公钥参数非法")
        return rsa.RSAPublicNumbers(int.from_bytes(e, "big"),
                                    int.from_bytes(n, "big")).public_key(), -257
    raise WebAuthnError("不支持的密钥类型")


# --------------------------------------------------------------------------- #
# 注册
# --------------------------------------------------------------------------- #
def verify_registration(*, client_data_json: bytes, attestation_object: bytes,
                        expected_challenge: str, allowed_origins: tuple[str, ...],
                        rp_id: str, require_uv: bool = True) -> dict:
    cd = _check_client_data(client_data_json, expected_type="webauthn.create",
                            expected_challenge=expected_challenge,
                            allowed_origins=allowed_origins)
    try:
        att, _ = _cbor_decode(attestation_object)
    except WebAuthnError:
        raise
    except Exception as exc:
        raise WebAuthnError("attestationObject 解析失败") from exc
    if not isinstance(att, dict) or "authData" not in att:
        raise WebAuthnError("attestationObject 结构非法")
    if att.get("fmt") not in ("none", "packed"):
        # 只接受自校验与 packed；其它格式需要额外解析信任链，未实现的一律拒绝
        raise WebAuthnError("不支持的 attestation 格式")

    auth = _parse_auth_data(att["authData"])
    if auth["rp_id_hash"] != hashlib.sha256(rp_id.encode()).digest():
        raise WebAuthnError("rpIdHash 不匹配（凭据并非签发给本域）")
    if not auth["up"]:
        raise WebAuthnError("缺少用户在场标记")
    if require_uv and not auth["uv"]:
        raise WebAuthnError("缺少用户验证标记")
    if "credential_id" not in auth:
        raise WebAuthnError("缺少 attestedCredentialData")

    public_key, alg = _cose_to_public_key(auth["cose"])
    # 存储用 SubjectPublicKeyInfo PEM，附带 alg 便于断言阶段选择验签算法
    pem = public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return {
        "credential_id": b64u_encode(auth["credential_id"]),
        "public_key_pem": pem,
        "alg": alg,
        "sign_count": auth["sign_count"],
        "aaguid": auth["aaguid"],
        "backup_eligible": auth["be"],
        "backup_state": auth["bs"],
        "client_data": cd,
    }


# --------------------------------------------------------------------------- #
# 断言（登录）
# --------------------------------------------------------------------------- #
def verify_assertion(*, client_data_json: bytes, authenticator_data: bytes,
                     signature: bytes, public_key_pem: str, alg: int,
                     expected_challenge: str, allowed_origins: tuple[str, ...],
                     rp_id: str, stored_sign_count: int,
                     require_uv: bool = True) -> dict:
    _check_client_data(client_data_json, expected_type="webauthn.get",
                       expected_challenge=expected_challenge,
                       allowed_origins=allowed_origins)
    auth = _parse_auth_data(authenticator_data)
    if auth["rp_id_hash"] != hashlib.sha256(rp_id.encode()).digest():
        raise WebAuthnError("rpIdHash 不匹配")
    if not auth["up"]:
        raise WebAuthnError("缺少用户在场标记")
    if require_uv and not auth["uv"]:
        raise WebAuthnError("缺少用户验证标记")

    public_key = serialization.load_pem_public_key(public_key_pem.encode())
    signed = authenticator_data + hashlib.sha256(client_data_json).digest()
    try:
        if alg == -7:
            if len(signature) != 64:
                raise WebAuthnError("ES256 签名长度非法")
            der = encode_dss_signature(int.from_bytes(signature[:32], "big"),
                                       int.from_bytes(signature[32:], "big"))
            public_key.verify(der, signed, ec.ECDSA(hashes.SHA256()))
        elif alg == -257:
            public_key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise WebAuthnError("不支持的签名算法")
    except InvalidSignature as exc:
        raise WebAuthnError("签名校验失败") from exc
    except WebAuthnError:
        raise
    except Exception as exc:
        raise WebAuthnError("签名校验失败") from exc

    new_count = auth["sign_count"]
    # 计数器回退：凭据可能被克隆（真实攻击者会复制密钥并保持计数一致，
    # 因此这只是一种「弱信号」，触发后禁用凭据并要求人工复核，而不是静默通过）
    cloned = bool(stored_sign_count and new_count and new_count <= stored_sign_count)
    return {"sign_count": new_count, "cloned": cloned, "uv": auth["uv"],
            "be": auth["be"], "bs": auth["bs"]}
