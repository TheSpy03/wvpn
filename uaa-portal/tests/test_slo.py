"""单点登出签名（SLO）的回归测试。

这里的重点不是「函数能跑」，而是**两侧口径一致**：签名算法在
`uaa-portal/uaa/slo.py` 与 `webvpn-gateway/webvpn/slo.py` 各写了一遍，
它们必须逐字节相同。用固定向量把这件事钉住 —— 谁改错一边，两边都会红。
"""
from __future__ import annotations

import time

import pytest

from uaa import slo

SECRET = b"0123456789abcdef0123456789abcdef"
# 由 SECRET + "alice|1700000000" 计算得出，另有网关侧同名用例断言同一值
KNOWN_SIG = "a5a451d9996dd0e4930492cd782c54ff03ac09c69dc73c9691052eb1b5adcbe7"


def test_signature_vector():
    assert slo.sign(SECRET, "alice", 1700000000) == KNOWN_SIG
    assert slo.sign(SECRET, "alice", "1700000000") == KNOWN_SIG


def test_verify_accepts_fresh_signature():
    ts = int(time.time())
    sig = slo.sign(SECRET, "alice", ts)
    assert slo.verify(SECRET, "alice", ts, sig)


def test_verify_rejects_tampering():
    ts = int(time.time())
    sig = slo.sign(SECRET, "alice", ts)
    assert not slo.verify(SECRET, "bob", ts, sig)          # 换人
    assert not slo.verify(SECRET, "alice", ts + 1, sig)    # 换时间
    assert not slo.verify(SECRET, "alice", ts, sig[:-1] + "0")


def test_verify_rejects_stale_signature():
    old = int(time.time()) - slo.WINDOW - 10
    assert not slo.verify(SECRET, "alice", old, slo.sign(SECRET, "alice", old))


def test_verify_without_secret_never_passes():
    # 未配置密钥时必须拒绝，而不是「大家都通过」—— 缺省值最容易出这种反向事故
    assert not slo.verify(None, "alice", int(time.time()), "whatever")
    assert not slo.verify(b"", "alice", int(time.time()), "whatever")


def test_notify_is_noop_when_not_configured():
    class S:
        vpn_slo_url = ""
        slo_secret = None

    ok, why = slo.notify_vpn(S(), "alice")
    assert (ok, why) == (False, "not_configured")


def test_notify_never_raises_on_network_error():
    class S:
        vpn_slo_url = "http://127.0.0.1:1/__gw/slo"   # 必然拒绝连接
        slo_secret = SECRET

    ok, why = slo.notify_vpn(S(), "alice", timeout=1.0)
    assert ok is False
    assert why.startswith(("ConnectError", "ConnectTimeout", "HTTPError", "ProxyError")) \
        or ":" in why


@pytest.mark.parametrize("bad_ts", ["abc", "", None])
def test_verify_rejects_non_numeric_ts(bad_ts):
    assert not slo.verify(SECRET, "alice", bad_ts, "deadbeef")
