"""单点登出（SLO）在网关侧的回归测试。

签名算法与 `uaa-portal/uaa/slo.py` 是同一份约定，两边各写一次。
下面用**同一个固定向量**把它钉住：谁改错一边，两边的测试都会红。
"""
from __future__ import annotations

import base64
import time

from fastapi.testclient import TestClient

from webvpn import slo

from .conftest import GATEWAY_HOST, build_app, login, make_settings

SECRET = b"0123456789abcdef0123456789abcdef"
KNOWN_SIG = "a5a451d9996dd0e4930492cd782c54ff03ac09c69dc73c9691052eb1b5adcbe7"
B64 = base64.urlsafe_b64encode(SECRET).decode().rstrip("=")


def test_signature_matches_idp_side():
    assert slo.sign(SECRET, "alice", 1700000000) == KNOWN_SIG
    assert slo.verify(SECRET, "alice", 1700000000, KNOWN_SIG, now=1700000000)


def test_logout_url_carries_signed_params():
    url = slo.logout_url("http://idp.test/logout/complete", SECRET, "alice")
    assert url.startswith("http://idp.test/logout/complete?")
    assert "uid=alice" in url and "sig=" in url


def test_logout_url_empty_when_not_configured():
    assert slo.logout_url("", SECRET, "alice") == ""
    assert slo.logout_url("http://idp.test/x", None, "alice") == ""


def _app_with_slo(monkeypatch, tmp_path, upstream_port, idp_port):
    st = make_settings(monkeypatch, tmp_path, upstream_port, idp_port,
                       extra_env={"VPN_SLO_SECRET": B64,
                                  "VPN_UAA_LOGOUT_URL": "http://idp.test/logout/complete"})
    return st, build_app(st, upstream_port)


def test_slo_endpoint_revokes_all_user_sessions(monkeypatch, tmp_path,
                                                upstream_port, idp_port):
    st, application = _app_with_slo(monkeypatch, tmp_path, upstream_port, idp_port)
    with TestClient(application, base_url=f"http://{GATEWAY_HOST}") as c:
        login(c)
        assert c.get("/").status_code == 200

        ts = int(time.time())
        r = c.post("/__gw/slo", json={"user_id": "alice", "ts": str(ts),
                                      "sig": slo.sign(SECRET, "alice", ts)})
        assert r.status_code == 200, r.text
        assert r.json()["revoked"] >= 1
        # 会话被撤销后，门户必须重新要求登录 —— 这正是「真的退出了」的判据
        assert c.get("/", follow_redirects=False).status_code == 303


def test_slo_endpoint_rejects_forged_signature(monkeypatch, tmp_path,
                                               upstream_port, idp_port):
    st, application = _app_with_slo(monkeypatch, tmp_path, upstream_port, idp_port)
    with TestClient(application, base_url=f"http://{GATEWAY_HOST}") as c:
        login(c)
        ts = int(time.time())
        forged = c.post("/__gw/slo", json={"user_id": "alice", "ts": str(ts), "sig": "0" * 64})
        assert forged.status_code == 403
        # 攻击者不能借这个口把人踢下线
        assert c.get("/").status_code == 200


def test_slo_endpoint_rejects_stale_timestamp(monkeypatch, tmp_path,
                                              upstream_port, idp_port):
    st, application = _app_with_slo(monkeypatch, tmp_path, upstream_port, idp_port)
    old = int(time.time()) - slo.WINDOW - 60
    with TestClient(application, base_url=f"http://{GATEWAY_HOST}") as c:
        r = c.post("/__gw/slo", json={"user_id": "alice", "ts": str(old),
                                      "sig": slo.sign(SECRET, "alice", old)})
        assert r.status_code == 403


def test_portal_logout_sends_browser_to_idp(monkeypatch, tmp_path,
                                            upstream_port, idp_port):
    """门户点退出：本地会话撤销，且浏览器被送去 IdP 完成另一半。

    只撤本地会话是「退一半」—— 用户回到站点，CAS 会静默再放他进来。
    """
    import re

    st, application = _app_with_slo(monkeypatch, tmp_path, upstream_port, idp_port)
    with TestClient(application, base_url=f"http://{GATEWAY_HOST}") as c:
        login(c)
        page = c.get("/").text
        m = re.search(r'name="csrf" value="([^"]+)"', page)
        assert m, "门户页里应带 csrf"
        r = c.post("/__gw/logout", data={"csrf": m.group(1)}, follow_redirects=False)
        assert r.status_code == 303
        loc = r.headers["location"]
        assert loc.startswith("http://idp.test/logout/complete?"), loc
        assert "uid=alice" in loc and "sig=" in loc


def test_audit_page_requires_admin(monkeypatch, tmp_path, upstream_port, idp_port):
    st, application = _app_with_slo(monkeypatch, tmp_path, upstream_port, idp_port)
    with TestClient(application, base_url=f"http://{GATEWAY_HOST}") as c:
        login(c)   # 普通用户 alice
        r = c.get("/__gw/audit")
        assert r.status_code == 403


def test_audit_page_visible_for_admin(monkeypatch, tmp_path, upstream_port, idp_port):
    monkeypatch.setenv("UAA_ADMINS", "alice")   # 把测试用户临时提成管理员
    st, application = _app_with_slo(monkeypatch, tmp_path, upstream_port, idp_port)
    with TestClient(application, base_url=f"http://{GATEWAY_HOST}") as c:
        login(c)
        c.get("/")          # 产生一条访问记录
        r = c.get("/__gw/audit")
        assert r.status_code == 200
        assert "访问日志" in r.text
        assert "24 小时请求" in r.text
