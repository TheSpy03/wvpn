"""自域判定：从「同一个域名」精确到「同一域名上的统一认证路径空间」。

这组用例对应一个部署形态：线上只有一个域名，反向代理把 `/idp` 交给统一认证、
把其余路径交给网关。两者同域，但它们是两个系统 ——
如果自域判定只看域名，网关就永远无法被注册为接入方。
"""
from __future__ import annotations

from dataclasses import replace

import pytest

from uaa import cas
from uaa.config import load_settings


@pytest.fixture()
def s(tmp_path, monkeypatch):
    monkeypatch.setenv("UAA_ENV", "test")
    monkeypatch.setenv("UAA_DB_PATH", str(tmp_path / "uaa.db"))
    monkeypatch.setenv("UAA_ISSUER", "https://sso.example.edu.cn/idp")
    monkeypatch.setenv("UAA_TRUSTED_ORIGINS", "https://sso.example.edu.cn")
    return load_settings()


def test_self_path_is_derived_from_issuer(s):
    assert s.self_path == "/idp"
    assert s.self_hosts == ("sso.example.edu.cn",)


def test_root_deployment_keeps_old_behaviour():
    """issuer 在根路径时，同域即自域 —— 行为必须与改造前逐字节一致。"""
    settings = load_settings(env="test", db_path=":memory:")
    settings = replace(settings, issuer="https://sso.example.edu.cn",
                       trusted_origins=("https://sso.example.edu.cn",))
    assert settings.self_path == ""
    hosts = settings.self_hosts
    assert cas.is_self_service("https://sso.example.edu.cn/cas/login", hosts, "")
    assert cas.is_self_service("https://sso.example.edu.cn/anything/at/all", hosts, "")
    assert cas.is_self_service("https://a.sso.example.edu.cn/x", hosts, "")


def test_same_host_other_path_is_not_self(s):
    hosts, path = s.self_hosts, s.self_path
    # 网关的 CAS 回调：同域、不同路径 —— 必须允许注册，否则线上无法联调
    assert not cas.is_self_service("https://sso.example.edu.cn/__cas/callback", hosts, path)


def test_own_path_space_is_still_self(s):
    hosts, path = s.self_hosts, s.self_path
    assert cas.is_self_service("https://sso.example.edu.cn/idp/login", hosts, path)
    assert cas.is_self_service("https://sso.example.edu.cn/idp", hosts, path)
    assert cas.is_self_service("https://sso.example.edu.cn/idp/", hosts, path)
    assert cas.is_self_service("https://sso.example.edu.cn/idp/cas/serviceValidate", hosts, path)


def test_prefix_matches_by_segment_not_by_string(s):
    """`/idp` 不能覆盖 `/idp-evil`：按段匹配，不是前缀字符串匹配。"""
    hosts, path = s.self_hosts, s.self_path
    assert not cas.is_self_service("https://sso.example.edu.cn/idp-evil/cb", hosts, path)
    assert not cas.is_self_service("https://sso.example.edu.cn/idps/cb", hosts, path)


def test_subdomain_of_own_path_is_self(s):
    hosts, path = s.self_hosts, s.self_path
    # 子域同样是自家资产：仍然要按路径判断，但命中的话一律拒绝
    assert cas.is_self_service("https://x.sso.example.edu.cn/idp/login", hosts, path)
    assert not cas.is_self_service("https://x.sso.example.edu.cn/other", hosts, path)


@pytest.mark.parametrize("service", [
    "https://sso.example.edu.cn/idp/../__cas/callback",
    "https://sso.example.edu.cn/idp/%2e%2e/__cas/callback",
    "https://sso.example.edu.cn/idp/./x",
    "https://sso.example.edu.cn/idp\\..\\cb",
])
def test_ambiguous_paths_are_treated_as_self(s, service):
    """路径归属判断不可靠时，选择拒绝 —— 这条路的失败方向必须是「不放行」。"""
    assert cas.is_self_service(service, s.self_hosts, s.self_path)


def test_registration_accepts_same_host_gateway(s):
    """端到端：同一域名不同路径的网关，确实能被注册进 service 表。"""
    from uaa import db, store

    db.init_db(s.db_path)
    conn = db.connect(s.db_path)
    try:
        if store.get_client(conn, "webvpn") is None:
            store.create_client(conn, client_id="webvpn", name="WebVPN",
                                redirect_uris=[], scopes="openid profile", aal_min=1)
        url = cas.register(conn, s, client_id="webvpn",
                           service="https://sso.example.edu.cn/__cas/callback")
        assert url == "https://sso.example.edu.cn/__cas/callback"
        assert cas.lookup(conn, s, url) is not None

        with pytest.raises(cas.InvalidRequest):
            cas.register(conn, s, client_id="webvpn",
                         service="https://sso.example.edu.cn/idp/cas/login")
    finally:
        conn.close()
