"""第三轮修复的回归用例：每一条都对应 SELF_REVIEW 里「剩余问题」的一条。

写法上刻意不依赖实现细节，只断言「攻击者能不能得手」：
- 重放同一个授权信封，第二次必须失败且留下审计；
- 并发打同一个限速键，计数不能丢；
- 删掉尾部审计记录后，锚点对照必须发现；
- 账号不存在与密码错误，走的必须是同一条计算路径。
"""
from __future__ import annotations

import json
import threading
import time

from uaa import audit, db, passwords, ratelimit
from uaa.deps import pack_ctx

from .conftest import PASSWORD, csrf_of, current_conn


def _envelope(app, **over):
    s = app.state.s
    payload = {"client_id": "portal-app", "redirect_uri": "http://localhost:8000/callback",
               "response_type": "code", "scope": "openid profile", "state": "st-x",
               "code_challenge": "a" * 43, "code_challenge_method": "S256", "nonce": ""}
    payload.update(over)
    return pack_ctx(s, payload)


def _login(client):
    token = csrf_of(client)
    resp = client.post("/login", data={"username": "alice", "password": PASSWORD,
                                       "csrf_token": token}, follow_redirects=False)
    assert resp.status_code == 303


# --------------------------------------------------------------------------- #
# U1. 授权信封一次性
# --------------------------------------------------------------------------- #
def test_authorize_envelope_can_only_be_used_once(client, app):
    _login(client)
    env = _envelope(app)

    first = client.get(f"/authorize?req={env}", follow_redirects=False)
    assert first.status_code == 303
    assert "code=" in first.headers["location"]

    second = client.get(f"/authorize?req={env}", follow_redirects=False)
    assert second.status_code == 400, "同一个信封第二次使用必须被拒"

    conn = current_conn(app)
    try:
        events = [r["kind"] for r in conn.execute("SELECT kind FROM security_events").fetchall()]
        assert "auth_envelope_replay" in events
        logs = [r["event"] for r in conn.execute(
            "SELECT event FROM audit_log WHERE event='auth_envelope_replay'").fetchall()]
        assert logs, "重放必须留下审计，否则等于「检测到攻击但没证据」"
    finally:
        conn.close()


def test_two_different_envelopes_both_work(client, app):
    """一次性不能误伤正常流程：并发的两次独立授权应当各自成功。"""
    _login(client)
    a = client.get(f"/authorize?req={_envelope(app)}", follow_redirects=False)
    b = client.get(f"/authorize?req={_envelope(app)}", follow_redirects=False)
    assert a.status_code == 303 and b.status_code == 303
    assert a.headers["location"] != b.headers["location"]


# --------------------------------------------------------------------------- #
# U2. 「账号不存在」与「密码错误」走同一条计算路径
# --------------------------------------------------------------------------- #
def test_unknown_user_pays_the_same_hash_cost(client, app, monkeypatch):
    calls = {"real": 0}
    original = passwords.dummy_verify

    def counting(s, password):
        calls["real"] += 1
        return original(s, password)

    monkeypatch.setattr(passwords, "dummy_verify", counting)
    token = csrf_of(client)

    # 存在的账号 + 错误口令 → verify_password 内部失败，不计 dummy
    r1 = client.post("/login", data={"username": "alice", "password": "wrong-pass-123",
                                     "csrf_token": token}, follow_redirects=False)
    # 不存在的账号 → 必须走一次等价计算
    r2 = client.post("/login", data={"username": "nobody-here", "password": "wrong-pass-123",
                                     "csrf_token": token}, follow_redirects=False)

    assert r1.status_code == r2.status_code == 401
    # 唯一的差别应当只是表单里回填的账号（这是刻意的易用性设计）。
    # 除它之外，页面文案、状态码、是否存在「该账号不存在」之类提示都必须一致。
    body1 = r1.text.replace("alice", "{user}")
    body2 = r2.text.replace("nobody-here", "{user}")
    assert body1 == body2, "两种失败的响应体除回填账号外必须完全一致"
    assert calls["real"] >= 1, "账号不存在时必须执行等成本计算"


def test_dummy_verify_cost_matches_real_verify(settings):
    """等成本不是「看起来差不多」，而是同一条代码路径、同一量级。

    阈值给得宽（0.4x~2.5x）：这不是性能测试，而是「有没有把分支走通」的检查 ——
    少了哈希这一步时，比值会掉到 1% 量级，怎么抖动都不会落在区间内。
    """
    stored = passwords.hash_password(settings, "some-real-password")

    def avg(fn, n: int = 5) -> float:
        start = time.perf_counter()
        for _ in range(n):
            fn()
        return (time.perf_counter() - start) / n

    real = avg(lambda: passwords.verify_password(settings, stored, "wrong-password"))
    dummy = avg(lambda: passwords.dummy_verify(settings, "wrong-password"))
    assert 0.4 < dummy / real < 2.5, f"dummy={dummy:.4f}s real={real:.4f}s"


# --------------------------------------------------------------------------- #
# U3. 限速计数在并发下不丢
# --------------------------------------------------------------------------- #
def test_rate_limit_counts_without_lost_updates(app):
    conn = current_conn(app)
    try:
        conn.execute("DELETE FROM rate_limits")
        path = app.state.s.db_path
    finally:
        conn.close()

    def worker():
        c = db.connect(path)
        try:
            ratelimit.hit(c, "acct_login", "concurrent-user")
        finally:
            c.close()

    threads = [threading.Thread(target=worker) for _ in range(24)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    conn = current_conn(app)
    try:
        count = conn.execute("SELECT count FROM rate_limits").fetchone()["count"]
    finally:
        conn.close()
    assert count == 24, f"24 次并发失败只记了 {count} 次，限速会被并发绕过"


def test_rate_limit_blocks_after_threshold(client, app):
    token = csrf_of(client)
    statuses = []
    for _ in range(12):
        r = client.post("/login", data={"username": "alice", "password": "bad-password-xyz",
                                        "csrf_token": token}, follow_redirects=False)
        statuses.append(r.status_code)
    assert 429 in statuses, f"连续失败应触发限速，实际 {statuses}"


# --------------------------------------------------------------------------- #
# U4. 审计锚点能发现「删尾部 + 重算」
# --------------------------------------------------------------------------- #
def test_audit_anchor_detects_truncation(client, app, tmp_path):
    conn = current_conn(app)
    try:
        for i in range(3):
            audit.append(conn, event="probe", outcome="success", detail={"i": i})
    finally:
        conn.close()

    conn = current_conn(app)
    anchor_file = tmp_path / "audit-anchor.log"
    try:
        first = audit.anchor(conn, out_path=str(anchor_file), source="test")
        assert first["changed"] is True
        assert json.loads(anchor_file.read_text(encoding="utf-8").strip().splitlines()[-1])
        ok, msg = audit.verify_anchors(conn)
        assert ok, msg

        # 攻击者：删掉最后一条审计并重算整条链（要先绕过 append-only 触发器）
        conn.execute("DROP TRIGGER IF EXISTS audit_no_delete")
        last = conn.execute("SELECT seq FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        conn.execute("DELETE FROM audit_log WHERE seq=?", (last["seq"],))
        # 链自校验当然还是通过的 —— 这正是需要外锚的原因
        assert audit.verify_chain(conn)[0] is True
        ok2, msg2 = audit.verify_anchors(conn)
        assert ok2 is False, f"删了尾部却仍报一致：{msg2}"
    finally:
        conn.close()
