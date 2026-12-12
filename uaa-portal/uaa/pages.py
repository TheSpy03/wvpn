"""服务端渲染的最小页面集。

设计意图（对抗钓鱼与点击劫持）：
- 认证页不使用任何第三方资源，不加载外部字体/脚本/CDN —— 供应链入口越少越好；
- CSP 禁止内联脚本与 iframe 嵌套，页面无法被第三方站点框住伪装；
- 登录页固定展示「当前域名」与安全提示，引导用户核对地址栏（Passkey 场景下用户即使
  被引导到仿冒域名也无法完成认证，这是最后一道技术兜底）。
"""
from __future__ import annotations

import html

BASE_CSS = "/static/app.css"


def esc(v: object) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def layout(title: str, body: str, *, csrf: str = "", show_nav: bool = False,
           user_name: str = "", is_admin: bool = False, wide: bool = False) -> str:
    nav = ""
    if show_nav:
        # 普通用户看不到 /admin 这个链接：把入口藏起来不是安全措施（后端照样校验），
        # 只是别让人点进去撞 403，把「你无权访问」当成系统坏了。
        admin_link = '<a href="/admin">审计日志</a>' if is_admin else ""
        nav = f"""<nav class="nav">
      <span class="brand">统一身份认证</span>
      <span class="who">{esc(user_name)}</span>
      <a href="/account">账号安全</a>
      {admin_link}
      <form method="post" action="/logout" class="inline">
        <input type="hidden" name="csrf_token" value="{esc(csrf)}">
        <button type="submit" class="link">退出</button>
      </form>
    </nav>"""
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<!-- 本应用被挂在哪个路径前缀下。留空＝部署在根路径，前端按空串处理。
     线上由出口重写层填入实际前缀（见 deploy/prefix.py）；浏览器自己发起的
     跳转（location.href）不经过任何重写，只能从这里取前缀，
     否则会跳到 /account 这种根路径上去，落到别的系统里变成 404。 -->
<meta name="uaa-base" content="">
<title>{esc(title)}</title>
<link rel="stylesheet" href="{BASE_CSS}">
</head>
<body>
{nav}
<main class="wrap{' wide' if wide else ''}">
{body}
</main>
</body>
</html>"""


def login_page(*, csrf: str, ctx: str, host: str, error: str = "", notice: str = "",
               allow_passkey: bool = True, username: str = "") -> str:
    err = f'<p class="alert err" role="alert">{esc(error)}</p>' if error else ""
    note = f'<p class="alert info">{esc(notice)}</p>' if notice else ""
    pk = ""
    if allow_passkey:
        pk = """
    <div class="sep"><span>或</span></div>
    <button type="button" id="passkey-login" class="btn secondary" data-csrf="%s">
      使用 Passkey / 指纹 / 人脸登录
    </button>
    <p class="hint">Passkey 绑定本域名，仿冒站点无法完成认证。</p>
    <p id="pk-msg" class="alert err" hidden></p>""" % esc(csrf)
    body = f"""
  <section class="card">
    <h1>登录</h1>
    <p class="sub">请核对你正在访问的域名：<strong>{esc(host)}</strong></p>
    {err}{note}
    <form method="post" action="/login" autocomplete="on">
      <input type="hidden" name="csrf_token" value="{esc(csrf)}">
      <input type="hidden" name="ctx" value="{esc(ctx)}">
      <label>账号
        <input name="username" id="username" value="{esc(username)}" autocomplete="username"
               required maxlength="64" autocapitalize="none" spellcheck="false">
      </label>
      <label>密码
        <input name="password" type="password" autocomplete="current-password"
               required maxlength="128">
      </label>
      <button type="submit" class="btn">登录</button>
    </form>
    {pk}
  </section>
  <p class="foot">本页面不会通过邮件、短信或聊天工具索要你的密码。</p>
  <script src="/static/app.js" defer></script>
"""
    return layout("登录 · 统一身份认证", body)


def second_factor_page(*, csrf: str, pending: str, methods: list[str], error: str = "",
                       notice: str = "") -> str:
    err = f'<p class="alert err" role="alert">{esc(error)}</p>' if error else ""
    note = f'<p class="alert info">{esc(notice)}</p>' if notice else ""
    blocks = []
    if "totp" in methods:
        blocks.append("""
    <form method="post" action="/login/totp" class="stack">
      <input type="hidden" name="csrf_token" value="%s">
      <input type="hidden" name="pending" value="%s">
      <label>动态验证码（6 位）
        <input name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6"
               autocomplete="one-time-code" required>
      </label>
      <button type="submit" class="btn">验证</button>
    </form>""" % (esc(csrf), esc(pending)))
    if "passkey" in methods:
        blocks.append("""
    <button type="button" id="passkey-2fa" class="btn secondary" data-csrf="%s"
            data-pending="%s">使用 Passkey 验证</button>
    <p id="pk-msg" class="alert err" hidden></p>""" % (esc(csrf), esc(pending)))
    if "recovery" in methods:
        blocks.append("""
    <details class="stack">
      <summary>使用恢复码</summary>
      <form method="post" action="/login/recovery" class="stack">
        <input type="hidden" name="csrf_token" value="%s">
        <input type="hidden" name="pending" value="%s">
        <label>恢复码
          <input name="code" autocomplete="off" required maxlength="40">
        </label>
        <button type="submit" class="btn">验证</button>
      </form>
    </details>""" % (esc(csrf), esc(pending)))

    body = f"""
  <section class="card">
    <h1>二次验证</h1>
    <p class="sub">密码已通过，请完成第二因子。</p>
    {err}{note}
    {''.join(blocks)}
  </section>
  <script src="/static/app.js" defer></script>
"""
    return layout("二次验证 · 统一身份认证", body)


def account_page(*, user: dict, contacts: dict, sessions: list[dict], passkeys: list[dict],
                 changes: list[dict], csrf: str, notice: str = "", error: str = "",
                 totp_enabled: bool = False, is_admin: bool = False) -> str:
    note = f'<p class="alert info">{esc(notice)}</p>' if notice else ""
    err = f'<p class="alert err" role="alert">{esc(error)}</p>' if error else ""

    pk_rows = "".join(
        f"<tr><td>{esc(p.get('nickname') or '未命名')}</td>"
        f"<td>{esc(p.get('credential_id', '')[:16])}…</td>"
        f"<td>{'已标记异常' if p.get('cloned_flag') else '正常'}</td>"
        f"<td>{esc(_fmt_ts(p.get('created_at')))}</td></tr>"
        for p in passkeys) or '<tr><td colspan="4" class="muted">尚未绑定 Passkey</td></tr>'

    ses_rows = "".join(
        f"<tr><td>{esc(s.get('amr'))}</td><td>AAL{s.get('aal')}</td>"
        f"<td>{esc(_fmt_ts(s.get('last_seen_at')))}</td>"
        f"<td><form method='post' action='/account/sessions/revoke' class='inline'>"
        f"<input type='hidden' name='csrf_token' value='{esc(csrf)}'>"
        f"<input type='hidden' name='session_id' value='{esc(s.get('id'))}'>"
        f"<button class='link danger' type='submit'>下线</button></form></td></tr>"
        for s in sessions) or '<tr><td colspan="4" class="muted">无活跃会话</td></tr>'

    ch_rows = "".join(
        f"<tr><td>{esc(c.get('change_type'))}</td><td>{esc(c.get('status'))}</td>"
        f"<td>{esc(_fmt_ts(c.get('effective_at')))}</td>"
        f"<td><form method='post' action='/account/contact/cancel' class='inline'>"
        f"<input type='hidden' name='csrf_token' value='{esc(csrf)}'>"
        f"<input type='hidden' name='request_id' value='{esc(c.get('id'))}'>"
        f"<button class='link danger' type='submit'>撤销</button></form></td></tr>"
        for c in changes) or '<tr><td colspan="4" class="muted">无待生效变更</td></tr>'

    body = f"""
  <section class="card wide">
    <h1>账号安全中心</h1>
    {note}{err}
    <dl class="kv">
      <dt>账号</dt><dd>{esc(user.get('username'))}</dd>
      <dt>姓名</dt><dd>{esc(user.get('display_name'))}</dd>
      <dt>邮箱</dt><dd>{esc(contacts.get('email') or '未绑定')}</dd>
      <dt>手机</dt><dd>{esc(contacts.get('phone') or '未绑定')}</dd>
      <dt>TOTP</dt><dd>{'已启用' if totp_enabled else '未启用'}</dd>
    </dl>

    <h2>Passkey</h2>
    <table><thead><tr><th>名称</th><th>凭据</th><th>状态</th><th>绑定时间</th></tr></thead>
    <tbody>{pk_rows}</tbody></table>
    <button type="button" id="passkey-register" class="btn" data-csrf="{esc(csrf)}">
      绑定新的 Passkey
    </button>
    <p id="pk-msg" class="alert err" hidden></p>

    <h2>活跃会话</h2>
    <table><thead><tr><th>认证方式</th><th>强度</th><th>最近活动</th><th></th></tr></thead>
    <tbody>{ses_rows}</tbody></table>
    <form method="post" action="/account/sessions/revoke-all">
      <input type="hidden" name="csrf_token" value="{esc(csrf)}">
      <button type="submit" class="btn secondary">全部下线（保留当前）</button>
    </form>

    <h2>修改密码</h2>
    <form method="post" action="/account/password" class="stack">
      <input type="hidden" name="csrf_token" value="{esc(csrf)}">
      <label>当前密码 <input type="password" name="current" autocomplete="current-password" required></label>
      <label>新密码 <input type="password" name="new" autocomplete="new-password" required minlength="12"></label>
      <button type="submit" class="btn">更新密码</button>
    </form>

    <h2>改绑手机 / 邮箱（冷却 {esc(_fmt_hours(24))}）</h2>
    <p class="hint">提交后不会立即生效：冷却期内会向原手机与原邮箱同时发送通知，可随时撤销。
      这是为了防止有人用伪造的语音/视频骗过客服完成账号接管。</p>
    <form method="post" action="/account/contact/change" class="stack">
      <input type="hidden" name="csrf_token" value="{esc(csrf)}">
      <label>类型
        <select name="change_type"><option value="email">邮箱</option><option value="phone">手机</option></select>
      </label>
      <label>新值 <input name="new_value" required maxlength="120" autocomplete="off"></label>
      <button type="submit" class="btn secondary">提交变更申请</button>
    </form>
    <table><thead><tr><th>类型</th><th>状态</th><th>生效时间</th><th></th></tr></thead>
    <tbody>{ch_rows}</tbody></table>
  </section>
  <script src="/static/app.js" defer></script>
"""
    return layout("账号安全", body, csrf=csrf, show_nav=True,
                  user_name=user.get("display_name", ""), is_admin=is_admin)


def consent_page(*, client_name: str, scopes: list[str], ctx: str, csrf: str,
                 aal: int, required_aal: int) -> str:
    scope_items = "".join(f"<li>{esc(s)}</li>" for s in scopes)
    warn = ""
    if aal < required_aal:
        warn = (f'<p class="alert err">该应用要求更高的认证强度（AAL{required_aal}），'
                f'当前为 AAL{aal}，继续前需要重新验证。</p>')
    body = f"""
  <section class="card">
    <h1>授权确认</h1>
    <p class="sub">应用 <strong>{esc(client_name)}</strong> 请求访问以下信息：</p>
    <ul class="scopes">{scope_items}</ul>
    {warn}
    <form method="post" action="/authorize/decision" class="row">
      <input type="hidden" name="csrf_token" value="{esc(csrf)}">
      <input type="hidden" name="ctx" value="{esc(ctx)}">
      <button type="submit" name="decision" value="allow" class="btn">同意并继续</button>
      <button type="submit" name="decision" value="deny" class="btn secondary">拒绝</button>
    </form>
  </section>
"""
    return layout("授权确认", body, csrf=csrf, show_nav=True)


def error_page(message: str, code: str = "") -> str:
    body = f"""
  <section class="card">
    <h1>请求未完成</h1>
    <p>{esc(message)}</p>
    {f'<p class="muted">错误码：{esc(code)}</p>' if code else ''}
    <p><a href="/account">返回账号安全中心</a></p>
  </section>
"""
    return layout("出错了", body)


def _fmt_ts(ts) -> str:
    """按北京时间展示。

    审计日志的第一用途是「人对时间」：和用户说的「我十点点不进去」对上。
    服务器跑在 UTC 上时，直接显示 UTC 会差 8 小时，对不上就没人再看第二眼。
    """
    import datetime

    if not ts:
        return "-"
    tz = datetime.timezone(datetime.timedelta(hours=8))
    return datetime.datetime.fromtimestamp(int(ts), tz).strftime("%Y-%m-%d %H:%M:%S")


def _fmt_hours(seconds: int) -> str:
    return f"{seconds // 3600} 小时"


def audit_page(*, rows: list[dict], total: int, page: int, page_size: int,
               stats: dict, filters: dict, chain: dict, csrf: str,
               user_name: str = "") -> str:
    """管理员审计日志页。

    刻意做成「一屏能看到发生了什么」：上面四个数字回答「有没有事」，
    中间一行链校验回答「记录有没有被动过」，下面是明细。

    没有做实时刷新/图表：审计的价值在「可核对」，不在「好看」。
    真出事的时候，人需要的是能按时间、按账号筛，然后把这一屏截图贴进工单。
    """
    def q(key: str) -> str:
        return esc(filters.get(key, ""))

    outcome_badge = {
        "success": '<span class="pill ok">成功</span>',
        "failure": '<span class="pill err">失败</span>',
        "denied": '<span class="pill err">拒绝</span>',
    }

    body_rows = []
    for r in rows:
        risk = int(r.get("risk") or 0)
        risk_cls = "err" if risk >= 60 else ("warn" if risk >= 25 else "muted")
        detail = (r.get("detail") or "{}")
        if len(detail) > 160:
            detail = detail[:160] + "…"
        body_rows.append(
            f"<tr><td class='mono'>{esc(_fmt_ts(r.get('ts')))}</td>"
            f"<td class='mono'>{esc(r.get('event'))}</td>"
            f"<td>{outcome_badge.get(r.get('outcome'), esc(r.get('outcome')))}</td>"
            f"<td class='{risk_cls}'>{risk}</td>"
            f"<td class='mono'>{esc((r.get('actor_id') or '')[:18])}</td>"
            f"<td class='mono'>{esc((r.get('ip_hash') or '')[:8])}</td>"
            f"<td class='mono small'>{esc(detail)}</td></tr>")
    if not body_rows:
        body_rows.append('<tr><td colspan="7" class="muted">没有符合条件的记录</td></tr>')

    pages_total = max(1, (total + page_size - 1) // page_size)
    prev_link = ""
    next_link = ""
    if page > 1:
        prev_link = (f"<a class='btn secondary' href='?event={q('event')}&outcome={q('outcome')}"
                     f"&min_risk={q('min_risk')}&actor={q('actor')}&size={page_size}&page={page - 1}'>上一页</a>")
    if page < pages_total:
        next_link = (f"<a class='btn secondary' href='?event={q('event')}&outcome={q('outcome')}"
                     f"&min_risk={q('min_risk')}&actor={q('actor')}&size={page_size}&page={page + 1}'>下一页</a>")

    chain_box = (
        '<p class="alert info">哈希链完整：最近一条 entry_hash 与重算结果一致，'
        f"共校验 {chain.get('checked', 0)} 条。</p>" if chain.get("ok")
        else f'<p class="alert err" role="alert">哈希链校验失败：{esc(chain.get("reason", "未知原因"))}</p>'
    )

    body = f"""
  <section class="card wide">
    <h1>审计日志</h1>
    <p class="muted small">时间均为北京时间。这里只读：没有删除、没有修改，日志本身就是证据。</p>

    <div class="stats">
      <div class="stat"><span class="n">{total}</span><span class="l">匹配记录</span></div>
      <div class="stat"><span class="n">{stats.get('today', 0)}</span><span class="l">今日新增</span></div>
      <div class="stat"><span class="n">{stats.get('failures', 0)}</span><span class="l">失败/拒绝</span></div>
      <div class="stat"><span class="n">{stats.get('high_risk', 0)}</span><span class="l">高风险</span></div>
    </div>

    {chain_box}

    <form method="get" action="/admin" class="filters">
      <label>事件 <input name="event" value="{q('event')}" placeholder="如 login / passkey"></label>
      <label>结果
        <select name="outcome">
          <option value=""{' selected' if not filters.get('outcome') else ''}>全部</option>
          <option value="success"{' selected' if filters.get('outcome') == 'success' else ''}>成功</option>
          <option value="failure"{' selected' if filters.get('outcome') == 'failure' else ''}>失败</option>
          <option value="denied"{' selected' if filters.get('outcome') == 'denied' else ''}>拒绝</option>
        </select>
      </label>
      <label>最低风险 <input name="min_risk" type="number" min="0" max="100" value="{q('min_risk')}" placeholder="0"></label>
      <label>账号 ID <input name="actor" value="{q('actor')}" placeholder="usr_..."></label>
      <label>每页
        <select name="size">
          <option value="50"{' selected' if page_size == 50 else ''}>50</option>
          <option value="100"{' selected' if page_size == 100 else ''}>100</option>
          <option value="200"{' selected' if page_size == 200 else ''}>200</option>
        </select>
      </label>
      <button class="btn" type="submit">筛选</button>
      <a class="btn secondary" href="/admin/audit.csv?event={q('event')}&outcome={q('outcome')}&min_risk={q('min_risk')}&actor={q('actor')}">导出 CSV</a>
    </form>

    <div class="scroll"><table class="log"><thead><tr>
      <th>时间</th><th>事件</th><th>结果</th><th>风险</th><th>账号</th><th>IP 哈希</th><th>明细</th>
    </tr></thead><tbody>{''.join(body_rows)}</tbody></table></div>

    <div class="pager">
      {prev_link}
      <span class="muted small">第 {page} / {pages_total} 页</span>
      {next_link}
    </div>
  </section>
  <script src="/static/app.js" defer></script>
  """
    # 七列表格在 720px 的正文宽度里必然把「明细」压成每行一个字，
    # 所以这一页单独放宽容器，而不是靠横向滚动让人左右拖着看。
    return layout("审计日志 · 统一身份认证", body, csrf=csrf, show_nav=True,
                  user_name=user_name, is_admin=True, wide=True)
