/* 仅使用 WebAuthn 标准接口，不引入任何第三方脚本。 */
(function () {
  "use strict";

  /* 本应用挂在哪个前缀下（根部署时为空串）。
     页面里的 href/action 由出口重写层补前缀，但 location.href 是浏览器自己发的，
     重写层碰不到 —— 少了这一段，绑定 Passkey 成功后就会跳到 /account，
     在组合部署里那是另一个系统，用户看到的是「页面不存在」。 */
  const BASE = ((document.querySelector('meta[name="uaa-base"]') || {}).content || "")
    .replace(/\/+$/, "");

  const b64uToBuf = (s) => {
    const pad = "=".repeat((4 - (s.length % 4)) % 4);
    const raw = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
    const buf = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) buf[i] = raw.charCodeAt(i);
    return buf.buffer;
  };
  const bufToB64u = (buf) => {
    const bytes = new Uint8Array(buf);
    let str = "";
    for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
    return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  async function api(path, body) {
    const res = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json", "x-csrf-token": body.csrf || "" },
      credentials: "same-origin",
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.message || ("请求失败 " + res.status));
    return data;
  }

  function show(el, msg) {
    if (!el) return alert(msg);
    el.hidden = false;
    el.textContent = msg;
  }

  /* ---------------- 首因子：Passkey 登录 ---------------- */
  const loginBtn = document.getElementById("passkey-login");
  if (loginBtn) {
    loginBtn.addEventListener("click", async () => {
      const msg = document.getElementById("pk-msg");
      if (!window.PublicKeyCredential) return show(msg, "当前浏览器不支持 Passkey");
      try {
        const username = (document.getElementById("username") || {}).value || "";
        const begin = await api("/webauthn/login/begin", { csrf: loginBtn.dataset.csrf, username });
        const pk = begin.publicKey;
        pk.challenge = b64uToBuf(pk.challenge);
        pk.allowCredentials = (pk.allowCredentials || []).map((c) => ({
          ...c, id: b64uToBuf(c.id),
        }));
        const cred = await navigator.credentials.get({ publicKey: pk });
        const payload = {
          csrf: loginBtn.dataset.csrf,
          state: begin.state,
          id: cred.id,
          rawId: bufToB64u(cred.rawId),
          clientDataJSON: bufToB64u(cred.response.clientDataJSON),
          authenticatorData: bufToB64u(cred.response.authenticatorData),
          signature: bufToB64u(cred.response.signature),
          userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
        };
        const done = await api("/webauthn/login/finish", payload);
        window.location.href = BASE + (done.redirect || "/account");
      } catch (err) {
        show(msg, err.message || String(err));
      }
    });
  }

  /* ---------------- 第二因子：Passkey ---------------- */
  const secondBtn = document.getElementById("passkey-2fa");
  if (secondBtn) {
    secondBtn.addEventListener("click", async () => {
      const msg = document.getElementById("pk-msg");
      try {
        const begin = await api("/webauthn/2fa/begin", {
          csrf: secondBtn.dataset.csrf, pending: secondBtn.dataset.pending,
        });
        const pk = begin.publicKey;
        pk.challenge = b64uToBuf(pk.challenge);
        pk.allowCredentials = (pk.allowCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) }));
        const cred = await navigator.credentials.get({ publicKey: pk });
        const done = await api("/webauthn/2fa/finish", {
          csrf: secondBtn.dataset.csrf,
          pending: secondBtn.dataset.pending,
          state: begin.state,
          id: cred.id,
          rawId: bufToB64u(cred.rawId),
          clientDataJSON: bufToB64u(cred.response.clientDataJSON),
          authenticatorData: bufToB64u(cred.response.authenticatorData),
          signature: bufToB64u(cred.response.signature),
        });
        window.location.href = BASE + (done.redirect || "/account");
      } catch (err) {
        show(msg, err.message || String(err));
      }
    });
  }

  /* ---------------- step-up：Passkey 提权 ---------------- */
  const stepBtn = document.getElementById("passkey-stepup");
  if (stepBtn) {
    stepBtn.addEventListener("click", async () => {
      const msg = document.getElementById("pk-msg");
      try {
        const begin = await api("/webauthn/step-up/begin", {
          csrf: stepBtn.dataset.csrf, action: stepBtn.dataset.action || "",
        });
        const pk = begin.publicKey;
        pk.challenge = b64uToBuf(pk.challenge);
        pk.allowCredentials = (pk.allowCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) }));
        const cred = await navigator.credentials.get({ publicKey: pk });
        const done = await api("/webauthn/step-up/finish", {
          csrf: stepBtn.dataset.csrf,
          state: begin.state,
          id: cred.id,
          rawId: bufToB64u(cred.rawId),
          clientDataJSON: bufToB64u(cred.response.clientDataJSON),
          authenticatorData: bufToB64u(cred.response.authenticatorData),
          signature: bufToB64u(cred.response.signature),
        });
        window.location.href = BASE + (done.redirect || "/account");
      } catch (err) {
        show(msg, err.message || String(err));
      }
    });
  }

  /* ---------------- 注册新 Passkey ---------------- */
  const regBtn = document.getElementById("passkey-register");
  if (regBtn) {
    regBtn.addEventListener("click", async () => {
      const msg = document.getElementById("pk-msg");
      try {
        const begin = await api("/webauthn/register/begin", { csrf: regBtn.dataset.csrf });
        const pk = begin.publicKey;
        pk.challenge = b64uToBuf(pk.challenge);
        pk.user.id = b64uToBuf(pk.user.id);
        pk.excludeCredentials = (pk.excludeCredentials || []).map((c) => ({
          ...c, id: b64uToBuf(c.id),
        }));
        const cred = await navigator.credentials.create({ publicKey: pk });
        await api("/webauthn/register/finish", {
          csrf: regBtn.dataset.csrf,
          state: begin.state,
          id: cred.id,
          rawId: bufToB64u(cred.rawId),
          clientDataJSON: bufToB64u(cred.response.clientDataJSON),
          attestationObject: bufToB64u(cred.response.attestationObject),
          nickname: "我的 Passkey",
        });
        window.location.href = BASE + "/account?notice=passkey_added";
      } catch (err) {
        show(msg, err.message || String(err));
      }
    });
  }
})();
