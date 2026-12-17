"use strict";

// Keep the one-time provisioning code out of requests, storage and navigation.
let setupCode = new URLSearchParams(location.hash.slice(1)).get("setup") || "";
let loginFailed = new URLSearchParams(location.search).get("login") === "failed";
if (location.hash || location.search) history.replaceState(null, "", location.pathname);

const byId = id => document.getElementById(id);
const icons = {
  key: "M12 11a4 4 0 1 0-8 0 4 4 0 0 0 8 0m0 0h10m-2 0v4m-4-4v3",
  devices: "M12 16H4a2 2 0 0 1-2-2V5a1 1 0 0 1 1-1h15a1 1 0 0 1 1 1v1M9 16v4M5 20h7m4-11h5a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1h-5a1 1 0 0 1-1-1V10a1 1 0 0 1 1-1m2.5 9h.01",
  target: "M5 3h14a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2m0 11h14a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2M7 6.5h.01M7 17.5h.01M15 6.5h2M15 17.5h2",
  client: "M4 16V6a1 1 0 0 1 1-1h14a1 1 0 0 1 1 1v10m-18 0h20l-1 3H3l-1-3",
  both: "M3 7h18l-4-4M21 17H3l4 4",
  off: "M9 5v14m6-14v14M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0",
  history: "M3 4v5h5M3 9a9 9 0 1 1 .5 7M12 7v5l3.5 2",
  exit: "M10 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h5m-1-9h12m-5-5 5 5-5 5",
  refresh: "M20 4v6h-6M4 20v-6h6M20 10A8.3 8.3 0 0 0 4.3 8M4 14a8.3 8.3 0 0 0 15.7 2",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6",
  close: "m6 6 12 12M18 6 6 18",
  more: "m9 6 6 6-6 6",
  copy: "M10 8h9a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2m5-4V3H4a1 1 0 0 0-1 1v11h1",
  alert: "M11 4 2 19a1 1 0 0 0 1 1.5h18a1 1 0 0 0 1-1.5L13 4a1.2 1.2 0 0 0-2 0M12 10v4m0 3h.01"
};
const modes = {both: "双向", client: "仅发起", target: "仅接收", off: "已暂停"};
const modeHelp = {both:"可发起连接，也可被访问", client:"只可发起连接", target:"只可被访问", off:"暂停两个方向，保留全部授权",resume:"每台设备恢复到暂停前的模式"};
const operations = {add:"添加", remove:"移除", replace:"替换"};
const directions = {outgoing:"可以访问谁", incoming:"允许谁访问"};
const verbs = {role:"调整模式", access:"调整权限", approve:"批准接入", reject:"拒绝申请", revoke:"撤销设备"};
const statuses = {active: "已启用", pending: "待审批", installing: "安装中", rejected: "已拒绝", revoked: "已撤销"};
const actions = {setup: "绑定管理员通行密钥", login: "管理员登录", import: "导入主机", join: "提交接入申请",
  account_register: "添加登录账号", account_access: "调整账号权限", account_remove: "移除登录账号",
  account_default: "迁移默认登录账号", added: "添加访问授权", removed: "移除访问授权", attach: "补登记发起身份",
  host_request: "申请 Windows 接收权限", host_approve: "批准 Windows 接收申请",
  host_reject: "拒绝 Windows 接收申请", host_installed: "Windows 接收服务安装完成",
  admin_reset: "重置管理员登录方式", role: "调整连接模式",
  approve: "批准接入", reject: "拒绝申请", revoke: "撤销设备", activate: "启用设备", access: "更新访问权限", sign: "签发 SSH 证书"};
const session = {authenticated: false, setup: false, oidc: false, csrf: ""};
const state = {devices: [], events: [], visible: [], picked: new Set(), version: "", filter: "all", page: "devices", revision: 0};
const filters = [...byId("filters").querySelectorAll("button")];
const drawer = byId("drawer");
const label = (map, key, fallback) => Object.prototype.hasOwnProperty.call(map, key) ? map[key] : fallback;
const isClient = d => ["client", "both"].includes(d.mode);
const isHost = d => ["target", "both"].includes(d.mode);
const isWindows = d => /^windows/i.test(d.platform || "") || Boolean(d.windows_sid || d.host_request);
const hasReceiver = d => Boolean(d.can_receive && (!isWindows(d) || (d.windows_sid && !d.host_request)));
const hostPending = d => d.status === "active" && d.host_request?.status === "pending";
const canSelect = d => ["pending", "active", "installing"].includes(d.status) &&
  !(state.filter === "pending" && hostPending(d));
const isPaused = d => d?.status === "active" && d.mode === "off";
const sameType = (a,b) => a.status === b.status && a.mode === b.mode &&
  a.can_initiate === b.can_initiate && hasReceiver(a) === hasReceiver(b) && !!a.attach_to === !!b.attach_to;
const maxBatch = 100;
let editing = null;
let busy = false;
let toastTimer;
let expiryTimer;
let expiresAt = 0;

function armExpiry(seconds) {
  clearTimeout(expiryTimer);
  const delay = Number.isFinite(seconds) ? Math.max(0, seconds * 1000) : 60000;
  expiresAt = Date.now() + delay;
  expiryTimer = setTimeout(() => lock("会话已过期，请重新登录。"), delay);
}

function node(tag, className, content) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (content != null) el.textContent = content;
  return el;
}

function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "icon");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", label(icons, name, icons.devices));
  svg.append(path);
  return svg;
}

document.querySelectorAll("[data-icon]").forEach(el => el.replaceWith(icon(el.dataset.icon)));

function button(text, cls, fn) {
  const b = node("button", cls, text);
  b.type = "button";
  b.addEventListener("click", fn);
  return b;
}

function note(id, text = "") {
  const el = byId(id);
  el.textContent = text;
  el.hidden = !text;
}

function toast(msg) {
  clearTimeout(toastTimer);
  byId("toast").textContent = msg;
  toastTimer = setTimeout(() => { byId("toast").textContent = ""; }, 4000);
}

// A 401 on a dashboard request must also remove cached data from the page.
function lock(reason) {
  clearTimeout(expiryTimer);
  state.revision++;
  session.authenticated = false;
  session.csrf = "";
  session.setup = false;
  if (drawer.open) drawer.close();
  editing = null;
  state.devices = [];
  state.events = [];
  state.visible = [];
  state.version = "";
  state.picked.clear();
  byId("selection").hidden = true;
  byId("batch").replaceChildren();
  byId("picked-count").textContent = "";
  state.page = "devices";
  state.filter = "all";
  byId("mode").value = byId("query").value = "";
  for (const id of ["rows", "event-list", "detail", "actions", "summary", "toast", "app-error", "detail-error"]) {
    byId(id).replaceChildren();
  }
  displayAuth(reason);
}

async function api(path, body) {
  const post = body !== undefined;
  const headers = {Accept: "application/json"};
  if (post) {
    headers["Content-Type"] = "application/json";
    if (session.csrf) headers["X-CSRF-Token"] = session.csrf;
  }
  let response;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25000);
  try {
    response = await fetch("/api/" + path, {
      method: post ? "POST" : "GET", headers, cache: "no-store", mode: "same-origin",
      credentials: "same-origin", redirect: "error", signal: controller.signal,
      body: post ? JSON.stringify(body) : undefined
    });
    const data = response.status === 204 ? {} : await response.json().catch(() => null);
    if (response.status === 401 && session.authenticated) lock("会话已过期，请重新登录。");
    if (!response.ok || !data) {
      const fallback = response.status === 429 ? "请求过于频繁，请稍后重试。" : "服务暂时不可用，请稍后刷新。";
      const error = new Error(typeof data?.error === "string" ? data.error : fallback);
      error.status = response.status;
      throw error;
    }
    return data;
  } catch (err) {
    if (!response) throw new Error(post ? "未收到服务器确认。请刷新并核对结果。" : "连接中断，请检查网络后重试。");
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

// Older WebAuthn browsers need explicit base64url conversion of binary fields.
function bytes(encoded) {
  const raw = atob(encoded.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(raw, ch => ch.charCodeAt(0));
}

function encoded(buf) {
  let data = "";
  for (const value of new Uint8Array(buf)) data += String.fromCharCode(value);
  return btoa(data).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function publicOptions(options, register) {
  const method = register ? "parseCreationOptionsFromJSON" : "parseRequestOptionsFromJSON";
  if (PublicKeyCredential[method]) return PublicKeyCredential[method](options);
  const out = {...options, challenge: bytes(options.challenge)};
  if (register) out.user = {...options.user, id: bytes(options.user.id)};
  for (const key of ["allowCredentials", "excludeCredentials"]) {
    if (options[key]) out[key] = options[key].map(d => ({...d, id: bytes(d.id)}));
  }
  return out;
}

function credentialJSON(credential) {
  if (credential.toJSON) return credential.toJSON();
  const data = credential.response;
  const response = {clientDataJSON: encoded(data.clientDataJSON)};
  if (data.attestationObject) {
    response.attestationObject = encoded(data.attestationObject);
    if (data.getTransports) response.transports = data.getTransports();
  } else {
    response.authenticatorData = encoded(data.authenticatorData);
    response.signature = encoded(data.signature);
    response.userHandle = data.userHandle ? encoded(data.userHandle) : null;
  }
  return {
    id: credential.id, rawId: encoded(credential.rawId), type: credential.type, response,
    authenticatorAttachment: credential.authenticatorAttachment || undefined,
    clientExtensionResults: credential.getClientExtensionResults()
  };
}

function screen(id) {
  for (const name of ["boot", "auth", "app"]) byId(name).hidden = name !== id;
}

function displayAuth(message = "") {
  const setup = session.setup;
  if (!setup) setupCode = byId("code").value = "";
  screen("auth");
  document.title = setup ? "绑定通行密钥 · BaoGate" : "管理员登录 · BaoGate";
  byId("auth-title").textContent = setup ? "绑定管理员通行密钥" : "管理员登录";
  byId("code-wrap").hidden = !setup || !!setupCode;
  byId("code").required = !byId("code-wrap").hidden;
  if (session.oidc) {
    byId("auth-desc").textContent = "登录后台只需验证管理员身份，无需登记当前设备。";
    byId("auth-cta").textContent = "使用 OpenBao 登录";
    byId("auth-help").textContent = "将在 OpenBao 中验证身份，完成后自动返回。";
    byId("passkey").disabled = false;
    note("auth-error", message);
    return;
  }
  byId("auth-desc").textContent = setup ?
    (setupCode ? "已收到设置码，请在可信设备上创建通行密钥。" : "输入部署时生成的设置码，创建第一个管理员通行密钥。") :
    "使用通行密钥登录，管理设备和 SSH 访问权限。";
  byId("auth-help").textContent = "可用指纹、面容、PIN 码或安全密钥验证。";
  byId("auth-cta").textContent = setup ? "绑定通行密钥" : "使用通行密钥登录";
  byId("passkey").disabled = !window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials;
  note("auth-error", byId("passkey").disabled ? "请使用支持通行密钥的浏览器，通过安全的 HTTPS 地址访问。" : message);
}

async function start() {
  screen("boot");
  byId("retry").hidden = true;
  byId("boot-text").textContent = "正在检查会话…";
  try {
    const data = await api("session");
    session.oidc = data.login_method === "oidc";
    session.setup = !session.oidc && data.setup === true;
    session.authenticated = data.authenticated === true;
    session.csrf = data.csrf || "";
    const failure = session.oidc && loginFailed ? "OpenBao 登录失败。请确认账号具有管理员权限后重试。" : "";
    loginFailed = false;
    if (!session.authenticated) return displayAuth(failure);
    armExpiry(data.expires_in);
    setupCode = byId("code").value = "";
    screen("app");
    if (failure) toast(failure);
    sync();
  } catch (err) {
    byId("boot-text").textContent = err.message;
    byId("retry").hidden = false;
  }
}

async function startOpenBao() {
  try {
    const {url} = await api("oidc/start", {});
    const target = new URL(url);
    if (target.protocol !== "https:" || target.username || target.password || target.hash ||
        typeof url !== "string" || !/^https:\/\/[^\s\\]+$/i.test(url)) {
      throw new TypeError();
    }
    location.assign(target.href);
  } catch (err) {
    displayAuth(err.name === "Error" ? err.message : "无法打开 OpenBao 登录页，请检查登录服务配置。");
  }
}

byId("retry").addEventListener("click", start);
byId("auth-form").addEventListener("submit", async e => {
  e.preventDefault();
  const register = session.setup;
  const code = setupCode || byId("code").value.trim();
  if (register && !code) return note("auth-error", "请填写一次性设置码。");
  const route = register ? "setup" : "login";
  const submit = byId("passkey");
  if (submit.disabled) return;
  note("auth-error");
  submit.disabled = true;
  if (session.oidc) {
    byId("auth-cta").textContent = "正在前往 OpenBao…";
    return startOpenBao();
  }
  byId("auth-cta").textContent = "等待身份验证…";
  try {
    const {options, flow} = await api(route + "/options", register ? {code} : {});
    const publicKey = publicOptions(options, register);
    const credential = register ? await navigator.credentials.create({publicKey}) : await navigator.credentials.get({publicKey});
    if (!credential) throw new Error("没有收到通行密钥，请重试。");
    await api(route + "/verify", {flow, credential: credentialJSON(credential)});
    setupCode = byId("code").value = "";
    await start();
  } catch (err) {
    const messages = {
      AbortError: "已取消验证，可重新尝试。",
      NotAllowedError: "验证已取消或超时，请确认设备可用后重试。",
      InvalidStateError: "此设备可能已绑定通行密钥，请刷新后登录。",
      SecurityError: "无法在当前站点验证，请核对服务地址和 HTTPS 证书。"
    };
    if (register && setupCode && err.name === "Error") setupCode = "";
    const msg = err.name === "Error" ? err.message : label(messages, err.name, "通行密钥验证失败，请检查浏览器和设备设置。");
    displayAuth(msg);
  }
});

byId("logout").addEventListener("click", async () => {
  byId("logout").disabled = true;
  try {
    await api("logout", {});
    lock();
    if (session.oidc) byId("auth-help").textContent = "已退出 BaoGate。使用共用设备时，请同时退出 OpenBao。";
  } catch (err) {
    if (session.authenticated) note("app-error", "退出未确认，请检查网络后重试。");
  } finally {
    byId("logout").disabled = false;
  }
});

const dateFmt = new Intl.DateTimeFormat("zh-CN", {year:"numeric", month:"2-digit", day:"2-digit", hour:"2-digit", minute:"2-digit", hour12:false});
const clockFmt = new Intl.DateTimeFormat("zh-CN", {hour:"2-digit", minute:"2-digit", second:"2-digit", hour12:false});
function dateTime(ts) {
  const date = new Date(ts * 1000);
  if (!ts || !Number.isFinite(date.getTime())) return node("span", "muted", "暂无记录");
  const time = node("time", "", dateFmt.format(date));
  time.dateTime = date.toISOString();
  time.title = date.toLocaleString("zh-CN");
  return time;
}

function address(device) {
  if (!device.address) return "";
  const host = String(device.address);
  const ip = host.includes(":") && !host.startsWith("[") ? "[" + host + "]" : host;
  return ip + (device.port ? ":" + device.port : "");
}

function deviceName(d) {
  return d.name || d.id;
}

function sshUser(d) {
  return d.ssh_user || (d.attach_to && state.devices.find(host => host.id === d.attach_to)?.ssh_user);
}

function identity(d, small = false, showAccount = true) {
  const group = node("div", "identity");
  const glyph = node("span", "glyph");
  glyph.append(icon(d.mode));
  const text = node("div");
  const title = node("bdi", "name", deviceName(d));
  title.title = deviceName(d);
  text.append(title);
  const user = showAccount && sshUser(d);
  const fields = small ? [address(d),user ? "" : d.platform] : [d.platform,d.imported ? "已导入" : ""];
  const meta = node("small","",fields.filter(Boolean).join(" · "));
  if (user) {
    if (meta.textContent) meta.append(" · ");
    meta.append(node("bdi",user === "root" ? "privileged" : "",user === "root" ? "root · 最高权限" : "SSH " + user));
    if (d.accounts?.length && !small) meta.append(" +" + d.accounts.length);
  }
  if (meta.textContent) text.append(meta);
  if (d.attach_to) text.append(node("small","attach","补登记发起身份"));
  if (hostPending(d)) text.append(node("small","attach","接收申请待审批"));
  if (d.host_request?.status === "installing") text.append(node("small","install-note","等待接收服务安装确认"));
  group.append(glyph, text);
  return group;
}

function status(d,peer=false) {
  const paused = isPaused(d);
  const el = node("span", "state", paused ? (peer ? "已暂停" : "已登记") : label(statuses, d.status, "未知"));
  el.dataset.status = paused ? "off" : d.status;
  return el;
}

function capability(d) {
  if (d.can_initiate && hasReceiver(d)) return "发起、接收";
  if (d.can_initiate) return "发起";
  if (hasReceiver(d)) return "接收";
  return "未登记";
}

function matches(d, filter) {
  if (filter === "all") return true;
  if (filter === "pending" && hostPending(d)) return true;
  if (filter === "other") return !["pending","active"].includes(d.status);
  return d.status === filter;
}

function modeMatches(d, mode) {
  if (mode === "outgoing") return isClient(d);
  if (mode === "incoming") return isHost(d);
  return !mode || mode === d.mode;
}

function searchable(d, query) {
  return !query || [deviceName(d),d.platform,address(d),d.fingerprint,d.host_fingerprint,d.ssh_user,
    d.windows_sid,d.host_request?.user,d.host_request?.windows_sid,d.host_request?.host_fingerprint,
    d.host_request && address(d.host_request),
    ...(d.accounts || []).map(account => account.user)].some(
    value => String(value || "").toLowerCase().includes(query));
}

function empty(id, title, desc, reset = false) {
  const el = byId(id);
  el.hidden = !title;
  el.replaceChildren();
  if (!title) return;
  el.append(icon(id === "no-events" ? "history" : "devices"), node("strong", "", title), node("p", "", desc));
  if (reset) el.append(button("清除筛选", "", () => {
    byId("query").value = byId("mode").value = "";
    state.filter = "all";
    render();
    filters[0].focus();
  }));
}

function renderDevices() {
  const query = byId("query").value.trim().toLowerCase();
  const mode = byId("mode").value;
  const selected = state.devices.filter(d =>
    modeMatches(d,mode) && searchable(d,query)
  );
  for (const b of filters) {
    const k = b.dataset.filter;
    b.setAttribute("aria-pressed", String(k === state.filter));
    b.querySelector("span").textContent = selected.filter(d => matches(d,k)).length;
  }
  const rank = {pending:0, installing:1, active:2};
  const priority = d => hostPending(d) ? 0 : label(rank,d.status,3);
  const visible = selected.filter(d => matches(d,state.filter)).sort((a,b) =>
    priority(a) - priority(b) || b.created - a.created || String(deviceName(a)).localeCompare(deviceName(b))
  );
  state.visible = visible.filter(canSelect);
  const list = document.createDocumentFragment();
  for (const d of visible) {
    const tr = node("tr");
    const pick = node("td","pick");
    const choice = checked("selected",d.id,node("span"),state.picked.has(d.id));
    const box = choice.querySelector("input");
    box.disabled = !canSelect(d);
    if (d.attach_to) choice.title = "仅可与其他补登记申请一起审批";
    if (hostPending(d) && box.disabled) choice.title = "Windows 接收申请需逐台审批";
    box.setAttribute("aria-label","选择 " + deviceName(d));
    box.addEventListener("change",() => {
      if (box.checked) state.picked.add(d.id);
      else state.picked.delete(d.id);
      refreshSelection();
    });
    pick.append(choice);
    const name = node("th");
    name.scope = "row";
    name.append(identity(d));
    const role = node("td", "role", d.attach_to ? "补登记" : label(modes, d.mode, "未知"));
    if (!d.attach_to && ["active","installing","pending"].includes(d.status)) {
      role.append(node("small","capability","能力 · " + capability(d)));
      role.title = label(modeHelp,d.mode,"");
    }
    const addr = node("td","addr",address(d) || "—");
    addr.title = address(d);
    const current = node("td","current");
    current.append(status(d));
    const seen = node("td","seen");
    seen.append(dateTime(d.last_seen));
    const controls = node("td","row-action");
    const pending = d.status === "pending" || hostPending(d);
    const open = button(pending ? "审批" : "详情", pending ? "primary" : "subtle", () => {
      if (hostPending(d)) {
        if (busy) return;
        begin([d]);
        return hostReview(d,() => openDetails(d));
      }
      openDetails(d);
    });
    open.dataset.id = d.id;
    open.setAttribute("aria-label", open.textContent + " " + deviceName(d));
    if (!pending) open.append(icon("more"));
    tr.addEventListener("click", e => {
      if (!e.target.closest("button,.pick") && !window.getSelection()?.toString()) openDetails(d);
    });
    controls.append(open);
    tr.append(pick,name,role,addr,current,seen,controls);
    list.append(tr);
  }
  byId("rows").replaceChildren(list);
  refreshSelection();
  if (visible.length) empty("no-devices");
  else if (state.devices.length) empty("no-devices","没有符合条件的设备","试试其他设备名称、地址或筛选条件。",true);
  else empty("no-devices","尚无设备","设备首次提交接入申请后，会出现在这里。");
  byId("summary").textContent = "显示 " + visible.length + " 台，共 " + state.devices.length + " 台设备";
}

function renderEvents() {
  const entries = document.createDocumentFragment();
  for (const e of state.events) {
    const item = node("li");
    item.append(node("strong","",label(actions,e.action,e.action || "其他操作")), node("bdi","",e.name || "—"),dateTime(e.at));
    entries.append(item);
  }
  byId("event-list").replaceChildren(entries);
  empty("no-events", state.events.length ? "" : "暂无操作记录","接入申请、权限变更和证书签发记录会显示在这里。");
  byId("summary").textContent = "显示最近 " + state.events.length + " 条操作";
}

function render() {
  const devices = state.page === "devices";
  for (const page of ["devices","events"]) {
    byId(page).hidden = page !== state.page;
    const nav = byId("nav-" + page);
    if (page === state.page) nav.setAttribute("aria-current","page");
    else nav.removeAttribute("aria-current");
  }
  const title = devices ? "设备管理" : "操作记录";
  document.title = title + " · BaoGate";
  byId("heading").textContent = title;
  if (devices) renderDevices();
  else renderEvents();
}

async function sync() {
  if (!session.authenticated) return;
  const revision = ++state.revision;
  const refresh = byId("refresh");
  refresh.disabled = true;
  try {
    const data = await api("overview");
    if (revision !== state.revision) return;
    if (drawer.open) return;
    state.picked.clear();
    state.version = data.revision;
    state.devices = data.devices || [];
    state.events = data.events || [];
    byId("health").textContent = data.issuer_ready ? "签发服务正常" : "签发服务未就绪";
    byId("health").dataset.status = data.issuer_ready ? "active" : "pending";
    byId("service-note").hidden = data.issuer_ready;
    byId("sync-at").textContent = byId("mobile-sync").textContent = "更新于 " + clockFmt.format(new Date());
    note("app-error");
    render();
  } catch (err) {
    if (revision !== state.revision) return;
    note("app-error", "刷新失败，数据可能已过期。" + err.message);
    byId("health").textContent = "状态未知";
    delete byId("health").dataset.status;
  } finally {
    if (revision === state.revision) refresh.disabled = false;
  }
}

for (const b of filters) b.addEventListener("click", () => { state.filter = b.dataset.filter; renderDevices(); });
byId("mode").addEventListener("change", renderDevices);
byId("query").addEventListener("input", renderDevices);
byId("refresh").addEventListener("click", sync);
for (const page of ["devices","events"]) byId("nav-" + page).addEventListener("click", () => {
  state.picked.clear();
  refreshSelection();
  state.page = page;
  render();
});

function row(table, key, value) {
  if (value === undefined || value === null || value === "") return;
  const dd = node("dd");
  dd.append(value);
  table.append(node("dt", "", key), dd);
}

function printKey(labelText, value) {
  const box = node("div", "print");
  const header = node("div", "line");
  header.append(node("strong", "", labelText));
  const code = node("code", "", value);
  if (navigator.clipboard) {
    const copy = button("复制", "subtle", async () => {
      try {
        await navigator.clipboard.writeText(value);
        copy.textContent = "已复制";
      } catch {
        copy.textContent = "请手动选择";
      }
    });
    copy.prepend(icon("copy"));
    copy.setAttribute("aria-label", "复制" + labelText);
    header.append(copy);
  }
  box.append(header,code);
  return box;
}

function checked(name, value, content, initial = false) {
  const wrap = node("label","option");
  const box = node("input");
  box.type = "checkbox";
  box.name = name;
  box.value = value;
  box.checked = initial;
  wrap.append(box,content);
  return wrap;
}

function chosenDevices() {
  return state.visible.filter(d => state.picked.has(d.id));
}

function selectOnly(devices) {
  state.picked = new Set(devices.map(d => d.id));
  refreshSelection();
}

function refreshSelection() {
  const chosen = chosenDevices();
  // A hidden row can never become a batch subject, even when the filter is cleared.
  state.picked = new Set(chosen.map(d => d.id));
  for (const box of byId("rows").querySelectorAll("input")) {
    box.checked = state.picked.has(box.value);
    box.closest("tr").classList.toggle("selected",box.checked);
  }
  const count = chosen.length;
  const all = byId("check-all");
  all.disabled = !state.visible.length;
  all.checked = count > 0 && count === state.visible.length;
  all.indeterminate = count > 0 && !all.checked;
  byId("selection").hidden = !count;
  const tools = byId("batch");
  tools.replaceChildren();
  if (!count) return;
  byId("toast").textContent = "";
  byId("picked-count").textContent = "已选 " + count + " 台";
  const first = chosen[0];
  const same = d => sameType(first,d);
  const similar = byId("similar");
  similar.hidden = !chosen.every(same) || !state.visible.some(d => same(d) && !state.picked.has(d.id));
  const pending = chosen.filter(d => d.status === "pending");
  const attachments = pending.filter(d => d.attach_to);
  const live = chosen.filter(d => d.status === "active");
  const installing = chosen.filter(d => d.status === "installing");
  const option = (name, action, cls="") => tools.append(button(name,cls,() => openBatch(chosen,action)));
  if (count > maxBatch) {
    tools.append(node("span","help","每次最多操作 100 台，请缩小选择范围。"));
  } else if ((pending.length && pending.length !== count) || (installing.length && live.length)) {
    for (const group of [pending,live,installing]) {
      if (group.length) tools.append(button("只选" + statuses[group[0].status] + " " + group.length,"",() => selectOnly(group)));
    }
  } else if (attachments.length && attachments.length !== count) {
    tools.append(button("只选补登记 " + attachments.length,"",() => selectOnly(attachments)),
      button("只选普通申请 " + (pending.length - attachments.length),"",() => selectOnly(pending.filter(d => !d.attach_to))));
  } else if (pending.length) {
    option("拒绝申请","reject","danger-quiet");
    option(attachments.length ? "审批补登记" : "审批接入","approve","primary");
  } else {
    option("撤销设备","revoke","danger-quiet");
    if (live.length) {
      option("调整模式","role");
      if (live.every(isClient)) option(directions.outgoing,"outgoing","primary");
      if (live.every(isHost)) option(directions.incoming,"incoming","primary");
    }
  }
}

byId("check-all").addEventListener("change",e => selectOnly(e.target.checked ? state.visible : []));
byId("unselect").addEventListener("click",() => selectOnly([]));
byId("similar").addEventListener("click",() => {
  const [first] = chosenDevices();
  if (first) selectOnly(state.visible.filter(d => sameType(first,d)));
});

function hero(d) {
  const header = node("div","line device-hero");
  header.append(identity(d),status(d));
  return header;
}

function deviceInfo(d) {
  const info = node("dl");
  if (!d.attach_to) {
    row(info,d.status === "pending" ? "申请模式" : "当前模式",label(modeHelp,d.mode,"未知"));
    row(info,"登记能力",capability(d));
    if (isPaused(d)) row(info,"暂停前模式",label(modes,d.resume_mode,"未记录"));
  }
  row(info,"SSH 地址",address(d));
  if (sshUser(d)) row(info,"默认 SSH 账号",accountName(sshUser(d)));
  if (d.windows_sid) row(info,"Windows 账号 SID",d.windows_sid);
  row(info,"登记时间",dateTime(d.created));
  row(info,"最近活动",dateTime(d.last_seen));
  return info;
}

function keys(d) {
  const fragment = document.createDocumentFragment();
  if (d.fingerprint) fragment.append(printKey("设备公钥指纹",d.fingerprint));
  if (d.host_fingerprint) fragment.append(printKey("SSH 主机指纹",d.host_fingerprint));
  return fragment;
}

function reference(id) {
  const d = editing.index.get(id);
  return d ? deviceName(d) : String(id);
}

function showDrawer(title, children, controls) {
  byId("detail-title").textContent = title;
  byId("detail").replaceChildren(...children);
  byId("actions").replaceChildren(...controls);
  note("detail-error");
  if (!drawer.open) drawer.showModal();
  byId("close").focus({preventScroll:true});
  byId("detail").scrollTop = 0;
}

// Keep previous controls (including individual fingerprint checks) only while
// the same revision and the same list of subjects are under review.
function backToCurrent() {
  const title = byId("detail-title").textContent;
  const children = [...byId("detail").children];
  const controls = [...byId("actions").children];
  const scroll = byId("detail").scrollTop;
  return () => {
    showDrawer(title,children,controls);
    byId("detail").scrollTop = scroll;
  };
}

function cancel(back) {
  return button(back ? "返回" : "取消","",back || (() => drawer.close()));
}

function groupTitle(devices, prefix="已选") {
  const list = node("div","subjects");
  const head = node("strong","",prefix + " " + devices.length + " 台设备");
  const names = node("p","subject-names");
  devices.forEach((d,i) => {
    if (i) names.append("、");
    names.append(node("bdi","",deviceName(d)));
  });
  list.append(head,names);
  return list;
}

function missingCapabilities(d,mode="both") {
  const reasons = [];
  if (isClient({mode}) && !d.can_initiate) reasons.push("缺少发起密钥");
  if (isHost({mode}) && !hasReceiver(d)) {
    reasons.push(hostPending(d) ? "接收申请待审批" : d.host_request?.status === "installing" ?
      "等待安装确认" : isWindows(d) ? "未登记 Windows 接收服务" : "缺少 SSH 主机信息");
  }
  return reasons.join("、");
}

function windowsInstructions() {
  const commands = printKey("在原 Windows 设备上运行",
    "python client/baogate.py --server " + location.origin +
    " windows-host --address <稳定可达 IP> --allow-from <允许的私网来源网段>");
  const box = node("div","windows-steps");
  box.append(
    node("p","help","请先安装 Windows OpenSSH 客户端和服务端，无需启动原 sshd。用原登记账号运行，安装独立服务时由同一账号确认 UAC。支持本地账号和已加入 AD 域的域账号。"),
    commands,
    node("p","help","把两个占位符分别替换为设备的稳定可达 IP 和允许连接的私网来源网段。多个来源可重复传入 --allow-from。"),
    node("p","help","请在待审批列表中逐台核对账号、SID 和两项指纹。批准后等待本机安装确认，中断时用原命令续办。后台不会自动开放端口。安装完成后再调整连接模式和访问权限。")
  );
  return box;
}

function capabilityHelp(devices) {
  const limited = devices.filter(d => missingCapabilities(d));
  if (!limited.length) return [];
  const box = node("section","ability-help");
  box.append(node("strong","","尚需登记的能力"));
  for (const d of limited) {
    const row = node("div","line");
    row.append(node("bdi","",deviceName(d)),node("span","",missingCapabilities(d)));
    box.append(row);
  }
  const instructions = node("details","enroll-steps");
  instructions.append(node("summary","","查看补登记步骤"));
  const old = limited.filter(d => !d.can_initiate && d.imported && !d.fingerprint && !isWindows(d));
  if (old.length) {
    instructions.append(node("p","help","在对应的 Linux 主机上分别运行下方命令。回到待审批列表，逐台核对设备和 SSH 主机指纹，再批准补登记。合并后原模式和授权不变，按需另行调整模式。"));
    for (const d of old) {
      const name = deviceName(d).replaceAll("'","'\\''");
      const pending = [...editing.index.values()].some(p => p.status === "pending" && p.attach_to === d.id);
      if (pending) instructions.append(node("p","notice",deviceName(d) + " 已提交申请，请直接审批，无需再次运行。"));
      instructions.append(printKey(deviceName(d),"python3 -B client/baogate.py --server " + location.origin +
        " join --attach '" + name + "'"));
    }
  }
  if (limited.some(d => !d.can_initiate && !old.includes(d))) {
    instructions.append(node("p","help","发起连接需要本机持有已登记的设备密钥。请在设备上核对接入工具的运行用户、原有密钥和登记状态。管理页无法代替本机生成身份。"));
  }
  const windows = limited.filter(d => isWindows(d) && !hasReceiver(d));
  if (windows.length) {
    if (devices.length > 1) instructions.append(node("p","help","Windows · " + windows.map(deviceName).join("、")));
    instructions.append(windowsInstructions());
  }
  if (limited.some(d => !isWindows(d) && !d.can_receive)) {
    instructions.append(node("p","help","接收入站连接需要受支持的 Linux 主机、运行中的 SSH 服务、可达地址和 SSH 主机公钥。原设备仅登记了发起身份时，先在本机核对这些条件。管理页不能远程安装 SSH 或直接开启入站。"));
    instructions.append(node("p","help","以下命令仅适用于首次接入的新 Linux 主机。将 <可达 IP> 替换为实际地址，一次登记发起和接收能力，初始仅接收。已有设备请勿重复申请。"),
      printKey("新 Linux 主机首次登记","sudo -H python3 client/baogate.py --server " + location.origin + " join --address <可达 IP>"));
  }
  box.append(instructions);
  return [box];
}

function hostDecision(d,action) {
  if (!editing?.revision || editing.devices.length !== 1 || editing.devices[0] !== d || !hostPending(d)) {
    return note("detail-error","接收申请已变化，请刷新后重试。");
  }
  submitChange("hosts",{revision:editing.revision,target:d.id,action});
}

function hostInfo(request) {
  const info = node("dl","host-fields");
  row(info,"申请地址",address(request));
  row(info,"本机登录名",request.user);
  row(info,"账号 SID",request.windows_sid);
  return info;
}

function hostReview(d,back) {
  const request = d.host_request;
  if (!hostPending(d) || busy) return;
  const children = [
    hero(d),node("p","notice","请与这台 Windows 设备上的申请信息逐项核对。批准后仍需等待本机安装确认，当前发起权限和已有授权不变。"),
    hostInfo(request)
  ];
  if (d.fingerprint) children.push(printKey("设备公钥指纹",d.fingerprint));
  if (request.host_fingerprint) children.push(printKey("SSH 主机指纹",request.host_fingerprint));
  const approve = button("批准申请","primary",() => hostDecision(d,"approve"));
  approve.disabled = true;
  if (d.fingerprint && request.host_fingerprint && request.user && request.windows_sid && request.address && request.port) {
    const check = checked("host-verified",d.id,node("span","","我已核对设备公钥指纹、SSH 主机指纹、本机登录名和账号 SID"));
    check.classList.add("consent");
    check.addEventListener("change",event => { approve.disabled = !event.target.checked; });
    children.push(check);
  } else children.push(node("p","notice trouble","申请信息不完整，无法批准。请在原设备上核对接收配置。"));
  const reject = button("拒绝","danger-quiet",() => {
    const warning = node("p","notice trouble","只拒绝这次接收申请。设备将保留原有身份、连接模式和访问权限。");
    showDrawer("拒绝 Windows 接收申请",[hero(d),hostInfo(request),warning],
      [cancel(backToCurrent()),button("确认拒绝","danger",() => hostDecision(d,"reject"))]);
  });
  showDrawer("审核 Windows 接收申请",children,[cancel(back),reject,approve]);
}

function hostProgress(d) {
  const panel = node("section","host-progress");
  const pending = hostPending(d);
  panel.append(node("strong","",pending ? "Windows 接收申请待审批" : "已批准，等待本机安装确认"),
    hostInfo(d.host_request));
  if (pending) {
    panel.append(button("审核接收申请","primary",() => hostReview(d,backToCurrent())));
  } else {
    panel.append(node("p","help","安装确认前不能开启接收。现有发起权限继续有效。若安装中断，请在原设备上使用相同的 windows-host 命令续办。"));
  }
  return panel;
}

function begin(devices) {
  editing = {
    devices, revision:state.version,
    index:new Map(state.devices.map(d => [d.id,d]))
  };
}

function openBatch(devices,action) {
  if (busy || !devices.length) return;
  begin(devices);
  if (action === "approve") return approval();
  if (action === "role") return roleEditor();
  if (Object.hasOwn(directions,action)) return accessEditor(action);
  showDrawer(verbs[action],[groupTitle(devices)],[cancel()]);
  preview(action,{},false);
}

function openDetails(d) {
  if (busy) return;
  begin([d]);
  if (d.status === "pending") return approval();
  const active = d.status === "active";
  const children = [hero(d),deviceInfo(d)];
  if (d.status === "installing") children.push(node("p","notice","等待设备安装 SSH 信任并报告完成。安装成功后才能调整连接模式，请另行测试实际连接。"));
  if (isPaused(d)) children.push(node("p","notice","暂停期间不签发新证书。以下授权仍保留，恢复后可按原模式使用。"));
  if (active) {
    if (d.host_request) children.push(hostProgress(d));
    const edit = button("调整模式","",() => roleEditor(backToCurrent()));
    children.push(edit,...capabilityHelp([d]));
  }
  if (active || d.status === "installing") {
    if (d.ssh_user) children.push(accountList(d));
    children.push(permissionSummary(d,"outgoing"),permissionSummary(d,"incoming"));
  }
  children.push(keys(d));
  const controls = [];
  if (active || d.status === "installing") controls.push(button("撤销设备","danger-quiet",() => preview("revoke")));
  controls.push(button("完成","",() => drawer.close()));
  showDrawer("设备详情",children,controls);
}

function linked(d,peer,out) {
  return out ? (d.targets || []).includes(peer.id) : (peer.targets || []).includes(d.id);
}

function accountName(user,host) {
  const name = node("bdi",user === "root" ? "login-name privileged" : "login-name",
    host ? user + "@" + host : user);
  if (user === "root") name.append(node("small","","系统最高权限"));
  return name;
}

function canManageAccounts(d) {
  return d.status === "active" && isHost(d);
}

function accountList(d) {
  const section = node("section","scope logins");
  const accounts = isWindows(d) ? [] : d.accounts || [];
  const title = node("div","line");
  title.append(node("strong","","登录账号"));
  const editable = canManageAccounts(d);
  if (!isWindows(d) && editable && accounts.length < 64) {
    title.append(button("添加账号","subtle",() => registerAccount(d,backToCurrent())));
  }
  section.append(title,node("p","help",isWindows(d) ?
    "Windows 仅允许使用已绑定 SID 的本地或 AD 域账号，暂不支持额外账号。" :
    "每个系统账号独立授权，连接时使用 账号@设备名。"));
  if (!editable) section.append(node("p","help","开启接收后可管理此账号的访问权限。"));
  else if (accounts.length >= 64) section.append(node("p","help","这台主机已达到 64 个额外账号的上限。"));
  function entry(user,count,account) {
    const line = node("div","line login-row");
    const info = node("div");
    info.append(accountName(user,deviceName(d)),
      node("small","",(account ? "额外账号" : "默认账号") + " · 已授权 " + count + " 台"));
    line.append(info);
    if (account || editable) {
      const manage = button(editable ? "管理" : "查看","subtle",() => {
        if (account) accountEditor(d,account,backToCurrent());
        else accessEditor("incoming",backToCurrent());
      });
      manage.setAttribute("aria-label",manage.textContent + "账号 " + user);
      line.append(manage);
    }
    section.append(line);
  }
  entry(d.ssh_user,[...editing.index.values()].filter(source => linked(d,source,false)).length);
  for (const account of accounts) entry(account.user,account.clients.length,account);
  return section;
}

function changeAccount(d,action,fields) {
  if (!editing?.revision || editing.devices.length !== 1 || editing.devices[0] !== d || isWindows(d) || !canManageAccounts(d)) {
    return note("detail-error","主机状态已变化，请刷新后重试。");
  }
  submitChange("accounts",{revision:editing.revision,target:d.id,action,...fields});
}

function registerAccount(d,back) {
  const label = node("label","account-input","现有系统账号");
  const input = node("input");
  input.name = "user";
  input.type = "text";
  input.placeholder = "例如 deploy";
  input.spellcheck = false;
  input.autocomplete = "off";
  input.autocapitalize = "none";
  input.required = true;
  label.append(input);
  const hint = node("p","help","长度为 1 到 32 个字符，以英文字母或下划线开头，还可使用数字和连字符。");
  const effect = node("div","account-effect");
  effect.setAttribute("aria-live","polite");
  const register = button("添加账号","primary",() => {
    if (validate()) changeAccount(d,"register",{user:input.value.trim()});
  });
  function validate() {
    const user = input.value.trim();
    const invalid = !/^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$/.test(user);
    const duplicate = d.ssh_user === user || (d.accounts || []).some(a => a.user === user);
    register.disabled = invalid || duplicate;
    input.setAttribute("aria-invalid",String(Boolean(user && register.disabled)));
    effect.replaceChildren();
    if (!user) return false;
    if (register.disabled) {
      effect.append(node("p","notice trouble",duplicate ? "该账号已经登记。" : "账号名格式有误，请按上面的规则填写。"));
      return false;
    }
    effect.append(accountName(user,deviceName(d)),node("p","help","初始授权为 0 台，不影响任何现有账号。"));
    return true;
  }
  validate();
  input.addEventListener("input",validate);
  showDrawer("添加登录账号",[hero(d),node("p","help","请使用这台主机上已有的 SSH 账号。BaoGate 不会创建系统用户，也无需重新登记设备。添加后需将公钥授权行安装到对应账号。"),
    label,hint,effect],[cancel(back),register]);
  input.focus();
}

function accountTrust(account,open,removing=false) {
  const section = node("details","account-trust");
  section.open = open;
  section.append(node("summary","","查看公钥授权行"));
  if (account.trust) {
    section.append(node("p","help",removing ? "只删除与下方完全相同的公钥授权行。" :
      "将下方完整的一行追加到 " + account.user + " 的 ~/.ssh/authorized_keys，保留原有内容。"),
      printKey("公钥授权行",account.trust));
  } else section.append(node("p","notice","未取得公钥授权行，请刷新后重试。"));
  return section;
}

function accountEditor(d,account,back,created=false) {
  const heading = accountName(account.user,deviceName(d));
  const explanation = node("p","help",(created ? "已登记账号，尚未授权任何设备。" : "") +
    "未安装公钥授权行时无法通过此账号登录。登录后具有该账号的现有系统权限。");
  const children = [heading,explanation,accountTrust(account,created)];
  if (!canManageAccounts(d)) {
    children.push(node("p","help","此主机暂不可被访问，账号管理已暂停。"));
    return showDrawer("登录账号",children,[cancel(back)]);
  }
  const picker = peerPicker("incoming","clients","谁能使用这个账号","replace",[d],null,account.clients);
  const effect = node("div","account-effect");
  effect.setAttribute("aria-live","polite");
  const save = button("保存权限","primary",() => {
    if (update()) changeAccount(d,"access",{account:account.id,clients:picker.selected()});
  });
  const current = new Set(account.clients);
  const unavailable = account.clients.filter(id => {
    const peer = editing.index.get(id);
    return !peer || !(isClient(peer) || isPaused(peer)) || peer.status !== "active" || peer.id === d.id;
  });
  function update() {
    const selected = new Set(picker.selected());
    const added = [...selected].filter(id => !current.has(id));
    const removed = [...current].filter(id => !selected.has(id));
    effect.replaceChildren();
    save.disabled = unavailable.length > 0 || !added.length && !removed.length;
    if (unavailable.length) {
      effect.append(node("p","notice","已有授权包含状态异常的设备。为避免覆盖原授权，请先刷新。"));
      return false;
    }
    if (added.length) effect.append(node("p","grant","新增 " + added.length + " 台 · " + added.map(reference).join("、")));
    if (removed.length) {
      effect.append(node("p","privileged","移除 " + removed.length + " 台 · " + removed.map(reference).join("、")),
        node("p","help","移除后停止签发新证书，现有证书和已建立的连接仍可能有效。"));
    }
    if (added.length || removed.length) {
      effect.append(node("p","help","保存后 " + selected.size + " 台设备保留 " + account.user + " 的授权。其他账号不变。"));
    }
    save.textContent = save.disabled ? "保存权限" : "保存权限（" +
      [added.length ? "+" + added.length : "",removed.length ? "−" + removed.length : ""].filter(Boolean).join(" / ") + "）";
    return !save.disabled;
  }
  const remove = button("移除账号","danger-quiet",() => confirmRemoveAccount(d,account,backToCurrent()));
  const line = node("div","line account-remove");
  line.append(node("small","","只移除 BaoGate 中的登记"),remove);
  picker.section.addEventListener("change",update);
  update();
  children.push(picker.section,effect,line);
  showDrawer("管理登录账号",children,[cancel(back),save]);
}

function confirmRemoveAccount(d,account,back) {
  const names = account.clients.map(reference);
  const impact = names.length ? "以下 " + names.length + " 台设备将失去此账号的授权。" + names.join("、") :
    "当前没有设备获准使用此账号。";
  const children = [accountName(account.user,deviceName(d)),node("p","notice trouble",impact),
    node("p","help","只会移除这个账号在 BaoGate 的登记和授权。主机、系统用户和其他账号均保留。"),
    node("p","help","请另行从该用户的 authorized_keys 中删除下方对应的一行。已签发的证书可能继续有效至到期，现有 SSH 会话需单独结束。"),
    accountTrust(account,false,true)];
  showDrawer("移除登录账号",children,[cancel(back),
    button("确认移除","danger",() => changeAccount(d,"remove",{account:account.id}))]);
}

function permissionSummary(d,direction) {
  const out = direction === "outgoing";
  const enabled = out ? isClient(d) : isHost(d);
  const items = [...editing.index.values()].filter(peer => linked(d,peer,out));
  const section = node("section","scope");
  const heading = node("div","line");
  heading.append(node("strong","",directions[direction] + " · " + items.length));
  if (d.status === "active" && enabled) {
    const edit = button("调整","subtle",() => accessEditor(direction,backToCurrent()));
    edit.setAttribute("aria-label","调整" + directions[direction]);
    heading.append(edit);
  }
  section.append(heading);
  if (enabled) section.append(node("p","help",out ? "下列授权仅适用于对方的默认账号。" : "下列授权仅适用于本机默认账号。"));
  if (!items.length) section.append(node("p","help",enabled ? "尚未授权任何设备。" : "此方向未开启。"));
  for (const peer of items) {
    const row = node("div","line peer-line");
    row.append(identity(peer,true,out),status(peer,true));
    section.append(row);
  }
  if (out) {
    const others = [];
    for (const host of editing.index.values()) {
      for (const account of host.accounts || []) {
        if (account.clients.includes(d.id)) others.push(accountName(account.user,deviceName(host)));
      }
    }
    if (others.length) {
      const extra = node("div","extra-access");
      extra.append(node("strong","","另有 " + others.length + " 个独立账号"),...others,
        node("small","","在对应主机的“登录账号”中调整。"));
      section.append(extra);
    }
  }
  return section;
}

function approval() {
  const devices = editing.devices;
  const attach = devices[0].attach_to;
  const single = devices.length === 1;
  const heading = attach ? "审批补登记 · " + devices.length + " 台" : (single ? "审批设备接入" : "审批 " + devices.length + " 台设备");
  const explanation = attach ?
    "逐台核对发起设备公钥和已有主机的 SSH 指纹。批准后只合并发起身份，保留原模式和授权，不自动开通访问。" :
    "请逐台核对设备本机显示的指纹。名称和地址不足以证明身份。";
  const children = [node("p","notice",explanation)];
  const checks = [];
  let missing = false;
  for (const d of devices) {
    const item = node("section","review-device");
    item.append(hero(d));
    if (attach) {
      const host = editing.index.get(d.attach_to);
      item.append(node("p","help","合并到已登记主机 " + reference(d.attach_to) +
        (host ? " · " + address(host) + " · 当前" + modes[host.mode] : "")));
    } else if (single) item.append(deviceInfo(d));
    else item.append(node("p","help",[modes[d.mode],address(d)].filter(Boolean).join(" · ")));
    if (!attach && d.mode === "client" && d.host_fingerprint) {
      item.append(node("p","notice","同时登记 SSH 主机信息，初始仅发起。安装 SSH 信任成功后才能启用入站访问。"));
    }
    item.append(keys(d));
    if (!d.fingerprint || ((isHost(d) || attach || d.can_receive) && !d.host_fingerprint)) {
      item.append(node("p","notice trouble","缺少指纹，无法安全批准。请重新提交申请。"));
      missing = true;
    } else {
      const confirm = checked("checked",d.id,node("span","",d.host_fingerprint ?
        "我已核对设备公钥和 SSH 主机指纹" : "我已核对这台设备的指纹"));
      confirm.classList.add("consent");
      const input = confirm.querySelector("input");
      input.setAttribute("aria-label","我已核对 " + deviceName(d) + " 的指纹");
      checks.push(input);
      item.append(confirm);
    }
    children.push(item);
  }
  if (!attach) children.push(node("p","help","访问权限默认留空。以下授权只用于目标主机的默认账号，登录后拥有该系统账号的现有权限。"));
  const params = {};
  for (const direction of attach ? [] : ["outgoing","incoming"]) {
    const out = direction === "outgoing";
    const affected = devices.filter(out ? isClient : isHost);
    if (!affected.length) continue;
    const field = out ? "targets" : "clients";
    const title = directions[direction] + (single ? "" : " · 适用 " + affected.length + " 台");
    const picker = peerPicker(direction,field,title,"add",affected,attach);
    params[field] = picker.selected;
    children.push(picker.section);
  }
  const next = button("预览审批","primary",() => preview("approve",{
    targets:params.targets?.() || [], clients:params.clients?.() || []
  }));
  next.disabled = true;
  for (const box of checks) box.addEventListener("change",() => {
    next.disabled = missing || !checks.every(b => b.checked);
  });
  showDrawer(heading,children,[button("拒绝申请","danger-quiet",() => preview("reject")),next]);
}

function modeBlocked(d,key) {
  if (key !== "resume") return missingCapabilities(d,key);
  if (!isPaused(d)) return "当前未暂停";
  if (!["client","target","both"].includes(d.resume_mode)) return "未记录暂停前模式";
  return missingCapabilities(d,d.resume_mode);
}

function roleEditor(back, devices=editing.devices, preferred=null) {
  const first = devices[0];
  const same = devices.every(d => d.mode === first.mode);
  const omitted = editing.devices.filter(d => !devices.includes(d));
  const choices = node("fieldset","modes");
  choices.append(node("legend","","调整后的连接模式"));
  const children = [groupTitle(devices,omitted.length ? "本次仅调整" : "已选")];
  if (omitted.length) {
    const skipped = groupTitle(omitted,"本次跳过");
    skipped.append(button("恢复全部选择","subtle",() => roleEditor(back)));
    children.push(skipped);
  }
  const overview = node("div","mode-overview");
  for (const d of devices) {
    const row = node("div","line");
    row.append(node("bdi","",deviceName(d)),node("span","",modes[d.mode] +
      (isPaused(d) && d.resume_mode ? "（原" + modes[d.resume_mode] + "）" : "") + " · 能力 " + capability(d)));
    overview.append(row);
  }
  children.push(overview,...capabilityHelp(devices),choices);
  const feedback = node("p","help mode-feedback");
  children.push(feedback);
  let mode = preferred || (same ? first.mode : null);
  const next = button("预览调整","primary",() => preview("role",{mode},true,devices));
  function select(key) {
    mode = key;
    const unchanged = devices.every(d => d.mode === key);
    next.disabled = !key || unchanged || devices.some(d => modeBlocked(d,key));
    feedback.textContent = !key ? "请选择一个连接模式。" : unchanged ? "当前模式未改变，请选择其他模式后预览。" :
      key === "off" ? "暂停只停止新证书签发，保留所有授权和暂停前的模式。" :
      key === "resume" ? "将按每台设备暂停前的模式恢复，保留的授权可重新使用。" :
      "改为仅发起或仅接收时，会移除关闭方向的授权，包括额外账号。请在预览中核对变更。";
  }
  const modesToShow = devices.some(isPaused) ? {resume:"恢复原模式",...modes} : modes;
  for (const [key,title] of Object.entries(modesToShow)) {
    const blocked = devices.filter(d => modeBlocked(d,key));
    const eligible = devices.filter(d => !modeBlocked(d,key));
    const line = node("span");
    line.append(node("strong","",key === "off" ? "暂停连接" : title),node("small","",modeHelp[key]));
    const option = checked("mode",key,line,mode === key);
    const input = option.querySelector("input");
    input.type = "radio";
    input.disabled = blocked.length > 0;
    input.addEventListener("change",() => select(key));
    choices.append(option);
    if (blocked.length) {
      const reason = node("div","restricted");
      const names = blocked.map(d => deviceName(d) + "（" + modeBlocked(d,key) + "）").join("、");
      reason.append(node("p","help",eligible.length ? "将跳过 " + names : "不可选 · " + names));
      if (eligible.some(d => d.mode !== key)) {
        const narrow = button("仅选择符合条件的 " + eligible.length + " 台","subtle",() => roleEditor(back,eligible,key));
        narrow.title = "仅对符合条件的设备选择“" + title + "”";
        narrow.dataset.mode = key;
        reason.append(narrow);
      } else if (eligible.length) reason.append(node("p","help","其余设备已是此模式。"));
      choices.append(reason);
    }
  }
  select(mode);
  showDrawer("调整连接模式",children,[cancel(back),next]);
}

function peerPicker(direction,field,title,operation,subjects,exclude,accountClients) {
  const out = direction === "outgoing";
  const section = node("fieldset","peers");
  section.append(node("legend","",title));
  const list = node("div","check-list");
  const entries = [];
  const preserved = [];
  for (const peer of editing.index.values()) {
    if (peer.id === exclude || peer.status !== "active") continue;
    const eligible = subjects.filter(d => d.id !== peer.id);
    if (!eligible.length) continue;
    const current = accountClients ? Number(accountClients.includes(peer.id)) : eligible.filter(d => linked(d,peer,out)).length;
    const paused = isPaused(peer);
    if (paused) {
      if (!current) continue;
      if (!accountClients && operation !== "remove") {
        if (operation === "replace") preserved.push(peer);
        continue;
      }
    } else if (!(out ? isHost(peer) : isClient(peer))) continue;
    if (operation === "remove" && !current) continue;
    const item = identity(peer,true,out);
    if (paused) item.lastChild.append(node("small","paused-note",accountClients ?
      "已暂停 · 保留授权，取消勾选可移除" : "已暂停 · 可移除保留的授权"));
    if (current && !accountClients) item.lastChild.append(node("small","coverage","已有授权 " + current + "/" + eligible.length));
    const complete = current === eligible.length;
    const label = checked(field,peer.id,item,operation === "replace" && complete);
    const box = label.querySelector("input");
    box.disabled = operation === "add" && complete;
    entries.push({peer,label,box,paused});
    list.append(label);
  }
  const selected = () => entries.filter(e => e.box.checked).map(e => e.peer.id);
  const count = node("span","help");
  const toggle = node("button","subtle");
  toggle.type = "button";
  const line = node("div","line pick-tools");
  line.append(count,toggle);
  const search = node("input");
  search.type = "search";
  search.placeholder = "搜索对端设备";
  search.setAttribute("aria-label",title + "，搜索对端设备");
  function visible() {
    return entries.filter(e => !e.label.hidden && !e.box.disabled && !(accountClients && e.paused));
  }
  function update() {
    const available = visible();
    const hidden = entries.filter(e => e.label.hidden && e.box.checked).length;
    count.textContent = "已选 " + selected().length + " 台" + (hidden ? "，其中隐藏 " + hidden + " 台" : "");
    toggle.disabled = !available.length;
    const scope = accountClients && entries.some(e => e.paused) ? "未暂停设备" : "当前结果";
    toggle.textContent = available.length && available.every(e => e.box.checked) ? "取消勾选" + scope : "全选" + scope;
  }
  toggle.addEventListener("click",() => {
    const rows = visible();
    const check = rows.some(e => !e.box.checked);
    for (const e of rows) e.box.checked = check;
    section.dispatchEvent(new Event("change",{bubbles:true}));
  });
  section.addEventListener("change",update);
  search.addEventListener("input",() => {
    for (const e of entries) e.label.hidden = !searchable(e.peer,search.value.trim().toLowerCase());
    update();
  });
  if (entries.length > 5) section.append(search);
  if (entries.length) section.append(line,list);
  else section.append(node("p","help",operation === "remove" ? "没有可移除的有效授权。" : "没有符合条件的已启用设备。"));
  if (preserved.length) section.append(node("p","help preserved","保留暂停设备的授权 · " +
    preserved.map(deviceName).join("、") + "。如需撤权，请切换到“移除”。"));
  update();
  return {section,selected};
}

function accessEditor(direction,back) {
  const subjects = editing.devices;
  const tabs = node("div","operations");
  const holder = node("div");
  const tip = node("p","help");
  const next = button("预览调整","primary",() => preview("access",{direction,operation,peers:picker.selected()}));
  let operation, picker;
  function update() {
    next.disabled = !picker.selected().length && operation !== "replace";
  }
  function choose(op) {
    if (op === operation) return;
    operation = op;
    for (const tab of tabs.children) tab.setAttribute("aria-pressed",String(tab.dataset.operation === op));
    tip.className = op === "replace" ? "notice" : "help";
    tip.textContent = {
      add:"增加选中的访问关系，保留原有授权。",
      remove:"只移除勾选的访问关系，包括明确勾选的暂停设备。安装中的授权会保留。",
      replace:"只替换当前可用的设备。默认选中所有适用设备共有的授权，空选会清空此方向的有效授权。暂停和安装中的授权会保留。"
    }[op];
    picker = peerPicker(direction,"peers",direction === "outgoing" ? "选择可访问的设备" : "选择允许访问的设备",op,subjects);
    holder.replaceChildren(picker.section);
    update();
  }
  for (const [key,text] of Object.entries(operations)) {
    const tab = button(text,"",() => choose(key));
    tab.dataset.operation = key;
    tabs.append(tab);
  }
  holder.addEventListener("change",update);
  choose("add");
  const scope = node("p","help login-scope","这里只调整默认 SSH 账号的访问权限，其他账号独立授权。");
  if (direction === "incoming") {
    for (const d of subjects) if (d.ssh_user) scope.append(accountName(d.ssh_user,deviceName(d)));
  }
  showDrawer(directions[direction],[groupTitle(subjects),scope,tabs,tip,holder],[cancel(back),next]);
}

function edgeList(title,edges,kind) {
  const block = node("section","changes " + kind);
  block.append(node("strong","",title + " " + edges.length + " 条"));
  const list = node("ol");
  for (const [source,target,user] of edges) {
    const line = node("li");
    const account = user || editing.index.get(target)?.ssh_user;
    line.append(node("bdi","",reference(source)),node("span","arrow","→"),
      account ? accountName(account,reference(target)) : node("bdi","",reference(target)));
    list.append(line);
  }
  block.append(list);
  return block;
}

function changes(request,data,back) {
  const {action,ids} = request;
  const {added,removed,changed,confirmation,account_removed:extraRemoved=[]} = data;
  const warning = ["reject","revoke"].includes(action) || request.operation === "replace" ||
    removed.length > 0 || extraRemoved.length > 0;
  const subjects = editing.devices.filter(d => ids.includes(d.id));
  const skipped = editing.devices.filter(d => !ids.includes(d.id));
  const children = [groupTitle(subjects,"本次选择")];
  if (skipped.length) children.push(groupTitle(skipped,"本次跳过"));
  const details = node("dl","impact");
  if (action === "access") {
    row(details,"调整方向",directions[request.direction]);
    row(details,"操作",operations[request.operation]);
  } else if (action === "role") {
    for (const d of subjects) {
      const mode = data.modes?.[d.id] || (request.mode === "resume" ? d.resume_mode : request.mode);
      if (!Object.hasOwn(modes,mode)) throw new Error("预览缺少设备的最终模式，请关闭后刷新列表。");
      row(details,deviceName(d),modes[d.mode] + " → " + modes[mode]);
    }
    if (request.mode === "off") {
      children.push(node("p","notice","暂停后停止新证书签发，保留全部授权。已签发的证书和现有连接可能继续有效。"));
    } else if (request.mode === "resume") {
      children.push(node("p","help","按每台设备暂停前的模式恢复，保留的授权将重新生效。"));
    } else if (removed.length || extraRemoved.length) {
      children.push(node("p","notice","关闭的连接方向会删除下方所列授权。以后重新开启时需要重新授权。"));
    }
  } else if (action === "approve") {
    if (subjects[0].attach_to) {
      children.push(node("p","help","只合并设备身份，各主机的原有模式与授权保持不变。"));
      for (const d of subjects) row(details,deviceName(d),"合并到 " + reference(d.attach_to));
    } else for (const d of subjects) {
      const mode = node("span","",modes[d.mode]);
      if (d.ssh_user) mode.append(accountName(d.ssh_user));
      row(details,deviceName(d),mode);
    }
  }
  row(details,"变动设备",changed.length + " 台");
  if (data.skipped_self) row(details,"已跳过自连接",data.skipped_self + " 条");
  children.push(details);
  if (changed.length && (changed.length !== ids.length || changed.some(id => !ids.includes(id)))) {
    children.push(node("p","help","涉及设备包括 " + changed.map(reference).join("、")));
  }
  if (action === "revoke") {
    children.push(node("p","notice trouble","撤销后，BaoGate 将停止为所选设备签发新的访问证书。恢复访问需重新接入。"));
    if (editing.devices.some(d => d.imported)) {
      children.push(node("p","help","选中项包含已导入的主机。撤销只影响本平台的签发，原有独立管理通道需另行处理。"));
    }
  } else if (action === "reject") {
    children.push(node("p","notice trouble","所选申请将被拒绝，设备不会获得新权限。"));
  }
  if (action === "revoke" || removed.length || extraRemoved.length) {
    children.push(node("p","notice","已签发的证书仍可使用至到期。已经建立的 SSH 连接需另行结束。"));
  }
  if (added.length || removed.length || extraRemoved.length) {
    children.push(node("p","help","箭头从发起连接的设备指向被访问的设备。"));
    if (added.length) {
      const grantsRoot = added.some(([,id]) => editing.index.get(id)?.ssh_user === "root");
      children.push(node("p",grantsRoot ? "notice trouble" : "help",
        "登录后拥有对应系统账号的现有权限。" + (grantsRoot ? "其中 root 拥有系统最高权限。" : "")));
    }
    if (removed.length) children.push(edgeList("移除访问",removed,"removed"));
    if (extraRemoved.length) children.push(edgeList("移除其他账号授权",extraRemoved,"removed"));
    if (added.length) children.push(edgeList("新增访问",added,"added"));
  } else if (action === "approve") {
    children.push(node("p","help","这次审批不新增访问权限。"));
  }
  const apply = button("确认" + verbs[action],warning ? "danger" : "primary",() => {
    submitChange("batch",{...request,confirmation});
  });
  const effective = Boolean(changed.length || added.length || removed.length || extraRemoved.length);
  if (!effective) {
    children.push(node("p","notice","没有需要更改的项目，请返回调整。"));
    apply.disabled = true;
  } else if (warning) {
    const consent = checked("confirm","ok",node("span","","我已核对所选设备和变更范围"));
    consent.classList.add("consent");
    const box = consent.querySelector("input");
    apply.disabled = true;
    box.addEventListener("change",() => { apply.disabled = !box.checked; });
    children.push(consent);
  }
  showDrawer("预览" + verbs[action],children,[cancel(back),apply]);
}

function preview(action,params={},returnToEditor=true,subjects=editing?.devices) {
  if (busy || !editing) return;
  const ids = subjects.map(d => d.id);
  if (!editing.revision) return note("detail-error","缺少设备版本，请关闭后刷新列表。");
  if (ids.length > maxBatch || !ids.length) return note("detail-error","每次可操作 1 到 100 台设备。");
  if (action === "approve" && subjects.some(d => !!d.attach_to !== !!subjects[0].attach_to)) {
    return note("detail-error","补登记与普通申请需要分开审批。");
  }
  if (["targets","clients","peers"].some(key => params[key]?.length > 512)) {
    return note("detail-error","每个方向最多选择 512 台对端设备，请缩小范围。");
  }
  submitChange("batch",{revision:editing.revision,ids,action,...params,preview:true},returnToEditor);
}

async function submitChange(endpoint,payload,returnToEditor=false) {
  if (busy || !editing || !session.authenticated) return;
  const current = editing;
  const csrf = session.csrf;
  const previewing = payload.preview === true;
  const back = returnToEditor ? backToCurrent() : null;
  const controls = [...drawer.querySelectorAll("input:enabled,button:enabled,select:enabled")];
  const active = document.activeElement;
  busy = true;
  note("detail-error");
  drawer.setAttribute("aria-busy","true");
  controls.forEach(control => { control.disabled = true; });
  try {
    const result = await api(endpoint,payload);
    if (!session.authenticated || session.csrf !== csrf || editing !== current) return;
    if (previewing) {
      if (!result.confirmation || ![result.added,result.removed,result.changed,result.account_removed ?? []].every(Array.isArray)) {
        throw new Error("预览不完整，请关闭后刷新列表。");
      }
      const {preview:unused,...request} = payload;
      changes(request,result,back);
      return;
    }
    if (!result.ok) throw new Error("提交结果未确认，请关闭后刷新核对。");
    drawer.close();
    selectOnly([]);
    const accountChange = endpoint === "accounts";
    if (endpoint === "hosts") {
      toast(payload.action === "approve" ? "已批准接收申请，等待 Windows 本机安装确认。" : "已拒绝接收申请，原有授权不变。");
    } else toast(accountChange ? actions["account_" + payload.action] + "成功" :
      verbs[payload.action] + "成功，共处理 " + payload.ids.length + " 台设备");
    await sync();
    if (session.authenticated && session.csrf === csrf) {
      if (accountChange && payload.action === "register" && !drawer.open) {
        const host = state.devices.find(d => d.id === payload.target);
        const account = host?.accounts?.find(a => a.user === payload.user);
        if (account) {
          begin([host]);
          accountEditor(host,account,() => openDetails(host),true);
          return;
        }
      }
      const target = endpoint === "batch" ? payload.ids[0] : payload.target;
      const first = [...byId("rows").querySelectorAll("button")].find(b => b.dataset.id === target);
      (first || byId("heading")).focus({preventScroll:true});
    }
  } catch (err) {
    if (!session.authenticated || session.csrf !== csrf || editing !== current) return;
    if (err.status === 409) {
      drawer.close();
      selectOnly([]);
      toast("设备状态已变化，请重新核对后操作。");
      await sync();
    } else {
      note("detail-error",err.message);
    }
  } finally {
    busy = false;
    drawer.removeAttribute("aria-busy");
    controls.forEach(control => { control.disabled = false; });
    if (drawer.open && active?.isConnected) active.focus({preventScroll:true});
  }
}

byId("device-form").addEventListener("submit",event => event.preventDefault());

byId("close").addEventListener("click", () => drawer.close());
drawer.addEventListener("cancel",e => { if (busy) e.preventDefault(); });
drawer.addEventListener("close",() => { if (!drawer.open) editing = null; });

// Recheck a restored page and avoid overwriting in-progress approval choices.
window.addEventListener("pageshow", e => { if (e.persisted) { lock(); start(); } });
function refreshIfIdle() {
  if (session.authenticated && !document.hidden && !drawer.open && !byId("refresh").disabled &&
      !busy && !state.picked.size && !byId("rows").contains(document.activeElement)) sync();
}
document.addEventListener("visibilitychange", async () => {
  if (document.hidden || !session.authenticated) return;
  if (Date.now() >= expiresAt) return lock("会话已过期，请重新登录。");
  const csrf = session.csrf;
  try {
    const data = await api("session");
    if (!session.authenticated || session.csrf !== csrf) return;
    if (!data.authenticated || data.csrf !== csrf) return lock("会话已变化，请重新登录。");
    armExpiry(data.expires_in);
    refreshIfIdle();
  } catch {
    if (session.authenticated && session.csrf === csrf) lock("无法核对会话，请重新登录。");
  }
});
setInterval(refreshIfIdle, 30000);
start();
