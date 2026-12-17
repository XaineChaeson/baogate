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
  history: "M3 4v5h5M3 9a9 9 0 1 1 .5 7M12 7v5l3.5 2",
  exit: "M10 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h5m-1-9h12m-5-5 5 5-5 5",
  refresh: "M20 4v6h-6M4 20v-6h6M20 10A8.3 8.3 0 0 0 4.3 8M4 14a8.3 8.3 0 0 0 15.7 2",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6",
  close: "m6 6 12 12M18 6 6 18",
  more: "m9 6 6 6-6 6",
  copy: "M10 8h9a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2m5-4V3H4a1 1 0 0 0-1 1v11h1",
  alert: "M11 4 2 19a1 1 0 0 0 1 1.5h18a1 1 0 0 0 1-1.5L13 4a1.2 1.2 0 0 0-2 0M12 10v4m0 3h.01"
};
const modes = {client: "客户端", target: "目标主机", both: "双向设备"};
const statuses = {active: "已启用", pending: "待审批", installing: "安装中", rejected: "已拒绝", revoked: "已撤销"};
const actions = {setup: "绑定管理员通行密钥", login: "管理员登录", import: "导入主机", join: "提交接入申请",
  admin_reset: "重置管理员登录方式",
  approve: "批准接入", reject: "拒绝申请", revoke: "撤销设备", activate: "启用设备", access: "更新访问权限", sign: "签发 SSH 证书"};
const session = {authenticated: false, setup: false, oidc: false, csrf: ""};
const state = {devices: [], events: [], filter: "all", page: "devices", revision: 0};
const filters = [...byId("filters").querySelectorAll("button")];
const drawer = byId("drawer");
const label = (map, key, fallback) => Object.prototype.hasOwnProperty.call(map, key) ? map[key] : fallback;
const isClient = d => ["client", "both"].includes(d.mode);
const isHost = d => ["target", "both"].includes(d.mode);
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
      throw new Error(typeof data?.error === "string" ? data.error : fallback);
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

function identity(d, small = false) {
  const group = node("div", "identity");
  const glyph = node("span", "glyph");
  glyph.append(icon(d.mode));
  const text = node("div");
  const title = node("bdi", "name", deviceName(d));
  title.title = deviceName(d);
  text.append(title);
  const lines = small ? [address(d), d.platform] : [d.platform, d.imported ? "已导入" : ""];
  if (lines.some(Boolean)) text.append(node("small", "", lines.filter(Boolean).join(" · ")));
  group.append(glyph, text);
  return group;
}

function status(d) {
  const el = node("span", "state", label(statuses, d.status, "未知"));
  el.dataset.status = d.status;
  return el;
}

function matches(d, filter) {
  if (filter === "all") return true;
  if (filter === "other") return !["pending","active"].includes(d.status);
  return d.status === filter;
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
    (!mode || d.mode === mode) && (!query || [deviceName(d),d.platform,address(d)].some(value => String(value || "").toLowerCase().includes(query)))
  );
  for (const b of filters) {
    const k = b.dataset.filter;
    b.setAttribute("aria-pressed", String(k === state.filter));
    b.querySelector("span").textContent = selected.filter(d => matches(d,k)).length;
  }
  const rank = {pending:0, installing:1, active:2};
  const visible = selected.filter(d => matches(d,state.filter)).sort((a,b) =>
    label(rank,a.status,3) - label(rank,b.status,3) || b.created - a.created || String(deviceName(a)).localeCompare(deviceName(b))
  );
  const list = document.createDocumentFragment();
  for (const d of visible) {
    const tr = node("tr");
    const name = node("th");
    name.scope = "row";
    name.append(identity(d));
    const role = node("td", "role", label(modes, d.mode, "未知"));
    const addr = node("td","addr",address(d) || "—");
    addr.title = address(d);
    const current = node("td","current");
    current.append(status(d));
    const seen = node("td","seen");
    seen.append(dateTime(d.last_seen));
    const controls = node("td","row-action");
    const pending = d.status === "pending";
    const open = button(pending ? "审批" : "详情", pending ? "primary" : "subtle", () => openDetails(d));
    open.dataset.id = d.id;
    open.setAttribute("aria-label", open.textContent + " " + deviceName(d));
    if (!pending) open.append(icon("more"));
    tr.addEventListener("click", e => {
      if (!e.target.closest("button") && !window.getSelection()?.toString()) open.click();
    });
    controls.append(open);
    tr.append(name,role,addr,current,seen,controls);
    list.append(tr);
  }
  byId("rows").replaceChildren(list);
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

function accessSection(d, field, title) {
  const section = node("fieldset");
  const targets = field === "targets";
  const options = state.devices.filter(other =>
    other.id !== d.id && other.status === "active" && (targets ? isHost(other) : isClient(other))
  );
  const change = d.status === "pending" || targets;
  const hasAccess = other => targets ? (d.targets || []).includes(other.id) : (other.targets || []).includes(d.id);
  const entries = change ? options : options.filter(hasAccess);
  section.append(node("legend", "", title));
  if (!entries.length) {
    const hint = targets ? "没有已启用的目标主机。" : change ? "没有已启用的客户端。" : "暂无客户端可以访问这台主机。";
    section.append(node("p","help",hint));
  } else if (change) {
    section.append(node("p","help",targets ? "未勾选的主机将不允许此设备访问。" : "只有勾选的客户端才能访问这台主机。"));
  } else section.append(node("p","help","如需调整，请在对应客户端的详情中修改访问权限。"));
  const list = node("div","check-list");
  for (const other of entries) {
    const item = identity(other,true);
    list.append(change ? checked(field,other.id,item,d.status === "active" && hasAccess(other)) : item);
  }
  if (entries.length) section.append(list);
  return section;
}

function submitBtn(text, cls) {
  const b = node("button",cls,text);
  b.type = "submit";
  return b;
}

function footer(...buttons) {
  byId("actions").replaceChildren(...buttons);
  note("detail-error");
}

function detailsHeader(d) {
  const header = node("div", "line device-hero");
  header.append(identity(d), status(d));
  return header;
}

function openDetails(d) {
  const form = byId("device-form");
  const body = byId("detail");
  const pending = d.status === "pending";
  const live = d.status === "active";
  editing = {id:d.id, previous:[...(d.targets || [])], action:pending ? "approve" : (live && isClient(d) ? "access" : null)};
  byId("detail-title").textContent = pending ? "审批设备接入" : "设备详情";
  body.replaceChildren(detailsHeader(d));
  const info = node("dl");
  row(info, "角色", label(modes,d.mode,"未知"));
  row(info, "SSH 地址", address(d));
  row(info, "登记时间", dateTime(d.created));
  row(info, "最近活动", dateTime(d.last_seen));
  body.append(info);
  if (d.status === "installing") {
    body.append(node("p","notice","等待目标机安装 SSH 信任并报告完成。启用后请另行测试实际连接。"));
  }
  if (pending) body.append(node("p", "notice", "请与设备本机显示的指纹逐项核对。名称和地址不足以证明设备身份。"));
  if (d.fingerprint) body.append(printKey("设备公钥指纹",d.fingerprint));
  if (d.host_fingerprint) body.append(printKey("SSH 主机指纹",d.host_fingerprint));
  if (pending || live) {
    if (isClient(d)) body.append(accessSection(d,"targets","此设备可访问的主机"));
    if (isHost(d)) body.append(accessSection(d,"clients","可访问此主机的客户端"));
  }
  const controls = [];
  if (pending) {
    controls.push(button("拒绝申请","danger-quiet",() => confirmAction(d,"reject")));
    const allow = submitBtn("批准接入","primary");
    allow.disabled = true;
    if (!d.fingerprint || (isHost(d) && !d.host_fingerprint)) {
      body.append(node("p","notice trouble","缺少指纹，无法安全批准。请在设备上重新提交申请。"));
    } else {
      const confirm = checked("checked","yes",node("span","","我已核对设备指纹和访问范围"));
      confirm.classList.add("consent");
      const checkbox = confirm.querySelector("input");
      checkbox.required = true;
      checkbox.addEventListener("change",() => { allow.disabled = !checkbox.checked; });
      for (const option of body.querySelectorAll("input")) option.addEventListener("change",() => {
        checkbox.checked = false;
        allow.disabled = true;
      });
      body.append(confirm);
    }
    controls.push(allow);
  } else if (live || d.status === "installing") {
    controls.push(button("撤销设备","danger-quiet",() => confirmAction(d,"revoke")));
    if (live && isClient(d)) {
      const save = submitBtn("保存权限","primary");
      const choices = [...body.querySelectorAll('input[name="targets"]')];
      const initial = choices.map(item => item.checked);
      save.disabled = true;
      for (const choice of choices) choice.addEventListener("change", () => {
        save.disabled = choices.every((item,i) => item.checked === initial[i]);
      });
      controls.push(save);
    } else controls.push(button("完成","",() => drawer.close()));
  } else controls.push(button("关闭","",() => drawer.close()));
  footer(...controls);
  if (!drawer.open) drawer.showModal();
  byId("close").focus({preventScroll:true});
  form.scrollTop = body.scrollTop = 0;
}

function confirmAction(d, action) {
  if (busy) return;
  const revoke = action === "revoke";
  editing = {id:d.id, action};
  byId("detail-title").textContent = revoke ? "确认撤销设备" : "确认拒绝申请";
  const warning = revoke
    ? "BaoGate 将停止为该设备签发新证书。已签发的证书仍可使用至到期，已建立的 SSH 连接需另行结束。"
    : "此申请将被拒绝，设备不会获得任何新权限。";
  const body = byId("detail");
  body.replaceChildren(detailsHeader(d),node("p","notice trouble",warning));
  if (revoke && d.imported) {
    body.append(node("p","help","这是导入的主机。撤销只影响本平台签发的访问权限，原有独立管理通道仍需另行处理。"));
  }
  const back = button("取消","",() => openDetails(d));
  footer(back,submitBtn(revoke ? "确认撤销" : "确认拒绝","danger"));
  body.scrollTop = 0;
  back.focus();
}

byId("device-form").addEventListener("submit", async e => {
  e.preventDefault();
  if (busy || !editing?.action || !e.submitter || e.submitter.disabled) return;
  const {id,action} = editing;
  const info = new FormData(e.currentTarget);
  if (action === "approve" && !info.has("checked")) return;
  const payload = {};
  if (action === "approve" || action === "access") payload.targets = info.getAll("targets");
  if (action === "approve") payload.clients = info.getAll("clients");
  if (action === "access") payload.previous = editing.previous;
  busy = true;
  const controls = [...drawer.querySelectorAll("input:enabled, button:enabled")];
  controls.forEach(btn => { btn.disabled = true; });
  const original = e.submitter.textContent;
  e.submitter.textContent = "提交中…";
  note("detail-error");
  try {
    const path = "devices/" + encodeURIComponent(id) + "/" + action;
    await api(path,payload);
    if (!session.authenticated || editing?.id !== id) return;
    drawer.close();
    toast({approve:"已批准接入",reject:"已拒绝申请",access:"已保存访问权限",revoke:"已撤销设备"}[action]);
    await sync();
    if (session.authenticated) {
      const focusRow = [...byId("rows").querySelectorAll("button")].find(b => b.dataset.id === String(id));
      (focusRow || byId("heading")).focus({preventScroll:true});
    }
  } catch (err) {
    if (drawer.open) note("detail-error",err.message);
  } finally {
    busy = false;
    e.submitter.textContent = original;
    controls.forEach(btn => { btn.disabled = false; });
  }
});

byId("close").addEventListener("click", () => drawer.close());
drawer.addEventListener("cancel",e => { if (busy) e.preventDefault(); });
drawer.addEventListener("close",() => { if (!drawer.open) editing = null; });

// Recheck a restored page and avoid overwriting in-progress approval choices.
window.addEventListener("pageshow", e => { if (e.persisted) { lock(); start(); } });
function refreshIfIdle() {
  if (session.authenticated && !document.hidden && !drawer.open && !byId("refresh").disabled &&
      !busy && !byId("rows").contains(document.activeElement)) sync();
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
