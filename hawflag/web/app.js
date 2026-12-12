// HawFlag 控制台（纯原生 JS，无构建）
"use strict";
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const money = (v) => v ? "$" + (+v).toFixed(v < 1 ? 3 : 2) : "—";
const money2 = (v) => "$" + (+(v || 0)).toFixed(2);
const ktok = (n) => !n ? "0" : n >= 1e6 ? (n / 1e6).toFixed(2) + "M" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(n);
const dur = (s) => !s ? "—" : s >= 3600 ? (s / 3600).toFixed(1) + "h" : s >= 60 ? Math.round(s / 60) + "m" : Math.round(s) + "s";
const pad2 = (n) => String(n).padStart(2, "0");
const fmtTime = (ts) => ts ? new Date(ts * 1000).toLocaleString() : "—";
const hms = (ts) => { const d = new Date(ts * 1000); return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`; };
const hm = (ts) => { const d = new Date(ts * 1000); return `${pad2(d.getHours())}:${pad2(d.getMinutes())}`; };
const T = (s) => (window.I18N ? window.I18N.t(s) : s);          // 非 DOM 文字（如页面标题）也要翻译
const ic = (name, cls = "sm") => `<svg class="ic ${cls}"><use href="#i-${name}"/></svg>`;

// 控制台 token：单人模式是每次启动随机生成的 token；启用账号后是本次登录会话的 CSRF token
let TOKEN = (document.querySelector('meta[name="hawflag-token"]') || {}).content || "";
const authed = (o = {}) => ({...o, headers: {...(o.headers || {}), "X-HawFlag-Token": TOKEN}});
let OFFLINE = false;
function setOffline(v) {
  if (OFFLINE === v) return;
  OFFLINE = v;
  document.body.classList.toggle("offline", v);
  if (v) $("statusText").textContent = "连接断开";
}
const api = async (p, o) => {
  let r;
  try { r = await fetch(p, authed(o)); } catch (e) { setOffline(true); throw e; }
  setOffline(false);
  const ct = r.headers.get("content-type") || "";
  const body = ct.includes("json") ? await r.json() : await r.text();
  if (r.status === 401 && ME.accounts) location.reload();                       // 会话过期 → 回到登录页
  else if (r.status === 403) toast((body && body.error) || "请求被拒绝", "err");
  return body;
};
const post = (p, b) => api(p, {method: "POST", headers: {"Content-Type": "application/json"}, body: b ? JSON.stringify(b) : "{}"});

// ======== 通用小部件：toast / 对话框 / 复制 ========
function toast(msg, kind = "") {
  const box = $("toasts"), el = document.createElement("div");
  el.className = "toast " + kind;
  el.innerHTML = "<i></i><span></span>";
  el.lastChild.textContent = msg;
  box.appendChild(el);
  while (box.children.length > 4) box.firstChild.remove();
  setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 300); }, kind === "err" ? 5200 : 3200);
}
// 替代浏览器原生 confirm / prompt：样式统一，也能被界面翻译覆盖
let DLG_CANCEL = null;   // 正在显示的对话框的"取消"：再弹一个时先把上一个按取消关掉，免得两个都还挂着按键监听
function uiDialog({message, title = "", input = false, value = "", type = "text", placeholder = "", okText = "确定", danger = false}) {
  if (DLG_CANCEL) DLG_CANCEL();
  return new Promise(resolve => {
    const d = $("dlg");
    d.innerHTML = `<div class="dlg-box" role="dialog" aria-modal="true">${title ? `<h3>${esc(title)}</h3>` : ""}<p>${esc(message)}</p>
      ${input ? `<input id="dlgInput" type="${type}" placeholder="${esc(placeholder)}" autocomplete="off">` : ""}
      <div class="dlg-actions"><button class="btn" id="dlgCancel">取消</button>
        <button class="btn ${danger ? "danger-solid" : "primary"}" id="dlgOk">${esc(okText)}</button></div></div>`;
    d.classList.add("show");
    const inp = $("dlgInput");
    if (inp) inp.value = value;
    setTimeout(() => (inp ? (inp.focus(), inp.select()) : $("dlgOk").focus()), 0);
    const done = (v) => {
      if (DLG_CANCEL === cancel) DLG_CANCEL = null;
      d.classList.remove("show"); d.innerHTML = ""; document.removeEventListener("keydown", onKey, true); resolve(v);
    };
    const cancel = () => done(input ? null : false), ok = () => done(input ? inp.value : true);
    DLG_CANCEL = cancel;
    const onKey = (e) => {
      const a = document.activeElement;
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); cancel(); }
      // 焦点在对话框的按钮上（比如 Tab 到了「取消」）：Enter 交给那个按钮自己，不能一律当成「确定」
      else if (e.key === "Enter" && a && a.tagName === "BUTTON" && d.contains(a)) return;
      else if (e.key === "Enter" && !e.isComposing && (!inp || a === inp)) { e.preventDefault(); e.stopPropagation(); ok(); }
    };
    document.addEventListener("keydown", onKey, true);
    $("dlgCancel").onclick = cancel; $("dlgOk").onclick = ok;
    d.onclick = (e) => { if (e.target === d) cancel(); };
  });
}
const uiConfirm = (message, opts = {}) => uiDialog({message, ...opts});
const uiPrompt = (message, opts = {}) => uiDialog({message, input: true, ...opts});

async function copyText(text, btn) {
  try { await navigator.clipboard.writeText(text); }
  catch (e) {          // 非 https / 旧浏览器：退回 execCommand
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.cssText = "position:fixed;opacity:0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); } catch (_) { /* 只能手动复制 */ }
    ta.remove();
  }
  if (btn) { btn.classList.add("done"); btn.innerHTML = ic("check"); setTimeout(() => { btn.classList.remove("done"); btn.innerHTML = ic("copy"); }, 1200); }
  else toast("已复制", "ok");
}
const copyBtn = (text) => `<button class="copy" title="复制" data-copy="${esc(text)}">${ic("copy")}</button>`;
document.addEventListener("click", (e) => {
  const b = e.target.closest && e.target.closest("button.copy[data-copy]");
  if (b) { e.stopPropagation(); e.preventDefault(); copyText(b.dataset.copy, b); }
}, true);

// ======== 状态 / 题型标记 ========
const STLABEL = {solved: "已解", running: "进行", stuck: "卡住", pending: "待处理", triaged: "待处理", giveup: "放弃", paused: "暂停"};
const SG = {running: "dot", solved: "check", stuck: "diamond", giveup: "x", paused: "pause", pending: "ring", triaged: "ring"};
const sg = (st) => `<svg class="sg ${st === "triaged" ? "pending" : st}"><use href="#i-${SG[st] || "ring"}"/></svg>`;
const stTag = (st) => `<span class="st">${sg(st)}${STLABEL[st] || esc(st)}</span>`;
const CATS = ["web", "crypto", "reverse", "pwn", "misc", "car"];
const CAT_ORDER = [...CATS, "unknown"];
const catOf = (c) => CAT_ORDER.includes(c) ? c : "unknown";
const catTag = (cat) => `<span class="cat">${esc(cat || "unknown")}</span>`;
const SOLVER_LABEL = {team: "队友（平台同步）", manual: "人工标记"};
const HALT_LABEL = {time: "比赛时间已到", budget: "整场预算已用完", sandbox: "命令沙箱不可用"};

// ======== 主题 / 语言 ========
function getTheme() { try { return localStorage.getItem("ctfswarm-theme") || "auto"; } catch (e) { return "auto"; } }
function setTheme(t) {
  try { if (t === "auto") localStorage.removeItem("ctfswarm-theme"); else localStorage.setItem("ctfswarm-theme", t); } catch (e) { /* 隐私模式 */ }
  if (t === "auto") document.documentElement.removeAttribute("data-theme"); else document.documentElement.setAttribute("data-theme", t);
  document.querySelectorAll("#themeSeg button").forEach(b => b.classList.toggle("on", b.dataset.t === t));
}
function cycleTheme() { const order = ["auto", "light", "dark"]; setTheme(order[(order.indexOf(getTheme()) + 1) % 3]); }

// ======== 页面切换（地址栏 #页面 记住当前页）========
const VIEWS = {dash: "总览", chal: "题目", act: "活动", facts: "共享线索", flags: "Flag", assist: "人工协助",
  models: "模型战绩", skills: "题型指南", team: "团队", config: "配置", tools: "工具库"};
const VIEW_ORDER = Object.keys(VIEWS);
let CUR_VIEW = "";
const canSee = (v) => !["team", "config"].includes(v) || ROLE === "admin";
// 页面地址用 #/页面 的写法：#页面 会和同名的页面元素（<section id="config">）对上，浏览器会自动把它滚到顶上，
// 页面标题就被顶栏挡住了。老链接 #页面 照样认，打开后改成新写法。
const hashView = () => location.hash.replace(/^#\/?/, "");
function setHash(v, push) {
  if (location.hash === "#/" + v) return;
  try { history[push ? "pushState" : "replaceState"](null, "", "#/" + v); } catch (e) { /* file:// 等 */ }
}
// 浏览器后退 / 前进、手动改地址栏里的 #/页面 时切到对应页面
function onHashNav() {
  const v = hashView();
  if (v && v !== CUR_VIEW && VIEWS[v]) showView(v, {replace: true});
  else if (CUR_VIEW) setHash(CUR_VIEW, false);        // 不认识的 / 老写法的地址：改回当前页面的标准写法
}
let NAV_CONFIRMING = false;
async function showView(v, opts = {}) {
  if (!VIEWS[v] || !canSee(v)) v = "dash";
  if (CUR_VIEW === "config" && v !== "config" && CFG_DIRTY && !opts.force) {
    if (NAV_CONFIRMING) return;                       // 后退会同时触发 popstate 和 hashchange：只问一次
    NAV_CONFIRMING = true;
    let leave = false;
    try { leave = await uiConfirm("配置有未保存的修改，离开会丢失这些修改。确定离开？", {okText: "离开", danger: true}); }
    finally { NAV_CONFIRMING = false; }
    if (!leave) {
      setHash("config", true);                      // 从浏览器后退 / 改地址栏过来的：地址改回配置页（再记一条，后退还会再问）
      return;
    }
    clearDirty();
  }
  const changed = CUR_VIEW !== v;
  CUR_VIEW = v;
  document.querySelectorAll(".view").forEach(e => e.classList.toggle("active", e.id === v));
  document.querySelectorAll("#nav a").forEach(a => a.classList.toggle("active", a.dataset.v === v));
  updateTitle();
  setHash(v, changed && !opts.replace);               // 切页留一条历史记录：浏览器的后退 / 前进能在页面间切换
  if (changed) window.scrollTo(0, 0);
  if (v === "dash") { loadChallenges(); loadWorkers(); loadTimeline(); renderMiniFeed(); renderSetup(); loadReadiness(); }
  if (v === "chal") { fillChallengeModels(); if (can("admin")) fillImportConns(); loadChallenges(); }
  if (v === "act") renderFeed(true);
  if (v === "facts") loadFacts();
  if (v === "flags") loadFlags();
  if (v === "assist") loadAssists();
  if (v === "models") { loadModelStats(); loadRecommend(); }
  if (v === "skills") loadSkills();
  if (v === "team") loadTeam();
  if (v === "tools") loadTools();
  // 已经在配置页、又点了一次「配置」（导航 / 快捷键 9 / ⌘K）：有未保存的修改就不重新加载，免得把修改全冲掉
  if (v === "config" && (changed || !CFG_DIRTY)) loadConfig();
}
// 标签页标题和图标：有命令等待批准时显示数量和红点（切到别的标签页也能看到）
let APPROVALS_N = 0;
const FAV = (alert) => "data:image/svg+xml," + encodeURIComponent("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 18 18'>" +
  "<rect width='18' height='18' rx='3' fill='#161512'/><g fill='#f3f1eb'><rect x='7.2' y='2.5' width='3.6' height='3.6'/>" +
  "<rect x='11.9' y='7.2' width='3.6' height='3.6'/><rect x='2.5' y='11.9' width='3.6' height='3.6'/>" +
  "<rect x='7.2' y='11.9' width='3.6' height='3.6'/></g><rect x='11.9' y='11.9' width='3.6' height='3.6' fill='#ff5a1f'/>" +
  (alert ? "<circle cx='14' cy='4' r='4' fill='#e5484d' stroke='#161512' stroke-width='1.2'/>" : "") + "</svg>");
function updateTitle() {
  document.title = `${APPROVALS_N ? `(${APPROVALS_N}) ` : ""}${T(VIEWS[CUR_VIEW] || "总览")} · HawFlag`;
  const link = document.querySelector("link[rel=icon]"), want = FAV(APPROVALS_N > 0);
  if (link && link.getAttribute("href") !== want) link.setAttribute("href", want);
}

// ======== 桌面通知（可选）：页面不在前台时，出 flag / 需要批准命令 / agent 求助会弹系统通知 ========
const NOTIF_KEY = "ctfswarm-notify";
const notifSupported = () => "Notification" in window && window.isSecureContext;
function notifEnabled() {
  try { return notifSupported() && localStorage.getItem(NOTIF_KEY) === "1" && Notification.permission === "granted"; }
  catch (e) { return false; }
}
function renderNotifyBtn() {
  const b = $("notifBtn");
  if (!notifSupported()) { b.style.display = "none"; return; }
  b.classList.toggle("on", notifEnabled());
  b.title = notifEnabled() ? "桌面通知：已开启" : "桌面通知：已关闭";
}
async function toggleNotify() {
  if (!notifSupported()) return toast("这个浏览器或访问方式不支持桌面通知（需要 https 或本机地址）", "err");
  if (notifEnabled()) {
    try { localStorage.setItem(NOTIF_KEY, "0"); } catch (e) { /* 隐私模式 */ }
    renderNotifyBtn(); return toast("已关闭桌面通知");
  }
  const perm = await Notification.requestPermission();
  if (perm !== "granted") return toast("浏览器没有允许通知（可以在地址栏左侧的网站设置里打开）", "err");
  try { localStorage.setItem(NOTIF_KEY, "1"); } catch (e) { /* 隐私模式 */ }
  renderNotifyBtn();
  toast("已开启桌面通知：页面不在前台时，出 flag、有命令等待批准、agent 求助会弹通知", "ok");
}
const NOTIF_TITLE = {flag: "解出 flag", approval: "有命令等待批准", help: "agent 求助"};
function desktopNotify(e) {
  if (!NOTIF_TITLE[e.type] || !document.hidden || !notifEnabled()) return;
  const ch = CHMAP[e.challenge_id];
  try {
    const n = new Notification(T(NOTIF_TITLE[e.type]) + (ch ? " · " + ch.name : ""),
      {body: (e.content || "").slice(0, 180), tag: `ctfswarm-${e.type}-${e.challenge_id || 0}`});
    n.onclick = () => { window.focus(); if (e.challenge_id) openChallenge(e.challenge_id); n.close(); };
  } catch (err) { /* 有的浏览器只允许 service worker 发通知：忽略 */ }
}

function togglePanel(id, force) {
  const p = $(id), open = force === undefined ? !p.classList.contains("open") : force;
  p.classList.toggle("open", open);
  if (open) { const f = p.querySelector("input:not([type=checkbox]):not([type=file]), textarea"); if (f) setTimeout(() => f.focus(), 30); }
}

// ======== 登录与角色 ========
let ME = {accounts: false, user: null}, ROLE = "admin";
const RANK = {viewer: 0, operator: 1, admin: 2};
const can = (need) => RANK[ROLE] >= RANK[need];
async function initAuth() {
  const d = await api("/api/auth/me");
  ME = {accounts: !!d.accounts_enabled, user: d.user};
  ROLE = ME.accounts ? (ME.user ? ME.user.role : "viewer") : "admin";   // 单人模式拥有全部权限
  document.body.classList.remove("role-viewer", "role-operator", "role-admin");
  document.body.classList.add("role-" + ROLE);
  if (ME.user) {
    $("userBox").style.display = "";
    $("userName").textContent = `${ME.user.username} · ${ME.user.role}`;
  }
}
async function logout() { await post("/api/auth/logout"); location.reload(); }
async function changePassword() {
  const old = await uiPrompt("原密码", {type: "password"}); if (old === null) return;
  const nw = await uiPrompt("新密码（至少 8 位）", {type: "password"}); if (nw === null) return;
  const r = await post("/api/auth/password", {old, new: nw});
  // 改密码会让旧会话全部失效（包括这个页面已经开着的事件流）：用新会话重连事件流，不然几秒后会被服务端踢回登录页
  if (r.ok) { TOKEN = r.csrf || TOKEN; connectSSE(); toast("密码已修改，其它设备上的登录已失效", "ok"); }
  else toast(r.error || "修改失败", "err");
}

// ======== 比赛工作区 ========
let WORKSPACES = {active: "default", items: []};
async function loadWorkspaces() {
  WORKSPACES = await api("/api/workspaces");
  // 比赛名是用户数据，两处都不经过界面词典（nt）；只有内置默认比赛的原始名字按界面语言显示，两处一致
  const wsName = (w) => w.id === "default" && w.name === "默认比赛" ? T(w.name) : w.name;
  $("wsSel").innerHTML = (WORKSPACES.items || []).map(w =>
    `<option class="nt" value="${esc(w.id)}" ${w.active ? "selected" : ""}>${esc(wsName(w))}</option>`).join("");
  $("wsSel").disabled = !can("admin");          // 切换比赛只有管理员能做：其他人只看当前是哪场
  $("wsList").innerHTML = (WORKSPACES.items || []).map(w => `<div class="ws-item">
      <b class="nt">${esc(wsName(w))}</b><span class="id">${esc(w.id)}</span>${w.active ? `<span class="cur">当前</span>` : ""}<div class="grow"></div>
      <button class="btn xs" onclick="renameWorkspace('${esc(w.id)}')">改名</button>
      ${w.active || w.id === "default" ? "" : `<button class="btn xs danger" onclick="deleteWorkspace('${esc(w.id)}')">删除</button>`}
    </div>`).join("");
}
async function switchWorkspace(id) {
  if (CFG_DIRTY && !(await uiConfirm("配置有未保存的修改，切换比赛会丢失这些修改。继续？", {danger: true}))) {
    $("wsSel").value = WORKSPACES.active; return;
  }
  clearDirty();
  const r = await post("/api/workspaces/switch", {id});
  if (r.ok) location.reload();
  else { toast(r.error || "切换失败", "err"); loadWorkspaces(); }
}
async function newWorkspace() {
  const name = await uiPrompt("新比赛名称"); if (!name) return;
  const copy = await uiConfirm("沿用当前比赛的模型、平台、推送等配置？（取消=空白配置）", {okText: "沿用"});
  const r = await post("/api/workspaces", {name, copy_settings: copy});
  if (!r.ok) return toast(r.error || "创建失败", "err");
  if (await uiConfirm("已创建，现在切换过去吗？", {okText: "切换"})) switchWorkspace(r.id); else loadWorkspaces();
}
async function renameWorkspace(id) {
  const cur = (WORKSPACES.items || []).find(w => w.id === id);
  const name = await uiPrompt("新名称", {value: cur ? cur.name : ""}); if (!name) return;
  const r = await post("/api/workspaces/rename", {id, name});
  toast(r.ok ? "已改名" : (r.error || "失败"), r.ok ? "ok" : "err"); loadWorkspaces();
}
async function deleteWorkspace(id) {
  if (!(await uiConfirm("删除这个比赛的全部数据（题目、记录、附件、工作目录），不可恢复，确定？", {okText: "删除", danger: true}))) return;
  const r = await post("/api/workspaces/delete", {id});
  toast(r.ok ? "已删除" : (r.error || "失败"), r.ok ? "ok" : "err"); loadWorkspaces();
}

// ======== 配置：修改追踪 ========
let CFG_DIRTY = false, CFG_LOADING = false;
function markDirty() {
  if (CFG_LOADING) return;
  CFG_DIRTY = true;
  $("saveBar").classList.add("dirty"); $("saveState").textContent = "有未保存的修改";
}
function clearDirty() {
  CFG_DIRTY = false;
  $("saveBar").classList.remove("dirty"); $("saveState").textContent = "没有未保存的修改";
}
async function discardConfig() {
  if (CFG_DIRTY && !(await uiConfirm("放弃所有未保存的修改？", {okText: "放弃修改", danger: true}))) return;
  loadConfig();
}
window.addEventListener("beforeunload", (e) => { if (CFG_DIRTY || wuDirty()) { e.preventDefault(); e.returnValue = ""; } });

// ======== 供应商 & 模型库 ========
let PROVIDERS = [], MODEL_IDS = [];
async function loadProviders() { PROVIDERS = await api("/api/providers"); }
const provById = (id) => PROVIDERS.find(p => p.id === id);
const provOptions = (sel) => PROVIDERS.map(p => `<option value="${esc(p.id)}" ${p.id === sel ? "selected" : ""}>${esc(p.name)}</option>`).join("");
function syncTitle(row, inputSel, titleSel, tagSel, tagText, fallback) {
  row.querySelector(titleSel).textContent = row.querySelector(inputSel).value.trim() || fallback;
  if (tagSel) row.querySelector(tagSel).textContent = tagText || "";
}
function addProfile(d) {
  d = d || {};
  const row = $("profileTpl").content.cloneNode(true).querySelector(".prow");
  row.dataset.origId = d.id || "";            // 改名时服务端按原名字找已存的 Key
  row.querySelector(".p_id").value = d.id || "";
  row.querySelector(".p_base").value = d.base_url || "";
  row.querySelector(".p_model").value = d.model || "";
  const dl = row.querySelector(".p_list");
  dl.id = "plist" + (++PLIST_SEQ);
  row.querySelector(".p_model").setAttribute("list", dl.id);
  fillModelList(row, (provById(d.provider || "custom") || {}).models);
  row.querySelector(".p_pick").onchange = (ev) => {
    if (!ev.target.value) return;
    row.querySelector(".p_model").value = ev.target.value; ev.target.value = ""; markDirty();
  };
  const prov = row.querySelector(".p_prov");
  prov.innerHTML = provOptions(d.provider || "custom");
  const isAgent = d.kind === "agent";
  const retitle = () => syncTitle(row, ".p_id", ".p_title", ".p_tag",
    row.dataset.kind === "agent" ? AGENT_NAME[row.dataset.agent] : (provById(prov.value) || {}).name, row.dataset.kind === "agent" ? "新 agent" : "新模型");
  prov.onchange = () => { onRowProvider(row); retitle(); };
  row.querySelector(".p_id").addEventListener("input", () => { retitle(); refreshRoutingOptions(); });
  row.querySelector(".p_key").placeholder = d.api_key_set && !isAgent ? "已配置（留空=不改）" : "API Key";
  // 外部 agent 的字段（换成「模型 API」再换回来时还在，保存时只发当前种类的字段）
  row.dataset.kind = isAgent ? "agent" : "llm";
  row.dataset.agent = AGENT_NAME[d.agent] ? d.agent : "claude-code";
  row.dataset.perm = d.permission === "bypass" ? "bypass" : "workdir";
  row.querySelector(".p_agent").value = row.dataset.agent;
  row.querySelector(".p_cmd").value = isAgent ? d.command || "" : "";
  row.querySelector(".p_amodel").value = isAgent ? d.model || "" : "";
  const adl = row.querySelector(".p_alist"); adl.id = "palist" + (++PLIST_SEQ);
  row.querySelector(".p_amodel").setAttribute("list", adl.id);
  row.querySelector(".p_apick").onchange = (ev) => {
    row.querySelector(".p_amodel").value = ev.target.value; markDirty();
  };
  fillAgentModelList(row, row.dataset.agent);
  row.querySelector(".p_args").value = d.extra_args || "";
  row.querySelector(".p_tmo").value = d.timeout_minutes || 30;
  row.querySelector(".p_abudget").value = d.max_budget_usd || "";
  row.querySelector(".p_perm").value = row.dataset.perm;
  row.querySelector(".p_insb").checked = !!d.in_sandbox;
  row.querySelector(".p_akey").placeholder = d.api_key_set && isAgent ? "已配置（留空=不改）" : "留空 = 使用 CLI 自己的登录";
  const syncAgent = () => {
    row.dataset.agent = row.querySelector(".p_agent").value;
    row.querySelector(".p_cmd").placeholder = AGENT_CMD[row.dataset.agent];
    fillAgentModelList(row, row.dataset.agent);
    row.querySelector(".p_apick").hidden = true;
    row.querySelectorAll(".p_kind button").forEach(b => b.classList.toggle("on", b.dataset.k === row.dataset.kind));
    retitle();
  };
  row.querySelector(".p_agent").onchange = () => { syncAgent(); refreshRoutingOptions(); };
  row.querySelector(".p_perm").onchange = (e) => { row.dataset.perm = e.target.value; };
  row.querySelectorAll(".p_kind button").forEach(b => b.onclick = () => {
    if (row.dataset.kind === b.dataset.k) return;
    row.dataset.kind = b.dataset.k; syncAgent(); refreshRoutingOptions(); markDirty();
  });
  syncAgent();
  row.querySelector(".p_pin").value = d.price_in || "";
  row.querySelector(".p_pout").value = d.price_out || "";
  row.querySelector(".p_vision").checked = !!d.vision;
  row.querySelector(".p_style").value = d.param_style || "auto";
  row.querySelector(".p_maxtok").value = d.max_tokens || 4096;
  row.querySelector(".p_conc").value = d.max_concurrency || 0;
  $("profileList").appendChild(row);
  retitle();
  if (!CFG_LOADING) refreshRoutingOptions();
  markDirty();
}
function removeProfile(btn) { btn.closest(".prow").remove(); refreshRoutingOptions(); markDirty(); }
let PLIST_SEQ = 0;
// Model 输入框的候选：供应商预设的常见模型（输入时自动补全）
function fillModelList(row, ids) {
  row.querySelector(".p_list").innerHTML = (ids || []).map(i => `<option value="${esc(i)}">`).join("");
}
function onRowProvider(row) {
  const p = provById(row.querySelector(".p_prov").value); if (!p) return;
  fillModelList(row, p.models);
  const pick = row.querySelector(".p_pick"); pick.hidden = true; pick.innerHTML = "";
  if (p.base_url) row.querySelector(".p_base").value = p.base_url;
  if (p.models && p.models.length) row.querySelector(".p_model").value = p.models[0];
  refreshRoutingOptions();
}
const AGENT_NAME = {"claude-code": "Claude Code", codex: "Codex"};
const AGENT_CMD = {"claude-code": "claude", codex: "codex"};
const AGENT_INSTALL = {"claude-code": "npm i -g @anthropic-ai/claude-code", codex: "npm i -g @openai/codex · brew install codex"};
// 下拉框里的模型名：外部 agent 标上是哪个 CLI
const profLabel = (p) => p.kind === "agent" ? `${p.id} · ${AGENT_NAME[p.agent] || p.agent}` : p.id;
function gatherProfiles() {
  return [...document.querySelectorAll("#profileList .prow")].map(rowProfile).filter(p => p.id);
}
// 一行模型卡片的当前内容（没保存也算）：保存、测试连接、获取模型列表都用它
function rowProfile(r) {
  if (r.dataset.kind === "agent") {
    const id = r.querySelector(".p_id").value.trim();
    return {id, label: id, orig_id: r.dataset.origId || "", kind: "agent", agent: r.querySelector(".p_agent").value,
      command: r.querySelector(".p_cmd").value.trim(), model: r.querySelector(".p_amodel").value.trim(),
      extra_args: r.querySelector(".p_args").value.trim(),
      timeout_minutes: Math.min(1440, Math.max(1, +(r.querySelector(".p_tmo").value || 30))),
      max_budget_usd: Math.max(0, +(r.querySelector(".p_abudget").value || 0)),
      permission: r.querySelector(".p_perm").value, api_key: r.querySelector(".p_akey").value,
      in_sandbox: r.querySelector(".p_insb").checked,
      price_in: +(r.querySelector(".p_pin").value || 0), price_out: +(r.querySelector(".p_pout").value || 0)};
  }
  return ({
    id: r.querySelector(".p_id").value.trim(), label: r.querySelector(".p_id").value.trim(), orig_id: r.dataset.origId || "",
    kind: "llm", provider: r.querySelector(".p_prov").value, base_url: r.querySelector(".p_base").value.trim(),
    model: r.querySelector(".p_model").value.trim(), api_key: r.querySelector(".p_key").value,
    price_in: +(r.querySelector(".p_pin").value || 0), price_out: +(r.querySelector(".p_pout").value || 0),
    vision: r.querySelector(".p_vision").checked,
    param_style: r.querySelector(".p_style").value, max_tokens: +(r.querySelector(".p_maxtok").value || 4096),
    max_concurrency: +(r.querySelector(".p_conc").value || 0),
  });
}
// 测试连接：直接用页面上填的内容，不用先保存（Key 留空且接口地址没改时沿用已保存的 Key）
async function testProfile(btn) {
  const p = rowProfile(btn.closest(".prow")), agent = p.kind === "agent", id = p.id || T(agent ? "新 agent" : "新模型");
  if (!agent && !p.model) return toast("请先填写 Model", "err");
  btn.disabled = true;
  try {
    // 外部 agent 只检查 CLI 在不在（跑 --version），不调用模型
    const r = await post("/api/models/test", {profile: p});
    toast(!r.ok ? `${id} 失败：${r.error}` : agent ? `${id} 已找到：${r.reply}` : `${id} 连接成功：${r.model} 回复「${r.reply}」`, r.ok ? "ok" : "err");
  } finally { btn.disabled = false; }
}
// 获取模型列表：调接口的 /models，结果放进 Model 旁边的下拉框里选
async function fetchModels(btn) {
  const row = btn.closest(".prow"), p = rowProfile(row);
  btn.disabled = true;
  try {
    const r = await post("/api/models/list", {profile: p});
    if (!r.ok) return toast(r.error || "获取模型列表失败", "err");
    const pick = row.querySelector(".p_pick"), cur = p.model;
    pick.innerHTML = `<option value="">${esc(T(`选择模型（${r.models.length} 个）`))}</option>` +
      r.models.map(m => `<option value="${esc(m)}" ${m === cur ? "selected" : ""}>${esc(m)}</option>`).join("");
    pick.value = "";
    pick.hidden = false;
    fillModelList(row, r.models);
    if (!cur) { row.querySelector(".p_model").value = r.models[0]; markDirty(); }
    toast(`获取到 ${r.models.length} 个模型`, "ok");
  } finally { btn.disabled = false; }
}
// 外部 agent 的常见模型（不调用 CLI，直接用内置清单填下拉候选）
const AGENT_MODELS = {
  "claude-code": ["opus", "sonnet", "haiku", "claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2", "claude-opus-4-8"],
  codex: ["gpt-5-codex", "gpt-5", "o4-mini"],
};
function fillAgentModelList(row, agent) {
  const dl = row.querySelector(".p_alist"); if (!dl) return;
  dl.innerHTML = (AGENT_MODELS[agent] || []).map(m => `<option value="${esc(m)}">`).join("");
}
async function fetchAgentModels(btn) {
  const row = btn.closest(".prow"), agent = row.dataset.agent, pid = row.dataset.origId || "";
  btn.disabled = true;
  try {
    const r = await api(`/api/agents/models?agent=${encodeURIComponent(agent)}${pid ? "&profile_id=" + encodeURIComponent(pid) : ""}`);
    if (!r || !r.ok) return toast((r && r.error) || "获取失败", "err");
    const choices = r.choices || [], detected = r.detected || [], cur = row.querySelector(".p_amodel").value.trim();
    const pick = row.querySelector(".p_apick");
    const opts = choices.map(c => `<option value="${esc(c.id)}" ${c.id === cur ? "selected" : ""}>${esc(c.label)}</option>`)
      .concat(detected.map(m => `<option value="${esc(m)}" ${m === cur ? "selected" : ""}>${esc(m)}${T("（CLI 检测到）")}</option>`));
    pick.innerHTML = `<option value="">${esc(T("选择模型…"))}</option>` + opts.join("");
    pick.hidden = false;
    const dl = row.querySelector(".p_alist");
    dl.innerHTML = choices.filter(c => c.id).concat(detected.map(m => ({id: m}))).map(c => `<option value="${esc(c.id)}">`).join("");
    toast(detected.length ? `常见选项 ${choices.length - 1} 个，CLI 另外检测到 ${detected.length} 个` : `常见选项 ${choices.length - 1} 个`, "ok");
  } finally { btn.disabled = false; }
}

// 检测本机的 Claude Code / Codex CLI（只跑 --version，不调用模型）
async function detectAgents(btn) {
  const box = $("agentDetect");
  if (btn) btn.disabled = true;
  box.hidden = false; box.innerHTML = `<div class="muted sm">检测中…</div>`;
  let d;
  try { d = await api("/api/agents/detect"); } finally { if (btn) btn.disabled = false; }
  if (!d || typeof d !== "object" || d.error || d.detail) { box.innerHTML = `<div class="ad-no">${esc((d && (d.error || d.detail)) || "检测失败")}</div>`; return; }
  const line = (name, r, install) => {
    r = r || {};
    if (r.found) return `<div class="ad-row"><b class="nt">${esc(name)}</b><span class="ad-ok">${ic("check")} <span class="nt">${esc(r.version || "")}</span></span>
      <span class="ad-path">${esc(r.path || "")}</span></div>`;
    return `<div class="ad-row"><b class="nt">${esc(name)}</b><span class="ad-no">没找到</span>
      ${r.path ? `<span class="ad-path">${esc(r.path)}</span><span class="muted sm nt">${esc(r.error || "")}</span>`
        : install ? `<span class="muted sm">安装：</span><code>${esc(install)}</code>` : `<span class="muted sm nt">${esc(r.error || "")}</span>`}</div>`;
  };
  const rows = Object.keys(AGENT_NAME).map(k => line(AGENT_NAME[k], d[k], AGENT_INSTALL[k]));
  Object.entries(d.profiles || {}).forEach(([id, r]) => rows.push(line(id, r, "")));
  box.innerHTML = rows.join("") + `<div class="muted sm">检测只运行 --version，不会调用模型</div>`;
}

// ======== 路由 ========
let ROUTING = {solver: "", triage: "", by_category: {}, pool: [], auto: "off", auto_goal: "rate", auto_min_attempts: 3};
// useState=true：按已保存的路由填（加载配置时）；否则保留页面上当前的选择（增删 / 改名模型时）
function refreshRoutingOptions(useState) {
  // 外部 agent 能用来解题：出现在解题默认模型、按题型指定、以及"故障转移 / 增援战队池"里（增援时轮到它）；
  // 但分类 / 题解 / 规划 / 审查只列模型 API（agent 不能做这些辅助角色）
  const profs = gatherProfiles(), ids = profs.map(p => p.id), llm = profs.filter(p => p.kind !== "agent");
  const dom = !useState && $("r_solver").options.length > 0;
  const cur = dom ? {solver: $("r_solver").value, triage: $("r_triage").value, writeup: $("r_writeup").value,
      planner: $("r_planner").value, reviewer: $("r_reviewer").value}
    : {solver: ROUTING.solver, triage: ROUTING.triage, writeup: ROUTING.writeup, planner: ROUTING.planner, reviewer: ROUTING.reviewer};
  const catSel = {};
  if (dom) document.querySelectorAll("#r_cats select").forEach(s => { catSel[s.dataset.cat] = s.value; });
  else Object.assign(catSel, ROUTING.by_category || {});
  const poolSel = new Set(dom ? [...document.querySelectorAll("#r_pool input:checked")].map(c => c.value) : (ROUTING.pool || []));
  const opt = (sel, blank, list = profs) => (blank ? `<option value="">${blank}</option>` : "") +
    list.map(p => `<option value="${esc(p.id)}" ${p.id === sel ? "selected" : ""}>${esc(profLabel(p))}</option>`).join("");
  $("r_solver").innerHTML = opt(cur.solver || ids[0] || "", null);
  $("r_triage").innerHTML = opt(cur.triage || "", "（复用 Solver）", llm);
  $("r_writeup").innerHTML = opt(cur.writeup || "", "（复用 Solver）", llm);
  $("r_planner").innerHTML = opt(cur.planner || "", "（复用分类模型）", llm);
  $("r_reviewer").innerHTML = opt(cur.reviewer || "", "（复用分类模型）", llm);
  $("r_cats").innerHTML = CATS.map(cat => `<div class="f"><label>${cat}</label>
    <select data-cat="${cat}">${opt(catSel[cat] || "", "默认")}</select></div>`).join("");
  $("r_pool").innerHTML = profs.length ? profs.map(p =>
    `<label><input type="checkbox" value="${esc(p.id)}" ${poolSel.has(p.id) ? "checked" : ""}> ${esc(profLabel(p))}</label>`).join("")
    : `<span class="muted sm">先添加模型</span>`;
}
function gatherRouting() {
  const by = {}; document.querySelectorAll("#r_cats select").forEach(s => { if (s.value) by[s.dataset.cat] = s.value; });
  const pool = [...document.querySelectorAll("#r_pool input:checked")].map(c => c.value);
  return {solver: $("r_solver").value, triage: $("r_triage").value, writeup: $("r_writeup").value,
    planner: $("r_planner").value, reviewer: $("r_reviewer").value, by_category: by, pool,
    auto: $("r_auto").value, auto_goal: $("r_goal").value, auto_min_attempts: +($("r_min").value || 3)};
}

// ======== CTF 平台连接 ========
let PLAT_TYPES = [];
async function loadPlatTypes() { if (!PLAT_TYPES.length) PLAT_TYPES = await api("/api/platforms/types"); }
const platTypeById = (id) => PLAT_TYPES.find(t => t.id === id);
function addPlatform(d) {
  d = d || {};
  const row = $("platformTpl").content.cloneNode(true).querySelector(".platrow");
  row.dataset.origId = d.id || "";
  row.querySelector(".pl_id").value = d.id || "";
  row.querySelector(".pl_base").value = d.base_url || "";
  row.querySelector(".pl_game").value = d.game_id || "";
  row.querySelector(".pl_config").value = d.config && Object.keys(d.config).length ? JSON.stringify(d.config, null, 1) : "";
  row.querySelector(".pl_cookie").placeholder = d.cookie_set ? "已配置（留空=不改）" : "Cookie";
  row.querySelector(".pl_token").placeholder = d.token_set ? "已配置（留空=不改）" : "Token（可选）";
  row.querySelector(".pl_interval").value = d.submit_interval ?? 6;
  row.querySelector(".pl_maxdl").value = d.max_download_mb || 512;
  const sel = row.querySelector(".pl_type");
  fillPlatTypes(sel, d.type || "ctfd", d);
  const retitle = () => syncTitle(row, ".pl_id", ".pl_title", ".pl_tag", (platTypeById(sel.value) || {}).name, "新平台");
  row._retitle = retitle;
  sel.onchange = () => { onPlatformType(row); retitle(); };
  row.querySelector(".pl_id").addEventListener("input", retitle);
  $("platformList").appendChild(row);
  onPlatformType(row); retitle(); markDirty();
}
// 「平台类型」下拉：内置类型 + AI 识别出来的自定义平台（id 以 tpl: 开头）
const platTypeLabel = (t) => t.template ? t.name + " · " + T("AI 识别") : t.name;
function fillPlatTypes(sel, cur, d) {
  let types = PLAT_TYPES;
  // 连接用的自定义平台已经从类型里删掉了：它的接口映射还在连接里，按「自定义」显示
  if (cur && !platTypeById(cur)) cur = String(cur).startsWith("tpl:") ? "generic" : "ctfd";
  sel.innerHTML = types.map(t => `<option value="${esc(t.id)}" ${t.id === cur ? "selected" : ""}>${esc(platTypeLabel(t))}</option>`).join("");
}
async function reloadPlatTypes() {
  PLAT_TYPES = []; await loadPlatTypes();
  document.querySelectorAll("#platformList .platrow").forEach(r => {
    const s = r.querySelector(".pl_type"); fillPlatTypes(s, s.value); onPlatformType(r); r._retitle && r._retitle();
  });
}
function onPlatformType(row) {
  const t = platTypeById(row.querySelector(".pl_type").value);
  const fields = t ? t.fields : [];
  ["cookie", "token", "game_id", "config"].forEach(f =>
    row.querySelector(".pl_f_" + f).style.display = fields.includes(f) ? "" : "none");
  row.querySelector(".pl_hint").textContent = t ? t.hint : "";
  row.querySelector(".pl_f_ai").style.display = t && t.id === "generic" ? "" : "none";
  row.querySelector(".pl_tpl").style.display = t && t.template ? "" : "none";
}
function onPlatformAI(cb) { cb.closest(".platrow").querySelector(".pl_ai_box").style.display = cb.checked ? "" : "none"; }
function setPlatformType(row, id) {
  const sel = row.querySelector(".pl_type");
  sel.value = id; onPlatformType(row); row._retitle && row._retitle(); markDirty();
}
// ---- 用 AI 模型自动识别平台接口 ----
const DETECT_STEP = {fingerprint: "检查是不是 CTFd / GZCTF", page: "读取平台首页", scripts: "分析前端脚本", probe: "试探接口地址",
  ask: "模型分析中", verify: "用识别出的配置实际拉题", retry: "没拉到题，交给模型修正"};
const DETECT_ERR = {bad_url: "先填写平台网址（以 http:// 或 https:// 开头）", unreachable: "连不上这个平台，请检查网址和网络",
  no_model: "还没有可用的模型：先在模型库里配置一个带 API Key 的模型", need_login: "平台要求登录：Cookie 没填，或者已经过期",
  not_found: "模型没能找到题目接口。这个平台可能没有 JSON 接口，或者题目要进入某场比赛后才看得到",
  unknown_platform: "不是 CTFd 也不是 GZCTF", busy: "已经有一个识别任务在进行，等它结束再试",
  gone: "识别任务已经不在了（服务重启过），请重试", error: "识别出错"};
function detectSteps(job) {
  return (job.steps || []).map((s, i, a) => `<div class="pd-step${i === a.length - 1 && job.status === "running" ? " on" : ""}"><span>${T(DETECT_STEP[s.k] || s.k)}</span>${s.n ? ` <span class="muted mono">${s.n}</span>` : ""}</div>`).join("");
}
function detectUsage(u) {
  return u && u.tokens ? `<div class="muted sm"><span>${T("本次识别花费")}</span> <span class="mono">${esc(u.model || "")} · ${u.tokens} tokens · $${(u.cost_usd || 0).toFixed(4)}</span></div>` : "";
}
async function detectPlatform(btn) {
  const row = btn.closest(".platrow"), out = row.querySelector(".pl_ai_out");
  const fail = (job) => {
    out.innerHTML = detectSteps(job) + `<div class="pd-msg bad"><b>${T("识别失败")}</b> <span>${T(DETECT_ERR[job.error] || DETECT_ERR.error)}</span>` +
      (job.detail ? `<div class="mono sm">${esc(job.detail)}</div>` : "") + `</div>` + detectUsage(job.usage);
  };
  out.style.display = ""; out.innerHTML = `<div class="pd-step on"><span>${T("正在开始…")}</span></div>`;
  btn.disabled = true;
  try {
    const r = await post("/api/platforms/detect", {base_url: row.querySelector(".pl_base").value.trim(),
      cookie: row.querySelector(".pl_cookie").value, token: row.querySelector(".pl_token").value,
      conn_id: row.dataset.origId || "", name: row.querySelector(".pl_id").value.trim(),
      lang: (window.I18N && window.I18N.lang) || "zh", use_ai: true});
    if (!r.ok) return fail({error: r.error});
    let job;
    for (;;) {
      await new Promise(ok => setTimeout(ok, 1200));
      if (!row.isConnected) return;                               // 这一行被删掉 / 页面重新加载了
      job = await api("/api/platforms/detect/" + r.job);
      if (!job.ok) return fail({error: job.error});
      if (job.status !== "running") break;
      out.innerHTML = detectSteps(job);
    }
    if (job.status !== "done") return fail(job);
    await showDetected(row, job);
  } catch (e) { fail({error: "error", detail: String(e && e.message || e)}); }
  finally { btn.disabled = false; }
}
async function showDetected(row, job) {
  const d = job.result, out = row.querySelector(".pl_ai_out");
  const sample = (d.sample || []).length ? `<div class="tbl-wrap"><table class="tbl pd-tbl"><thead><tr><th>${T("题目")}</th><th>${T("分类")}</th><th>${T("分值")}</th><th>${T("附件")}</th></tr></thead><tbody>` +
    d.sample.map(c => `<tr><td>${esc(c.name || "—")}</td><td>${esc(c.category || "—")}</td><td class="mono">${esc(String(c.value ?? ""))}</td><td class="mono">${c.files || 0}</td></tr>`).join("") + `</tbody></table></div>` : "";
  const count = `<span>${T("读到的题目数")}</span> <b class="mono">${d.count}</b>`;
  let head;
  if (d.kind === "ctfd") {
    setPlatformType(row, "ctfd");
    head = `<div class="pd-msg ok"><b>${T("这是 CTFd 平台")}</b> <span>${T("已切换到内置的 CTFd 类型，不需要模型。")}</span> ${count}</div>`;
  } else if (d.kind === "gzctf") {
    setPlatformType(row, "gzctf");
    if (d.games.length === 1) row.querySelector(".pl_game").value = d.games[0].id;
    head = `<div class="pd-msg ok"><b>${T("这是 GZCTF 平台")}</b> <span>${T("已切换到内置的 GZCTF 类型，不需要模型。")}</span> ${d.games.length === 1 ? count : ""}</div>` +
      (d.games.length > 1 ? `<div class="sm"><span>${T("这个平台上有多场比赛，把要打的那场的 id 填进 game_id：")}</span><div class="mono">${d.games.map(g => `${esc(g.id)} — ${esc(g.title)}`).join("<br>")}</div></div>` : "");
  } else {
    row.querySelector(".pl_config").value = JSON.stringify(d.config, null, 1);
    await reloadPlatTypes();
    setPlatformType(row, d.template);
    head = `<div class="pd-msg ok"><b>${T("识别成功")}</b> ${count} · <span>${T("已加入平台类型：")}</span><b>${esc(d.template_name)}</b></div>` +
      `<div class="pd-msg warn"><span>${T("提交 flag 的接口没有实际验证（验证就得交一个错的 flag）。第一次提交后请留意结果，不对的话点「查看 / 修改映射」调整。")}</span></div>`;
  }
  out.innerHTML = head + sample + (d.notes ? `<div class="sm"><span class="muted">${T("模型的说明")}</span> ${esc(d.notes)}</div>` : "") + detectUsage(job.usage) +
    `<div class="muted sm"><span>${T("确认无误后填好名称，点页面底部的「保存配置」。")}</span></div>`;
}
// 自定义平台 → 退回「自定义」类型并把映射放进文本框，可以手改
function editPlatformTemplate(btn) {
  const row = btn.closest(".platrow"), t = platTypeById(row.querySelector(".pl_type").value);
  if (t && t.config) row.querySelector(".pl_config").value = JSON.stringify(t.config, null, 1);
  setPlatformType(row, "generic");
}
async function deletePlatformTemplate(btn) {
  const row = btn.closest(".platrow"), id = row.querySelector(".pl_type").value, t = platTypeById(id);
  if (!t || !(await uiConfirm("从平台类型里删除这个自定义平台？已经在用它的连接不受影响，会改成「自定义」类型并保留接口映射。", {okText: "删除", danger: true}))) return;
  document.querySelectorAll("#platformList .platrow").forEach(r => {
    if (r.querySelector(".pl_type").value !== id) return;
    r.querySelector(".pl_config").value = JSON.stringify(t.config || {}, null, 1);
    r.querySelector(".pl_type").value = "generic";
  });
  const r = await api("/api/platforms/templates/" + encodeURIComponent(id), {method: "DELETE"});
  if (!r.ok) toast(r.error || "删除失败", "err");
  await reloadPlatTypes(); markDirty();
}
// 自定义接口映射（JSON）写错了：提示是哪个平台、把光标放过去，返回 true（调用方别再提交）。
// 以前解析失败会悄悄换成 {} 存下去，原来能用的映射就这么没了
function badPlatformConfig() {
  for (const r of document.querySelectorAll("#platformList .platrow")) {
    const ta = r.querySelector(".pl_config"), v = ta.value.trim();
    if (!v || r.querySelector(".pl_f_config").style.display === "none") continue;
    let ok = false;
    try { const o = JSON.parse(v); ok = !!o && typeof o === "object" && !Array.isArray(o); } catch (e) { /* 下面提示 */ }
    if (!ok) {
      toast(T("平台的自定义接口映射不是有效的 JSON 对象") + "：" + (r.querySelector(".pl_id").value.trim() || "?"), "err");
      ta.focus();
      return true;
    }
  }
  return false;
}
// 一次保存成功后：每行记住现在的名字。改了名的行如果还带着旧名字，下次保存服务端按旧名字找不到原连接，
// 留空的 Cookie / Token / Webhook 密钥就会被当成清空
function syncOrigIds(listSel, idSel) {
  document.querySelectorAll(listSel).forEach(r => { const id = r.querySelector(idSel).value.trim(); if (id) r.dataset.origId = id; });
}
const dupIds = (items) => new Set(items.map(x => x.id)).size !== items.length;
function gatherPlatforms() {
  return [...document.querySelectorAll("#platformList .platrow")].map(r => {
    let cfg = {}; try { cfg = JSON.parse(r.querySelector(".pl_config").value || "{}"); } catch (e) { /* 已由 badPlatformConfig 拦下；隐藏的字段不用 */ }
    return {id: r.querySelector(".pl_id").value.trim(), name: r.querySelector(".pl_id").value.trim(), orig_id: r.dataset.origId || "",
      type: r.querySelector(".pl_type").value, base_url: r.querySelector(".pl_base").value.trim(),
      cookie: r.querySelector(".pl_cookie").value, token: r.querySelector(".pl_token").value,
      game_id: r.querySelector(".pl_game").value.trim(), config: cfg,
      submit_interval: r.querySelector(".pl_interval").value === "" ? 6 : +r.querySelector(".pl_interval").value,
      max_download_mb: +(r.querySelector(".pl_maxdl").value || 512)};
  }).filter(p => p.id);
}
function removePlatform(btn) { btn.closest(".platrow").remove(); markDirty(); }
async function testPlatform(btn) {
  const id = btn.closest(".platrow").querySelector(".pl_id").value.trim();
  if (!id) return toast("先填写名称", "err");
  if (badPlatformConfig()) return;
  const platforms = gatherPlatforms();
  if (dupIds(platforms)) return toast("平台名称不能重复", "err");
  btn.disabled = true;
  try {
    const s = await post("/api/platforms", {platforms});  // 先存，确保用最新 cookie
    if (!s.ok) return toast(s.error || "保存失败", "err");
    syncOrigIds("#platformList .platrow", ".pl_id");
    const r = await post("/api/platforms/test", {conn_id: id});
    toast(r.ok ? `${id}：${r.message}` : `${id} 失败：${r.error}`, r.ok ? "ok" : "err");
  } finally { btn.disabled = false; }
}
async function fillImportConns() {
  const pls = await api("/api/platforms");
  if (!Array.isArray(pls)) return;
  $("imp_conn").innerHTML = pls.length
    ? pls.map(p => `<option value="${esc(p.id)}">${esc(p.id)}（${esc(String(p.type).startsWith("tpl:") ? "generic" : p.type)}）</option>`).join("")
    : `<option value="">（无，先去配置页添加）</option>`;
}
async function importPlatform() {
  const conn = $("imp_conn").value;
  if (!conn) return toast("请先在「配置」页添加平台连接", "err");
  toast("正在从平台拉题…");
  const r = await post("/api/platforms/import", {conn_id: conn, skip_solved: $("imp_skip").checked});
  if (r.ok) {
    const failed = (r.errors || []).length;
    toast(`新增 ${r.added}，跳过 ${r.skipped}` + (failed ? `，${failed} 道暂时没导入（下次同步自动重试）` : ""), failed ? "" : "ok");
    loadChallenges(); loadStats();
  }
  else toast("拉取失败：" + r.error, "err");
}

// ======== 配置加载/保存 ========
const toLocalInput = (ts) => {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
};
const fromLocalInput = (v) => v ? Math.floor(new Date(v).getTime() / 1000) : 0;
// 一行一条：正则  # 说明（最后一个 " # " 之后是说明）。没有说明的规则只写正则：
// 以前会写成 "正则  # "，读回来去掉行尾空格后变成 "正则  #"，整串被当成正则存回去，规则从此匹配不上
const rulesToText = (rules) => (rules || []).map(r => r.reason ? `${r.pattern}  # ${r.reason}` : r.pattern).join("\n");
function textToRules(text) {
  return text.split("\n").map(l => l.trim()).filter(Boolean).map(l => {
    const i = l.lastIndexOf(" # ");
    if (i > 0) return {pattern: l.slice(0, i).trim(), reason: l.slice(i + 3).trim()};
    // 行尾只剩一个 " #"（说明为空；也修复以前存坏的 "正则  #"）
    if (l.length > 2 && l.endsWith("#") && /\s/.test(l[l.length - 2])) return {pattern: l.slice(0, -1).trim(), reason: ""};
    return {pattern: l, reason: ""};
  });
}
async function loadConfig() {
  CFG_LOADING = true;
  try {
    if (!PROVIDERS.length) await loadProviders();
    await loadPlatTypes();
    await loadNotifyTypes();
    const [m, c, pls, ns, env, secrets, metrics, rules] = await Promise.all([api("/api/models"), api("/api/config"),
      api("/api/platforms"), api("/api/notify"), api("/api/env"), api("/api/security/secrets"),
      api("/api/security/metrics"), api("/api/security/rules")]);
    ROUTING = m.routing || ROUTING;
    $("profileList").innerHTML = ""; $("r_pool").innerHTML = ""; $("r_cats").innerHTML = "";
    $("r_solver").innerHTML = ""; $("r_triage").innerHTML = ""; $("r_writeup").innerHTML = "";
    $("r_planner").innerHTML = ""; $("r_reviewer").innerHTML = "";
    (m.profiles || []).forEach(p => addProfile(p));
    refreshRoutingOptions(true);
    $("r_auto").value = ROUTING.auto || "off"; $("r_goal").value = ROUTING.auto_goal || "rate";
    $("r_min").value = ROUTING.auto_min_attempts || 3;
    $("platformList").innerHTML = "";
    pls.forEach(p => addPlatform(p));
    const w = c.swarm, f = c.flag;
    $("w_conc").value = w.concurrency; $("w_steps").value = w.max_steps;
    $("w_to").value = w.step_timeout; $("w_reinf").value = String(w.reinforce);
    $("f_regex").value = f.regex || "";
    $("w_budget").value = w.challenge_budget_usd || 0;
    $("w_hist").value = w.history_tokens || 20000;
    $("w_rmin").value = w.reinforce_after_minutes ?? 10; $("w_rfail").value = w.reinforce_after_failures ?? 1;
    $("w_points").value = String(w.schedule_by_points !== false); $("w_extract").value = String(w.auto_extract !== false);
    $("w_end").value = toLocalInput(w.end_time); $("w_endgame").value = w.endgame_minutes ?? 30;
    $("w_total").value = w.total_budget_usd || 0;
    $("w_evrows").value = w.events_max_rows ?? 200000; $("w_evdays").value = w.events_max_days || 0;
    $("w_rdir").value = String(w.reinforce_directions !== false); $("w_rmax").value = w.reinforce_max || 2; $("w_afo").value = String(w.agent_failover !== false); $("w_review").value = String(w.reviewer_enabled !== false);
    $("w_blitz").value = String(w.multi_model_blitz === true);
    $("w_rvafter").value = w.review_after_minutes ?? 8; $("w_rvint").value = w.review_interval_minutes ?? 6;
    $("w_rvsteps").value = w.review_min_steps ?? 12;
    $("w_shell").innerHTML = (env.shell_choices || ["auto"]).map(x =>
      `<option value="${esc(x)}" ${x === (w.shell || "auto") ? "selected" : ""}>${x === "auto" ? "自动（按系统选择）" : esc(x)}</option>`).join("");
    $("envInfo").textContent = `运行环境：${env.os} · 当前 shell：${env.shell}（${env.shell_path}）`;
    const sy = c.sync || {};
    $("s_enabled").value = String(!!sy.enabled); $("s_interval").value = sy.interval || 120;
    $("s_auto").checked = sy.auto_import !== false; $("s_detail").value = sy.detail_budget ?? 5;
    const wc = c.writeup || {}, wl = new Set(Array.isArray(wc.langs) ? wc.langs : ["zh"]);
    $("wu_auto").checked = wc.auto !== false;
    document.querySelectorAll("#wu_langs input").forEach(x => { x.checked = wl.has(x.value); });
    const sb = c.sandbox || {};
    $("sb_mode").value = sb.mode || "off"; $("sb_image").value = sb.image || ""; $("sb_network").value = sb.network || "full";
    $("sb_user").value = sb.user || ""; $("sb_cpus").value = sb.cpus || ""; $("sb_memory").value = sb.memory || "";
    $("sb_pids").value = sb.pids || 512; $("sb_docker").value = sb.docker || "";
    const vp = c.vps || {};
    $("vps_on").checked = !!vp.enabled; $("vps_host").value = vp.host || ""; $("vps_port").value = vp.port || 22;
    $("vps_user").value = vp.user || ""; $("vps_ip").value = vp.public_ip || ""; $("vps_ports").value = vp.ports || "";
    $("vps_wd").value = vp.workdir || ""; $("vps_note").value = vp.note || "";
    $("vps_key").placeholder = vp.ssh_key_set ? "已配置（留空=不改）" : "-----BEGIN OPENSSH PRIVATE KEY-----";
    const sec = c.security || {};
    $("sec_approval").value = sec.approval || "local"; $("sec_timeout").value = sec.approval_timeout || 600;
    $("sec_inject").value = String(sec.injection_guard !== false); $("sec_rules").value = rulesToText(sec.approval_rules);
    $("secBuiltin").innerHTML = (rules || []).map(r => `<li><code>${esc(r.pattern)}</code> ${esc(r.reason)}</li>`).join("");
    showSecrets(secrets);
    $("metricsState").textContent = metrics.token_set ? "已设置" : "未设置（启用账号后只能登录访问 /metrics）";
    $("notifyList").innerHTML = "";
    ns.forEach(n => addNotify(n));
    loadWorkspaces();
  } finally {
    CFG_LOADING = false;
  }
  clearDirty();
  updateCfgNav();
}
async function saveConfig() {
  const profiles = gatherProfiles();
  if (!profiles.length) return toast("至少配置一个模型", "err");
  const ids = profiles.map(p => p.id);
  if (new Set(ids).size !== ids.length) return toast("模型名称不能重复", "err");
  if (badPlatformConfig()) return;
  const platforms = gatherPlatforms();
  const pids = platforms.map(p => p.id);
  if (new Set(pids).size !== pids.length) return toast("平台名称不能重复", "err");
  const channels = gatherNotify();
  const nids = channels.map(n => n.id);
  if (new Set(nids).size !== nids.length) return toast("推送渠道名称不能重复", "err");
  const [r1, r2, r3, r4] = await Promise.all([
    post("/api/models", {profiles, routing: gatherRouting()}),
    post("/api/config", {
      swarm: {concurrency: +($("w_conc").value || 4), max_steps: +($("w_steps").value || 40),
        step_timeout: +($("w_to").value || 90), reinforce: $("w_reinf").value === "true",
        challenge_budget_usd: +($("w_budget").value || 0), shell: $("w_shell").value || "auto",
        history_tokens: +($("w_hist").value || 20000),
        reinforce_after_minutes: +($("w_rmin").value || 0), reinforce_after_failures: +($("w_rfail").value || 0),
        schedule_by_points: $("w_points").value === "true", auto_extract: $("w_extract").value === "true",
        end_time: fromLocalInput($("w_end").value), endgame_minutes: +($("w_endgame").value || 0),
        total_budget_usd: +($("w_total").value || 0),
        events_max_rows: +($("w_evrows").value || 0), events_max_days: +($("w_evdays").value || 0),
        reinforce_directions: $("w_rdir").value === "true", reinforce_max: +($("w_rmax").value || 2), agent_failover: $("w_afo").value === "true", reviewer_enabled: $("w_review").value === "true",
        multi_model_blitz: $("w_blitz").value === "true",
        review_after_minutes: Math.max(0, +($("w_rvafter").value || 8)),
        review_interval_minutes: Math.max(1, +($("w_rvint").value || 6)),
        review_min_steps: Math.max(0, Math.round(+($("w_rvsteps").value || 12)))},
      sync: {enabled: $("s_enabled").value === "true", interval: Math.max(30, +($("s_interval").value || 120)),
        auto_import: $("s_auto").checked, detail_budget: +($("s_detail").value || 0)},
      sandbox: {mode: $("sb_mode").value, image: $("sb_image").value.trim(), network: $("sb_network").value,
        user: $("sb_user").value.trim(), cpus: $("sb_cpus").value.trim(), memory: $("sb_memory").value.trim(),
        pids: +($("sb_pids").value || 512), docker: $("sb_docker").value.trim()},
      vps: {enabled: $("vps_on").checked, host: $("vps_host").value.trim(), port: +($("vps_port").value || 22),
        user: $("vps_user").value.trim(), ssh_key: $("vps_key").value, public_ip: $("vps_ip").value.trim(),
        ports: $("vps_ports").value.trim(), workdir: $("vps_wd").value.trim(), note: $("vps_note").value.trim()},
      security: {approval: $("sec_approval").value, approval_timeout: +($("sec_timeout").value || 600),
        injection_guard: $("sec_inject").value === "true", approval_rules: textToRules($("sec_rules").value)},
      writeup: {auto: $("wu_auto").checked, langs: [...document.querySelectorAll("#wu_langs input:checked")].map(x => x.value)},
      flag: {regex: $("f_regex").value}}),
    post("/api/platforms", {platforms}),
    post("/api/notify", {channels}),
  ]);
  if (r1.ok && r2.ok && r3.ok && r4.ok) { toast("配置已保存", "ok"); clearDirty(); loadConfig(); loadStats(); loadReadiness(); }
  else {
    // 部分保存成功：已经存下的那几组也要记住新名字，下次再保存才不会按旧名字把密钥冲掉
    if (r1.ok) syncOrigIds("#profileList .prow", ".p_id");
    if (r3.ok) syncOrigIds("#platformList .platrow", ".pl_id");
    if (r4.ok) syncOrigIds("#notifyList .nrow", ".n_id");
    toast("保存失败：" + ([r1, r2, r3, r4].find(r => !r.ok).error || ""), "err");
  }
}
async function checkSandbox() {
  $("sbStatus").textContent = "检测中…";
  const r = await api("/api/sandbox/check");
  $("sbStatus").textContent = r.ok ? `Docker ${r.version} 可用；镜像 ${r.image} ${r.image_present ? "已在本地" : "不在本地，先构建"}` : r.error;
}
async function cleanupSandbox() {
  const r = await post("/api/sandbox/cleanup");
  toast(r.ok ? `清理了 ${r.removed} 个残留容器` : (r.error || "失败"), r.ok ? "ok" : "err");
}
async function testVps() {
  const payload = {vps: {enabled: $("vps_on").checked, host: $("vps_host").value.trim(), port: +($("vps_port").value || 22),
    user: $("vps_user").value.trim(), ssh_key: $("vps_key").value, public_ip: $("vps_ip").value.trim(),
    ports: $("vps_ports").value.trim(), workdir: $("vps_wd").value.trim(), note: $("vps_note").value.trim()}};
  $("vpsStatus").textContent = "保存并测试中…";
  const s1 = await post("/api/config", payload);          // 先存，确保用最新的主机/私钥
  if (!s1.ok) { $("vpsStatus").textContent = s1.error || "保存失败"; return; }
  if ($("vps_key")) $("vps_key").value = "";              // 存完清空输入框，下次回显"已配置"
  const r = await post("/api/vps/test");
  $("vpsStatus").textContent = r.ok ? r.message : ("失败：" + (r.error || ""));
}
async function switchSecrets() {
  const r = await post("/api/security/secrets", {backend: $("secTarget").value});
  toast(r.ok ? `已切换，迁移了 ${r.moved} 条密钥` + (r.failed ? `，${r.failed} 条没迁成（还留在钥匙串里）` : "") : (r.error || "切换失败"),
    r.ok ? (r.failed ? "" : "ok") : "err");
  // 只刷新密钥存储这一块：整页 loadConfig() 会把别处还没保存的修改冲掉
  const s = await api("/api/security/secrets");
  if (s && s.backend) showSecrets(s);
}
function showSecrets(secrets) {
  $("secBackend").textContent = `当前：${secrets.backend === "keyring" ? "系统钥匙串" : "本地数据库"}` +
    (secrets.keyring_available ? "" : `（钥匙串不可用：${secrets.message}）`);
  $("secTarget").value = secrets.backend || "db";
}
async function metricsToken(action) {
  if (action === "regenerate" && !(await uiConfirm("生成新 token 后旧 token 立即失效，确定？"))) return;
  const r = await post("/api/security/metrics", {action});
  if (!r.ok) return toast(r.error || "失败", "err");
  $("metricsTok").style.display = r.token ? "" : "none";
  $("metricsTok").textContent = r.token ? `Authorization: Bearer ${r.token}（只显示这一次）` : "";
  $("metricsState").textContent = r.token ? "已设置" : "未设置";
}
// 配置页左侧目录：点击跳到对应分组，滚动时高亮当前分组
function initConfigNav() {
  const links = [...document.querySelectorAll("#cfgNav a")];
  links.forEach(a => a.onclick = () => $(a.dataset.s).scrollIntoView({behavior: "smooth", block: "start"}));
  const body = $("cfgBody");
  body.addEventListener("input", (e) => { if (!e.target.closest("[data-nosave]")) markDirty(); });
  body.addEventListener("change", (e) => { if (!e.target.closest("[data-nosave]")) markDirty(); });
  $("secTarget").setAttribute("data-nosave", "");
  window.addEventListener("scroll", () => { if (CUR_VIEW === "config") updateCfgNav(); }, {passive: true});
}
function updateCfgNav() {
  const links = [...document.querySelectorAll("#cfgNav a")];
  let cur = links[0];
  for (const a of links) { const el = $(a.dataset.s); if (el && el.getBoundingClientRect().top <= 140) cur = a; }
  // 滚到底时最后几个分组可能到不了顶部：直接高亮最后一个
  if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4) cur = links[links.length - 1];
  links.forEach(a => a.classList.toggle("on", a === cur));
}

// ======== 统计 / 顶部仪表条 ========
let STATS = {}, CLOCK_SKEW = 0;
// ======== 开打前配置体检 ========
const READY_MSG = {
  no_usable_model: "没有任何可用的解题模型：请在「配置 → 模型库」给至少一个模型填 API Key，或配置外部 agent。",
  solver_not_usable: "默认解题模型没填 Key，开打后会一直 llm_unavailable。去「配置」改用带 Key 的模型或外部 agent。",
  profiles_missing_key: "有模型没填 API Key，路由到它们会失败。",
  reinforce_off: "增援没开：难题不会有第二个模型来增援。建议在「配置 → 解题」里打开。",
  empty_pool: "故障转移 / 增援池是空的：重试和增援换不了模型、也就换不了思路。建议把别的模型（含强模型）加进池里。",
  low_max_steps: "单会话步数上限偏低：难题容易卡在步数墙上。",
};

async function loadReadiness() {
  const el = $("readyPanel"); if (!el) return;
  const r = await api("/api/readiness");
  const ws = (r && r.warnings) || [];
  if (!ws.length) { el.style.display = "none"; el.innerHTML = ""; return; }
  const row = (w) => {
    const err = w.level === "error";
    const n = (w.n !== undefined && w.n !== null) ? ` <span class="tag">${w.n}</span>` : "";
    return `<div style="display:flex;gap:8px;align-items:flex-start;padding:4px 0">
      <span style="color:${err ? "#d33" : "#c80"};flex:0 0 auto">${ic(err ? "x" : "bell")}</span>
      <span class="nt">${esc(READY_MSG[w.code] || w.code)}${n}</span></div>`;
  };
  el.innerHTML = `<div class="panel-head"><h2>开打前检查</h2><span class="sub">这些配置会拖垮解题成功率，建议开打前处理</span></div>`
    + ws.map(row).join("");
  el.style.display = "";
}

async function loadStats() {
  const st = await api("/api/stats");
  if (!st || st.total === undefined) return;
  STATS = st;
  if (st.now) CLOCK_SKEW = st.now - Date.now() / 1000;
  const c = st.counts || {};
  document.body.classList.toggle("running", !!st.running);
  if (!OFFLINE) $("statusText").textContent = st.running ? "解题中" : "空闲";
  $("startBtn").style.display = st.running ? "none" : "";
  $("stopBtn").style.display = st.running ? "" : "none";
  const solved = c.solved || 0;
  $("mSolved").textContent = solved; $("mTotal").textContent = st.total;
  $("gSolved").style.width = (st.total ? 100 * solved / st.total : 0) + "%";
  $("mSpend").textContent = money2(st.cost_usd);
  const budget = st.total_budget_usd || 0;
  $("mBudget").textContent = budget ? `/ $${budget}` : "";
  $("gSpendBox").style.display = budget ? "" : "none";
  if (budget) {
    const r = st.cost_usd / budget;
    $("gSpend").style.width = Math.min(100, 100 * r) + "%";
    $("gSpendBox").className = "gauge" + (r >= 1 ? " bad" : r >= 0.8 ? " warn" : "");
  }
  $("mTok").textContent = ktok(st.tokens || 0);
  $("mPtsBox").style.display = st.points_total ? "" : "none";
  $("mPts").textContent = st.points || 0; $("mPtsTotal").textContent = st.points_total || 0;
  if (CUR_VIEW === "dash") renderSetup();
  $("mWorkers").textContent = st.workers_busy || 0; $("mWorkerCap").textContent = st.workers_total || 0;
  $("navChal").textContent = st.total || ""; $("navFlags").textContent = solved || "";
  $("navAssist").textContent = st.open_assists || "";
  if (st.version) $("verText").textContent = "v" + st.version;
  const ls = st.last_sync || {};
  const syncText = !ls.at ? "" : ls.error ? `上次同步失败：${ls.error}`
    : `上次同步 ${new Date(ls.at * 1000).toLocaleTimeString()}：新题 ${ls.added || 0} · 队友已解 ${ls.team_solved || 0} · 新提示 ${ls.hints || 0}`
      + (ls.backoff > 1 ? ` · 平台限流，间隔 ×${ls.backoff}` : "");
  $("lastSync").textContent = syncText;
  $("dashSub").textContent = syncText;
  $("haltBar").style.display = st.halted ? "flex" : "none";
  if (st.halted) $("haltBar").innerHTML = `<span class="micro">已停止</span><span>已自动停止解题：${esc(HALT_LABEL[st.halted] || st.halted)}（详情见「活动」页）</span>`;
  renderClock();
  if (GLIDER.running !== !!st.running) glider(!!st.running);
}
function renderClock() {
  const st = STATS, box = $("mClock");
  box.style.display = st.end_time ? "" : "none";
  if (!st.end_time) return;
  box.classList.remove("sprint", "over");
  const left = st.end_time - (Date.now() / 1000 + CLOCK_SKEW);
  if (left <= 0) { $("clockLabel").textContent = "比赛"; $("clock").textContent = "已结束"; box.classList.add("over"); return; }
  const h = Math.floor(left / 3600), m = Math.floor(left % 3600 / 60), s = Math.floor(left % 60);
  const sprint = st.endgame_minutes && left <= st.endgame_minutes * 60;
  $("clockLabel").textContent = sprint ? "冲刺 · 剩余" : "剩余";
  $("clock").textContent = `${h}:${pad2(m)}:${pad2(s)}`;
  box.classList.toggle("sprint", !!sprint);
}

// 品牌标志：生命游戏里的"滑翔机"。运行中按四个相位循环，空闲时静止
const GLIDER = {i: 4, timer: 0, running: null, anim: false};
// logo 的四颗（3 颗山楂 + 糖旗）= 四个解题阶段：解题中从下往上一颗颗亮起，全亮后重来；空闲时全亮
function drawGlider() {
  const logo = $("glider"); if (!logo) return;
  logo.classList.toggle("run", GLIDER.anim);
  logo.querySelectorAll(".fruit").forEach(f => f.classList.toggle("on", !GLIDER.anim || +f.dataset.i < GLIDER.i));
}
function glider(running) {
  GLIDER.running = running;
  clearInterval(GLIDER.timer);
  const still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  GLIDER.anim = running && !still;               // 系统开启了减少动态效果（prefers-reduced-motion）就不动
  GLIDER.i = GLIDER.anim ? 0 : 4;
  if (GLIDER.anim) GLIDER.timer = setInterval(() => { GLIDER.i = (GLIDER.i + 1) % 6; drawGlider(); }, 420);
  drawGlider();
}

// ======== 题目数据（题板 / 列表共用）========
let ALL_CHALLENGES = [];
const CHMAP = {};
const SELECTED = new Set();
async function loadChallenges() {
  const cs = await api("/api/challenges");
  if (!Array.isArray(cs)) return;
  ALL_CHALLENGES = cs;
  cs.forEach(c => { CHMAP[c.id] = {name: c.name, category: c.category}; });
  [...SELECTED].forEach(id => { if (!cs.some(c => c.id === id)) SELECTED.delete(id); });
  const sel = $("actChal"), keep = sel.value;
  sel.innerHTML = `<option value="">全部题目</option>` + cs.map(c => `<option value="${c.id}">#${c.id} ${esc(c.name)}</option>`).join("");
  sel.value = keep;
  if (CUR_VIEW === "dash") renderBoard();
  if (CUR_VIEW === "chal") renderChallenges();
}

// ---- 总览：新手引导（必做的步骤都完成后自动隐藏，也可以手动隐藏）----
function setupHidden() { try { return localStorage.getItem("ctfswarm-setup-hidden") === "1"; } catch (e) { return false; } }
function hideSetup() { try { localStorage.setItem("ctfswarm-setup-hidden", "1"); } catch (e) { /* 隐私模式 */ } renderSetup(); }
function goConfig(sec) { showView("config").then(() => setTimeout(() => { const el = $(sec); if (el) el.scrollIntoView({block: "start"}); }, 350)); }
function renderSetup() {
  const box = $("setupPanel"), st = STATS.setup;
  if (!st || setupHidden() || !can("operator")) { box.style.display = "none"; return; }
  const steps = [
    {done: st.models_with_key > 0, title: "配置模型", text: "在模型库里填好 API Key；可以加多个模型，按题型分配", act: "去配置",
      run: "goConfig('cfg-models')", admin: true},
    {done: (STATS.total || 0) > 0, title: "添加题目", text: "手动加题（附件可以直接拖进来），或从 CTF 平台批量拉取", act: "添加题目",
      run: "showView('chal').then(() => togglePanel('addPanel', true))"},
    {done: st.platforms > 0 || st.notify > 0, optional: true, title: "连接平台 / 推送（可选）",
      text: "连上比赛平台可以自动提交 flag、同步新题；推送可以在手机上收到 flag 和审批提醒", act: "去配置",
      run: "goConfig('cfg-platforms')", admin: true},
    {done: st.attempts > 0 || !!STATS.running, title: "启动解题", text: "点右上角「启动解题」，之后在这里看题板和实时日志", act: "启动解题",
      run: "startSwarm()"},
  ];
  if (steps.filter(s => !s.optional).every(s => s.done)) { box.style.display = "none"; return; }
  box.style.display = "";
  box.innerHTML = `<div class="panel-head"><h2>开始之前</h2><span class="sub">完成这几步就能开打</span>
      <div class="end"><button class="btn xs ghost" onclick="hideSetup()">隐藏</button></div></div>
    <div class="steps">${steps.map((s, i) => `<div class="step ${s.done ? "done" : ""}"><span class="sn">${s.done ? ic("check") : pad2(i + 1)}</span>
      <div class="sb"><b>${s.title}</b><p>${s.text}</p>${s.done ? `<span class="ok">已完成</span>`
        : (s.admin && !can("admin")) ? `<span class="muted sm">需要管理员来做</span>` : `<button class="btn xs" onclick="${s.run}">${s.act}</button>`}</div></div>`).join("")}</div>`;
}

// ---- 总览：题板（按题型分列，分值从低到高）----
function renderBoard() {
  const cs = ALL_CHALLENGES, board = $("board");
  const counts = {};
  cs.forEach(c => { const k = c.status === "triaged" ? "pending" : c.status; counts[k] = (counts[k] || 0) + 1; });
  $("boardLegend").innerHTML = ["running", "solved", "stuck", "pending", "paused", "giveup"].filter(k => counts[k])
    .map(k => `<span class="st">${sg(k)}${STLABEL[k]}<b>${counts[k]}</b></span>`).join("");
  if (!cs.length) {
    board.style.setProperty("--cols", 1);
    board.innerHTML = `<div class="empty board-empty"><b>还没有题目</b>去「题目」页手动添加，或从平台批量拉取</div>`;
    return;
  }
  const cats = CAT_ORDER.filter(cat => cs.some(c => catOf(c.category) === cat));
  board.style.setProperty("--cols", cats.length);
  const byChal = {};
  WORKERS.forEach(w => { if (w.state === "working") (byChal[w.challenge_id] = byChal[w.challenge_id] || []).push(w); });
  board.innerHTML = cats.map(cat => {
    const list = cs.filter(c => catOf(c.category) === cat).sort((a, b) => (a.points || 0) - (b.points || 0) || a.id - b.id);
    const solved = list.filter(c => c.status === "solved").length;
    return `<div class="bcol"><div class="bcol-head"><b>${esc(cat)}</b><span>${solved}/${list.length}</span>
        <i class="prog"><i style="width:${(100 * solved / list.length).toFixed(1)}%"></i></i></div>
      <div class="tiles">${list.map(c => tileHtml(c, byChal[c.id])).join("")}</div></div>`;
  }).join("");
}
function tileHtml(c, ws) {
  const st = c.status === "triaged" ? "pending" : c.status;
  let meta;
  if (st === "solved") meta = `<span class="nt">${esc(c.flag || SOLVER_LABEL[c.solved_by] || c.solved_by || "")}</span>`;
  else if (st === "running" && ws && ws.length) {
    const longest = Math.max(...ws.map(w => w.elapsed || 0));
    meta = `<span>${ws.map(w => esc(w.name)).join("+")} · ${esc(ws[0].model || "")} · ${dur(longest)}</span>`;
  } else {
    // 没开打的题显示平台上的解出队伍数（越多通常越简单）；打过的显示已花的钱
    const bits = [];
    if (c.difficulty && c.difficulty !== "unknown") bits.push(esc(c.difficulty));
    if (c.cost_usd && st !== "pending") bits.push(money(c.cost_usd));
    meta = `<span>${bits.join(" · ") || "—"}</span>` + (c.solves >= 0 && (st === "pending" || st === "paused")
      ? `<span title="${c.solves} 支队伍已解出" style="margin-left:auto;flex:none">${ic("check")}${c.solves}</span>` : "");
  }
  return `<div class="tile ${st}" tabindex="0" data-cid="${c.id}" title="#${c.id} ${esc(c.name)}">
    <div class="t-top"><span class="t-pts">${c.points || "—"}</span><span>#${c.id} ${sg(st)}</span></div>
    <div class="t-name nt">${esc(c.name)}</div>
    <div class="t-meta">${meta}</div></div>`;
}
document.addEventListener("click", (e) => { const t = e.target.closest && e.target.closest(".tile[data-cid]"); if (t) openChallenge(+t.dataset.cid); });
document.addEventListener("keydown", (e) => {
  const t = e.target.closest && e.target.closest(".tile[data-cid]");
  if (t && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openChallenge(+t.dataset.cid); }
});

// ---- 总览：worker 实时状态 ----
let WORKERS = [];
const firstLine = (s) => String(s || "").split("\n")[0];
const WSTATE = {working: "解题中", idle: "空闲", exited: "已退出"};
async function loadWorkers() {
  const ws = STATS.running ? await api("/api/workers") : [];
  WORKERS = Array.isArray(ws) ? ws : [];
  renderWorkers();
}
async function loadWorkersQuiet() {
  try { const ws = STATS.running ? await api("/api/workers") : []; WORKERS = Array.isArray(ws) ? ws : []; } catch (e) { /* 下一轮再试 */ }
}
function renderWorkers() {
  const box = $("workerList"), busy = WORKERS.filter(w => w.state === "working").length;
  $("workerSub").textContent = STATS.running ? `${busy} / ${WORKERS.length}` : "";
  if (!STATS.running) {
    box.innerHTML = `<div class="empty"><b>未在运行</b>启动解题后，这里实时显示每个 worker 在打哪道题、第几步、花了多少</div>`;
    return;
  }
  if (!WORKERS.length) { box.innerHTML = `<div class="empty">正在启动…</div>`; return; }
  box.innerHTML = WORKERS.map(w => {
    if (w.state !== "working") return `<div class="worker idle"><span class="w-name">${esc(w.name)}</span>${stTag("pending").replace(STLABEL.pending, WSTATE[w.state] || esc(w.state))}</div>`;
    const max = w.max_steps || 0, pct = max ? Math.min(100, 100 * (w.steps || 0) / max) : 0;
    return `<div class="worker" onclick="openChallenge(${w.challenge_id})">
      <div class="w-top"><span class="w-name">${esc(w.name)}</span>${w.mode === "join" ? `<span class="tag sig">增援</span>` : ""}
        <span class="w-chal nt">#${w.challenge_id} ${esc(w.challenge)}</span><span class="w-model">${esc(w.model)}</span>${w.runner ? `<span class="tag plan nt">${esc(AGENT_NAME[w.runner] || w.runner)}</span>` : ""}</div>
      <div class="w-bar"><i style="width:${pct.toFixed(1)}%"></i></div>
      <div class="w-stats"><span>步数 <b>${w.steps || 0}${max ? "/" + max : ""}</b></span><span>用时 <b>${dur(w.elapsed)}</b></span><span>花费 <b>${money(w.cost)}</b></span></div>
      ${w.direction ? `<div class="w-dir"><span class="micro">方向</span><span class="nt" title="${esc(w.direction)}">${esc(firstLine(w.direction))}</span></div>` : ""}
      ${w.action ? `<div class="w-act nt">${esc(w.action)}</div>` : ""}</div>`;
  }).join("");
}

// ---- 总览：进度曲线（已解题数 / 累计花费，两张图各一个量，不做双轴）----
let TL = null;
async function loadTimeline() {
  const d = await api("/api/stats/timeline");
  if (!d || !Array.isArray(d.solves)) return;
  TL = d; drawCharts();
}
function niceScale(max, n = 4, integer = false) {
  if (!(max > 0)) max = integer ? 1 : 0.01;
  const raw = max / n, p = Math.pow(10, Math.floor(Math.log10(raw))), f = raw / p;
  let step = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * p;
  if (integer) step = Math.max(1, Math.ceil(step));
  const top = Math.ceil(max / step - 1e-9) * step, ticks = [];
  for (let v = 0; v <= top + step / 1e6; v += step) ticks.push(+v.toFixed(6));
  return {top, ticks};
}
function timeTicks(x0, x1, n = 5) {
  const steps = [300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800];
  const step = steps.find(s => (x1 - x0) / s <= n) || 604800;
  const off = -new Date(x0 * 1000).getTimezoneOffset() * 60;      // 对齐到本地整点
  const out = [];
  for (let t = Math.ceil((x0 + off) / step) * step - off; t <= x1; t += step) out.push(t);
  return {ticks: out, step};
}
function drawCharts() {
  if (!TL) return;
  const now = Date.now() / 1000 + CLOCK_SKEW;
  const s = $("chartSolves"), p = $("chartSpend");
  if (!TL.start) {
    const empty = (title) => `<div class="c-head"><h3>${title}</h3></div><div class="empty">还没有数据：开始解题后这里显示进度</div>`;
    s.innerHTML = empty("已解题数"); p.innerHTML = empty("累计花费"); $("tlSub").textContent = ""; return;
  }
  const end = TL.end_time && TL.end_time > now ? TL.end_time : 0;
  const x0 = TL.start, x1 = Math.max(end || now, x0 + 600);
  $("tlSub").textContent = end ? `灰色区域是剩余比赛时间` : "";
  // 已解题数：阶梯线，每次解出一个点
  const sp = [[x0, 0]], marks = [];
  TL.solves.forEach((v, i) => { sp.push([v.t, i + 1]); marks.push({t: v.t, v: i + 1, d: v}); });
  sp.push([Math.min(now, x1), TL.solves.length]);
  lineChart(s, {title: "已解题数", value: String(TL.solves.length), pts: sp, step: true, x: [x0, x1], future: end ? [now, end] : null,
    integer: true, cls: "c-sig", marks, fmtY: (v) => String(v),
    tip: (q) => q.d ? `<b>${q.v}</b> 已解<span>${hm(q.t)} · <span class="nt">${esc(q.d.name)}</span></span>` : `<b>${q.v}</b> 已解<span>${hm(q.t)}</span>`});
  // 累计花费：折线 + 浅色面积；设了整场预算就画一条参考线
  let acc = 0; const cp = [[x0, 0]];
  TL.spend.forEach(([t, c]) => { acc += c; cp.push([t, acc]); });
  const total = Math.max(acc, STATS.cost_usd || 0);
  cp.push([Math.min(now, x1), total]);
  const budget = +TL.total_budget_usd || 0;           // 配置值只当数字用，不原样插进 SVG
  lineChart(p, {title: "累计花费", value: money2(total), pts: cp, x: [x0, x1], future: end ? [now, end] : null,
    cls: "c-ink", ref: budget, refLabel: budget ? `预算 $${budget}` : "",
    fmtY: (v) => !v ? "$0" : "$" + (v >= 10 ? Math.round(v) : v.toFixed(v >= 1 ? 1 : 2)),
    tip: (q) => `<b>${money2(q.v)}</b><span>${hm(q.t)}</span>`});
}
function lineChart(el, o) {
  const W = Math.max(260, el.clientWidth - 28), H = 150, m = {l: 40, r: 10, t: 10, b: 22};
  const iw = W - m.l - m.r, ih = H - m.t - m.b, [x0, x1] = o.x, span = Math.max(1, x1 - x0);
  const ymax = Math.max(...o.pts.map(q => q[1]), o.ref || 0);
  const {top, ticks} = niceScale(ymax * (o.ref ? 1.08 : 1.12), 4, o.integer);
  const X = (t) => m.l + iw * (Math.min(Math.max(t, x0), x1) - x0) / span, Y = (v) => m.t + ih * (1 - v / top);
  let d = "";
  o.pts.forEach((q, i) => {
    const x = X(q[0]).toFixed(1), y = Y(q[1]).toFixed(1);
    d += i === 0 ? `M${x},${y}` : o.step ? `H${x}V${y}` : `L${x},${y}`;
  });
  const lastX = X(o.pts[o.pts.length - 1][0]).toFixed(1);
  const area = `${d}V${Y(0).toFixed(1)}H${X(o.pts[0][0]).toFixed(1)}Z`;
  const {ticks: xt, step} = timeTicks(x0, x1, Math.max(2, Math.floor(iw / 90)));
  const fmtX = (t) => step >= 86400 ? `${new Date(t * 1000).getMonth() + 1}/${new Date(t * 1000).getDate()}` : hm(t);
  el.innerHTML = `<div class="c-head"><h3>${o.title}</h3><b>${o.value}</b></div>
    <svg class="${o.cls}" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${o.title}">
      ${o.future ? `<rect class="future" x="${X(o.future[0]).toFixed(1)}" y="${m.t}" width="${Math.max(0, X(o.future[1]) - X(o.future[0])).toFixed(1)}" height="${ih}"/>` : ""}
      <g class="grid">${ticks.map(v => `<line x1="${m.l}" x2="${W - m.r}" y1="${Y(v).toFixed(1)}" y2="${Y(v).toFixed(1)}"/>`).join("")}</g>
      <g class="axis">${ticks.map(v => `<text x="${m.l - 7}" y="${(Y(v) + 3.5).toFixed(1)}" text-anchor="end">${o.fmtY(v)}</text>`).join("")}
        ${xt.map(t => `<text x="${X(t).toFixed(1)}" y="${H - 5}" text-anchor="middle">${fmtX(t)}</text>`).join("")}</g>
      ${o.ref ? `<line class="ref" x1="${m.l}" x2="${W - m.r}" y1="${Y(o.ref).toFixed(1)}" y2="${Y(o.ref).toFixed(1)}"/>
        <text class="ref-t" x="${W - m.r}" y="${(Y(o.ref) - 5).toFixed(1)}" text-anchor="end">${o.refLabel}</text>` : ""}
      <path class="area" d="${area}"/><path class="ln" d="${d}"/>
      ${(o.marks || []).map(q => `<circle class="dotm" cx="${X(q.t).toFixed(1)}" cy="${Y(q.v).toFixed(1)}" r="4"/>`).join("")}
      <circle class="dotm" cx="${lastX}" cy="${Y(o.pts[o.pts.length - 1][1]).toFixed(1)}" r="4"/>
      <line class="xh" y1="${m.t}" y2="${m.t + ih}" style="display:none"/>
    </svg><div class="tip" style="display:none"></div>`;
  const svg = el.querySelector("svg"), tip = el.querySelector(".tip"), xh = svg.querySelector(".xh");
  // 悬停目标：解出的那些点（阶梯图）或每个数据点（折线）
  const hov = o.marks && o.marks.length ? o.marks : o.pts.slice(1).map(q => ({t: q[0], v: q[1]}));
  let cur = -1;
  const show = (i) => {
    if (!hov.length) return;
    cur = Math.max(0, Math.min(hov.length - 1, i));
    const q = hov[cur], sx = svg.getBoundingClientRect().width / W, sy = svg.getBoundingClientRect().height / H;
    const x = X(q.t);
    xh.setAttribute("x1", x); xh.setAttribute("x2", x); xh.style.display = "";
    tip.innerHTML = o.tip(q); tip.style.display = "";
    tip.style.left = (svg.offsetLeft + x * sx) + "px";
    tip.style.top = (svg.offsetTop + Y(q.v) * sy - 10) + "px";
  };
  const hide = () => { xh.style.display = "none"; tip.style.display = "none"; };
  svg.onpointermove = (e) => {
    const r = svg.getBoundingClientRect(), t = x0 + ((e.clientX - r.left) / r.width * W - m.l) / iw * span;
    let best = 0; hov.forEach((q, i) => { if (Math.abs(q.t - t) < Math.abs(hov[best].t - t)) best = i; });
    show(best);
  };
  svg.onpointerleave = hide;
  el.onfocus = () => show(hov.length - 1); el.onblur = hide;
  el.onkeydown = (e) => {
    if (e.key === "ArrowLeft") { e.preventDefault(); show(cur - 1); }
    if (e.key === "ArrowRight") { e.preventDefault(); show(cur + 1); }
  };
}
window.addEventListener("resize", () => { clearTimeout(window.__rz); window.__rz = setTimeout(() => { if (CUR_VIEW === "dash") drawCharts(); }, 150); });

// ---- 题目列表：状态分段 / 筛选 / 排序 / 多选批量 ----
let STATUS_FILTER = "";
const STATUS_FILTERS = [["", "全部"], ["running", "进行"], ["stuck", "卡住"], ["todo", "待处理"], ["paused", "暂停"], ["solved", "已解"], ["giveup", "放弃"]];
const matchStatus = (c, st) => !st || (st === "todo" ? ["pending", "triaged"].includes(c.status) : c.status === st);
function setStatusFilter(k) { STATUS_FILTER = k; renderChallenges(); }
function filteredChallenges() {
  const cat = $("fCat").value, q = $("fText").value.trim().toLowerCase(), sort = $("fSort").value;
  const cs = ALL_CHALLENGES.filter(c => matchStatus(c, STATUS_FILTER) && (!cat || c.category === cat) && (!q || c.name.toLowerCase().includes(q)));
  const key = {id: c => c.id, points: c => -c.points, solves: c => -c.solves, cost: c => -c.cost_usd,
    status: c => c.status, priority: c => -c.priority}[sort] || (c => -c.priority);
  return cs.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : a.id - b.id));
}
function chalRowHtml(c) {
  const on = SELECTED.has(c.id);
  const right = c.flag ? `<span class="flagtxt nt" title="${esc(c.flag)}">${esc(c.flag)}</span>`
    : c.model_profile ? `<span class="modeltxt">${esc(c.model_profile)}</span>` : `<span class="muted">—</span>`;
  return `<tr class="clickable ${on ? "sel" : ""}" data-id="${c.id}" onclick="openChallenge(${c.id})">
    <td class="cb need-operator"><input type="checkbox" ${on ? "checked" : ""} onclick="event.stopPropagation(); toggleSel(${c.id}, this.checked)"></td>
    <td class="id">#${c.id}</td><td class="name nt">${esc(c.name)}</td><td>${catTag(c.category)}</td><td class="muted">${esc(c.difficulty)}</td>
    <td class="num">${c.points || "—"}</td><td class="num">${c.solves >= 0 ? c.solves : "—"}</td><td class="num">${c.priority}</td>
    <td>${stTag(c.status)}</td><td class="num">${money(c.cost_usd)}</td><td>${right}</td></tr>`;
}
function renderChallenges() {
  const cs = ALL_CHALLENGES, n = {};
  STATUS_FILTERS.forEach(([k]) => { n[k] = cs.filter(c => matchStatus(c, k)).length; });
  $("fStatusSeg").innerHTML = STATUS_FILTERS.map(([k, l]) =>
    `<button class="${STATUS_FILTER === k ? "on" : ""}" onclick="setStatusFilter('${k}')">${l}<span class="n">${n[k]}</span></button>`).join("");
  const shown = filteredChallenges();
  $("chalSub").textContent = cs.length ? `${cs.length} 道` : "";
  $("chalRowsFull").innerHTML = shown.length ? shown.map(chalRowHtml).join("")
    : `<tr><td colspan="11" class="empty-row">${cs.length ? "没有符合筛选条件的题目" : "还没有题目：点右上角「添加题目」或「从平台拉题」"}</td></tr>`;
  $("selAll").checked = shown.length > 0 && shown.every(c => SELECTED.has(c.id));
  renderBatchBar();
}
function renderBatchBar() {
  $("selCount").textContent = SELECTED.size;
  $("batchBar").classList.toggle("show", SELECTED.size > 0);
}
function toggleSel(id, on) {
  on ? SELECTED.add(id) : SELECTED.delete(id);
  const tr = document.querySelector(`#chalRowsFull tr[data-id="${id}"]`); if (tr) tr.classList.toggle("sel", on);
  renderBatchBar();
}
function toggleSelectAll(on) { filteredChallenges().forEach(c => on ? SELECTED.add(c.id) : SELECTED.delete(c.id)); renderChallenges(); }
function clearSel() { SELECTED.clear(); renderChallenges(); }
async function onBatchAction() {
  const a = $("batchAction").value, box = $("batchValueBox");
  if (a === "set_model") {
    const m = await api("/api/models");
    box.innerHTML = `<select id="batchValue"><option value="">按路由自动</option>` +
      (m.profiles || []).map(p => `<option value="${esc(p.id)}">${esc(profLabel(p))}</option>`).join("") + `</select>`;
  } else if (a === "set_category") {
    box.innerHTML = `<select id="batchValue">` + CAT_ORDER.map(c => `<option>${c}</option>`).join("") + `</select>`;
  } else if (a === "set_priority") {
    box.innerHTML = `<input id="batchValue" type="number" style="width:90px" placeholder="优先级">`;
  } else box.innerHTML = "";
  $("batchGo").style.display = a ? "" : "none";
}
async function runBatch(action) {
  action = action || $("batchAction").value;
  if (!action) return toast("先选一个批量操作", "err");
  if (!SELECTED.size) return toast("先勾选题目", "err");
  if (action === "delete" && !(await uiConfirm("删除选中的题目（尝试记录会保留），确定？", {okText: "删除", danger: true}))) return;
  if (action === "reset" && !(await uiConfirm("重置选中的题目并清空 flag，确定？", {okText: "重置", danger: true}))) return;
  const v = ["set_model", "set_category", "set_priority"].includes(action) && $("batchValue") ? $("batchValue").value : undefined;
  const r = await post("/api/challenges/batch", {ids: [...SELECTED], action, value: v});
  const fails = Object.entries(r.results || {}).filter(([, x]) => x !== "ok");
  toast(`完成 ${r.done || 0} 道` + (fails.length ? `，${fails.length} 道没做：${fails[0][1]}` : ""), fails.length ? "err" : "ok");
  if (action === "delete") SELECTED.clear();
  loadChallenges(); loadStats();
}
async function fillChallengeModels() {
  const m = await api("/api/models");
  MODEL_IDS = (m.profiles || []).map(p => p.id);
  $("n_model").innerHTML = `<option value="">按路由自动</option>` +
    (m.profiles || []).map(p => `<option value="${esc(p.id)}">${esc(profLabel(p))}</option>`).join("");
}
function showPicked() {
  const fs = [...($("n_files").files || [])];
  $("dzText").innerHTML = fs.length ? `<span class="files nt">${fs.map(f => esc(f.name)).join(" · ")}</span>`
    : "把附件拖到这里，或点击选择（可多选：二进制 / pcap / 源码 / 压缩包…）";
}
function initDropzone() {
  const dz = $("dropzone");
  ["dragenter", "dragover"].forEach(t => dz.addEventListener(t, (e) => { e.preventDefault(); dz.classList.add("over"); }));
  ["dragleave", "drop"].forEach(t => dz.addEventListener(t, () => dz.classList.remove("over")));
  dz.addEventListener("drop", (e) => { e.preventDefault(); if (e.dataTransfer && e.dataTransfer.files.length) { $("n_files").files = e.dataTransfer.files; showPicked(); } });
}
async function addChallenge() {
  const name = $("n_name").value.trim(); if (!name) return toast("题名必填", "err");
  const fd = new FormData();
  fd.append("name", name); fd.append("category", $("n_cat").value);
  fd.append("remote", $("n_remote").value); fd.append("model_profile", $("n_model").value);
  fd.append("description", $("n_desc").value);
  for (const f of ($("n_files").files || [])) fd.append("files", f);
  const r = await (await fetch("/api/challenges/upload", authed({method: "POST", body: fd}))).json();
  if (r.ok) {
    toast(`已添加 #${r.id}${r.files ? `（附件 ${r.files}）` : ""}`, "ok");
    $("n_name").value = $("n_remote").value = $("n_desc").value = ""; $("n_files").value = ""; showPicked();
    loadChallenges(); loadStats();
  } else toast("添加失败：" + (r.error || ""), "err");
}

// ======== 待批准命令 ========
async function loadApprovals() {
  const rows = await api("/api/approvals");
  const bar = $("approvalBar");
  const n = Array.isArray(rows) ? rows.length : 0;
  if (n !== APPROVALS_N) { APPROVALS_N = n; updateTitle(); }
  if (!n) { bar.style.display = "none"; return; }
  bar.style.display = "flex";
  bar.innerHTML = `<span class="micro">待批准</span><div class="ap-list">` + rows.map(a => `<div class="ap">
      <span class="meta">#${a.id} · <span class="nt">${esc(a.challenge || "")}</span> · <span>${esc(a.reason)}</span></span><code>${esc(a.command)}</code>
      <span class="inline need-operator"><button class="btn xs primary" onclick="decideApproval(${a.id},'approve')">批准执行</button>
      <button class="btn xs danger" onclick="decideApproval(${a.id},'deny')">拒绝</button></span></div>`).join("") + `</div>`;
}
async function decideApproval(id, decision) {
  if (decision === "approve" && !(await uiConfirm("确认这条命令不会损害这台电脑后再批准。批准？", {okText: "批准执行"}))) return;
  const r = await post(`/api/approvals/${id}`, {decision});
  toast(r.ok ? (decision === "approve" ? "已批准" : "已拒绝") : (r.error || "失败"), r.ok ? "ok" : "err");
  loadApprovals();
}

// ======== Flag ========
let FLAGS = [];
async function loadFlags() {
  const fs = await api("/api/flags");
  if (!Array.isArray(fs)) return;
  FLAGS = fs;
  const pts = fs.reduce((s, f) => s + (f.points || 0), 0);
  $("flagSub").textContent = fs.length ? `${fs.length} 个` + (pts ? ` · ${pts} 分` : "") : "";
  $("flagRows").innerHTML = fs.length
    ? fs.map(f => `<tr class="clickable" onclick="openChallenge(${f.id})"><td class="id">#${f.id}</td><td class="name nt">${esc(f.name)}</td>
        <td>${catTag(f.category)}</td><td class="num">${f.points || "—"}</td>
        <td><span class="flagtxt nt">${esc(f.flag)}</span> ${f.flag ? copyBtn(f.flag) : ""}</td>
        <td class="modeltxt">${esc(SOLVER_LABEL[f.solved_by] || f.solved_by || "—")}</td><td class="num">${money(f.cost_usd)}</td>
        <td class="nt">${(f.writeups || []).map(l => `<button class="wu-chip" title="${esc(WU_LANGS[l] || l)}"
          onclick="event.stopPropagation(); openWriteup(${f.id}, '${esc(l)}')">${esc(WU_SHORT[l] || l)}</button>`).join("") || `<span class="muted">—</span>`}</td></tr>`).join("")
    : `<tr><td colspan="8" class="empty-row">还没有解出的题</td></tr>`;
}
function copyAllFlags() {
  if (!FLAGS.length) return toast("还没有 flag", "err");
  copyText(FLAGS.filter(f => f.flag).map(f => `${f.name}\t${f.flag}`).join("\n"));
}

// ======== 启停 ========
async function startSwarm() {
  const r = await post("/api/swarm/start");
  toast(r.ok ? "已启动解题" : (r.error || "启动失败"), r.ok ? "ok" : "err");
  loadStats().then(() => { if (CUR_VIEW === "dash") loadWorkers(); });
}
async function stopSwarm() {
  if (!(await uiConfirm("停止后在跑的 agent 会中断，正在执行的命令一并结束（进度会存档，下次接着打）。停止？", {okText: "停止", danger: true}))) return;
  await post("/api/swarm/stop");
  toast("已停止：在跑的 agent 已中断，正在执行的命令一并结束");
  loadStats();
}

// ======== 活动流 ========
let EVENTS = [];
const ALL_TYPES = ["think", "tool_call", "tool_result", "submit", "flag", "help", "note", "digest", "finding", "direction", "review",
  "approval", "injection", "ask", "answer"];
// 日志里的类型标签（各语言直接给短标签，不经过词典：英文用短代码比逐个翻译更整齐）
const UI_LANG = (window.I18N && window.I18N.lang) || "zh";
const TYPE_LABELS = {
  zh: {think: "思考", tool_call: "命令", tool_result: "输出", submit: "提交", flag: "FLAG", help: "求助", note: "备注",
       digest: "总结", approval: "审批", injection: "注入", finding: "记忆", direction: "方向", review: "审查", ask: "提问", answer: "回答"},
  en: {think: "THINK", tool_call: "CMD", tool_result: "OUT", submit: "SUBMIT", flag: "FLAG", help: "HELP", note: "NOTE",
       digest: "DIGEST", approval: "APPROVAL", injection: "INJECT", finding: "FINDING", direction: "PLAN", review: "REVIEW", ask: "ASK", answer: "ANSWER"},
  ja: {think: "思考", tool_call: "コマンド", tool_result: "出力", submit: "提出", flag: "FLAG", help: "ヘルプ", note: "メモ",  // i18n-skip
       digest: "要約", approval: "承認", injection: "注入", finding: "記憶", direction: "方針", review: "レビュー", ask: "質問", answer: "回答"},  // i18n-skip
  ko: {think: "생각", tool_call: "명령", tool_result: "출력", submit: "제출", flag: "FLAG", help: "도움", note: "메모",  // i18n-skip
       digest: "요약", approval: "승인", injection: "주입", finding: "기억", direction: "방향", review: "검토", ask: "질문", answer: "답변"},  // i18n-skip
};
const TYPE_LABEL = TYPE_LABELS[UI_LANG] || TYPE_LABELS.en;
const TYPE_CLS = {tool_call: "sig", flag: "ok", help: "warn", injection: "warn", approval: "bad", finding: "info", direction: "plan", review: "plan"};
const TYPE_COLOR = {tool_call: "--signal", flag: "--ok", help: "--warn", injection: "--warn", approval: "--bad",
  finding: "--info", direction: "--plan", review: "--plan"};
let activeTypes = new Set(ALL_TYPES);
function renderTypeChips() {
  $("actTypes").innerHTML = ALL_TYPES.map(t => `<span class="tc nt ${activeTypes.has(t) ? "on" : ""}" style="--tc:var(${TYPE_COLOR[t] || "--ink-2"})"
    onclick="toggleType('${t}')"><i></i>${TYPE_LABEL[t]}</span>`).join("");
}
function toggleType(t) { activeTypes.has(t) ? activeTypes.delete(t) : activeTypes.add(t); renderTypeChips(); renderFeed(true); }
// 注意：不要用 "digest" 这类已有含义的类名（.digest 是抽屉里阶段总结的方框样式，翻译脚本也会跳过它）
const evClass = (e) => ({think: "think", tool_call: "cmd", tool_result: "result", flag: "flaghit", note: "note", digest: "dg",
  help: "help", approval: "alert-row", finding: "ev-fd", direction: "ev-dir", review: "ev-rv"}[e.type] || "");
const evText = (e) => { let c = e.content || ""; if (e.type === "tool_call") c = c.replace(/^\$\s*/, ""); return c; };
// 用户点过「展开」的事件 id：列表重画（新事件、定时刷新）后仍保持展开
const EXPANDED = new Set();
function evRow(e, withChal) {
  const ch = CHMAP[e.challenge_id], res = e.type === "tool_result", think = e.type === "think";
  const long = (res && ((e.content || "").split("\n").length > 3 || (e.content || "").length > 360))
    || (think && (e.content || "").length > 180);
  const open = long && EXPANDED.has(e.id);
  return `<div class="ev ${evClass(e)}" data-id="${+e.id || 0}"><span class="tm">${hms(e.created_at || 0)}</span><span class="agent" title="${esc(e.agent || "")}">${esc(e.agent || "")}</span>
    ${withChal ? `<span class="cchip nt" ${e.challenge_id ? `onclick="openChallenge(${e.challenge_id})"` : ""}>${e.challenge_id ? esc(ch ? ch.name : "#" + e.challenge_id) : ""}</span>` : ""}
    <span class="etype"><span class="tag nt ${TYPE_CLS[e.type] || ""}">${TYPE_LABEL[e.type] || esc(e.type)}</span></span>
    <div class="body"><span class="content ${long && !open ? "clip" : ""}"><span class="clamp">${esc(evText(e))}</span></span>${long ? `<span class="more" onclick="toggleClip(this)">${open ? "收起" : "展开"}</span>` : ""}</div></div>`;
}
function toggleClip(el) {
  const clipped = el.previousElementSibling.classList.toggle("clip"), row = el.closest(".ev"), id = row ? +row.dataset.id : 0;
  el.textContent = clipped ? "展开" : "收起";
  if (id) { if (clipped) EXPANDED.delete(id); else EXPANDED.add(id); }
  while (EXPANDED.size > 500) EXPANDED.delete(EXPANDED.values().next().value);      // 只记最近展开的一些
}
// 筛选条件不变时只追加新来的几条（不重画整个列表）；用户往上翻着看时不打断，底部提示有几条新动态
const FEED = {key: "", lastId: 0, unseen: 0};
const FEED_MAX = 600;
function feedFilter() {
  const chal = $("actChal").value, q = $("actQuery").value.trim().toLowerCase();
  return {key: [chal, [...activeTypes].sort().join(","), q].join("|"),
    match: (e) => (!chal || String(e.challenge_id) === chal) && activeTypes.has(e.type) &&
      (!q || (e.content || "").toLowerCase().includes(q) || (e.agent || "").toLowerCase().includes(q) ||
        ((CHMAP[e.challenge_id] || {}).name || "").toLowerCase().includes(q))};
}
function renderFeed(force) {
  if (CUR_VIEW !== "act" && !force) return;
  const feed = $("feed"), f = feedFilter(), lastId = EVENTS.length ? EVENTS[EVENTS.length - 1].id : 0;
  const matched = EVENTS.filter(f.match);
  $("actSub").textContent = EVENTS.length ? `${matched.length} / ${EVENTS.length} 条` : "";
  const atBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 80;
  if (force || f.key !== FEED.key || !feed.querySelector(".ev") || lastId < FEED.lastId) {
    FEED.key = f.key; FEED.lastId = lastId; FEED.unseen = 0; showNewPill();
    const rows = matched.slice(-FEED_MAX);
    if (!rows.length) {
      feed.innerHTML = `<div class="empty">${EVENTS.length ? "没有符合筛选条件的活动" : "暂无活动。启动解题后，这里会实时显示每个 agent 的每一步（命令 / 结果 / 提交 / flag）。"}</div>`;
      return;
    }
    feed.innerHTML = rows.map(e => evRow(e, true)).join("");
    if ($("actFollow").checked) feed.scrollTop = feed.scrollHeight;
    return;
  }
  const fresh = matched.filter(e => e.id > FEED.lastId);
  FEED.lastId = lastId;
  if (!fresh.length) return;
  feed.insertAdjacentHTML("beforeend", fresh.map(e => evRow(e, true)).join(""));
  const evs = feed.querySelectorAll(".ev");
  for (let i = 0; i < evs.length - FEED_MAX; i++) evs[i].remove();
  if ($("actFollow").checked && atBottom) feed.scrollTop = feed.scrollHeight;
  else { FEED.unseen += fresh.length; showNewPill(); }
}
function showNewPill() {
  const pill = $("newPill");
  pill.style.display = FEED.unseen ? "" : "none";
  if (FEED.unseen) $("newPillText").textContent = `${FEED.unseen} 条新动态`;
}
function feedToBottom() { const feed = $("feed"); feed.scrollTop = feed.scrollHeight; FEED.unseen = 0; showNewPill(); }
function renderMiniFeed() {
  const box = $("miniFeed"), rows = EVENTS.slice(-60);
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
  box.innerHTML = rows.length ? rows.map(e => `<div class="tl ${e.type === "flag" || e.type === "think" ? e.type : ""}"><span class="tm">${hms(e.created_at || 0)}</span>
      <span class="ag" title="${esc(e.agent || "")}">${esc(e.agent || "")}</span><span class="tx"><span class="tag nt ${TYPE_CLS[e.type] || ""}">${TYPE_LABEL[e.type] || esc(e.type)}</span><span class="nt">${esc(evText(e).replace(/\s+/g, " ").slice(0, 160))}</span></span></div>`).join("")
    : `<div class="empty">暂无动态</div>`;
  if (atBottom) box.scrollTop = box.scrollHeight;
}
function clearFeed() { EVENTS = []; renderFeed(true); renderMiniFeed(); }

let LAST_EVENT_ID = 0, RENDER_PENDING = false;
function pushEvent(e) {
  // 按 id 去重：断线重连、先拉最近再订阅都不会产生重复条目
  if (!e || !(e.id > LAST_EVENT_ID)) return false;
  LAST_EVENT_ID = e.id; EVENTS.push(e);
  if (EVENTS.length > 2000) EVENTS = EVENTS.slice(-1500);
  if (e.agent === "writeup" && e.challenge_id === OPEN_CID && DRAWER_TAB === "writeup" && !WU.editing) setTimeout(() => loadWriteup(), 50);
  if (e.type === "finding" && e.challenge_id === OPEN_CID) scheduleFindings();      // agent 记下新的关键信息：只刷新这一块
  return true;
}
function scheduleRender() {
  // 积压事件一次涌入时合并成每帧最多渲染一次
  if (RENDER_PENDING) return;
  RENDER_PENDING = true;
  requestAnimationFrame(() => {
    RENDER_PENDING = false;
    if (CUR_VIEW === "act") renderFeed();
    if (CUR_VIEW === "dash") renderMiniFeed();
    if (OPEN_CID && DRAWER_TAB === "log") renderDrawerLog();
    if (OPEN_CID && DRAWER_TAB === "flow") renderFlow();
    if (OPEN_CID && DRAWER_TAB === "ask") renderAsk();
  });
}
async function startSSE() {
  // 先拉最近 500 条，再从最新一条开始订阅；浏览器断线重连时会带上 Last-Event-ID，服务端从断点续上
  try { const recent = await api("/api/events/recent?limit=500"); if (Array.isArray(recent)) recent.forEach(pushEvent); } catch (e) { /* 离线 */ }
  scheduleRender();
  connectSSE();
}
// 打开（或重开）事件流，从已有的最后一条往后接。改完密码后旧会话失效，要用新会话重开一条
let SSE = null, SSE_AUTH_RETRIES = [];
function connectSSE() {
  if (SSE) SSE.close();
  const es = SSE = new EventSource(`/api/events/stream?after=${LAST_EVENT_ID}`);
  es.onmessage = (m) => {
    let e; try { e = JSON.parse(m.data); } catch (_) { return; }
    if (pushEvent(e)) { scheduleRender(); desktopNotify(e); }
  };
  es.onerror = () => {};
  // 服务端主动结束这条流的两种情况：登录失效（回登录页）、别人切换了当前比赛（整页换成新比赛的数据）
  es.addEventListener("auth", async () => {
    es.close();
    if (SSE !== es) return;                        // 已经换成新的一条了（比如刚改完密码）
    // 这条流用的会话失效了，但页面可能已经换了新会话（改密码）：还登录着就重连；一分钟内反复失效才回登录页
    const now = Date.now();
    SSE_AUTH_RETRIES = SSE_AUTH_RETRIES.filter(t => now - t < 60000);
    let me = null;
    try { me = await api("/api/auth/me"); } catch (e) { /* 离线 */ }
    if (me && me.user && SSE_AUTH_RETRIES.length < 3) { SSE_AUTH_RETRIES.push(now); connectSSE(); }
    else location.reload();
  });
  es.addEventListener("workspace", () => {
    es.close();
    toast("当前比赛已被切换，正在重新加载…");
    setTimeout(() => location.reload(), 800);
  });
}

// ======== 单题详情（右侧抽屉）/ 人工干预 ========
let OPEN_CID = null, DRAWER_TAB = "info", DRAWER_LOG = [], DRAWER_LOG_VER = 0;
let DRAWER_SHOWN = {cid: null, tab: "", html: ""};      // 上次画出来的抽屉：定时刷新时内容没变就不动 DOM
// 打开一道题的详情；正在编辑的题解有没保存的修改、用户选择留下时返回 false
async function openChallenge(cid) {
  if (OPEN_CID && OPEN_CID !== cid && !(await leaveWriteupEdit())) return false;
  const fresh = OPEN_CID !== cid;
  if (fresh) { DRAWER_TAB = "info"; DRAWER_LOG = []; DRAWER_LOG_VER++; EXPANDED.clear(); FD = {cid, items: null}; }
  OPEN_CID = cid;
  $("drawer").classList.add("show"); $("drawer").setAttribute("aria-hidden", "false");
  if (fresh) loadFindings();             // 先拿一次：标签上显示条数
  await renderDrawer();
  return true;
}
// force：题目已经没了 / 刚删掉，不再问题解里没保存的修改
async function closeDrawer(force) {
  if (!force && OPEN_CID && !(await leaveWriteupEdit())) return;
  WU.editing = false;
  $("drawer").classList.remove("show"); $("drawer").setAttribute("aria-hidden", "true");
  OPEN_CID = null;
}
async function setDrawerTab(t) {
  if (t === DRAWER_TAB && t === "writeup" && WU.editing) return;      // 正在编辑时再点「题解」：什么都不做
  if (t !== DRAWER_TAB && !(await leaveWriteupEdit())) return;
  DRAWER_TAB = t; if ($("dBody")) $("dBody").scrollTop = 0; renderDrawer(); if (t === "log" || t === "flow" || t === "ask") loadDrawerLog();
}
// soft：定时刷新。抽屉内容跟上次一模一样就不重画（不打断选中的文字、展开的输出、焦点）
async function renderDrawer(opts = {}) {
  const cid = OPEN_CID; if (!cid) return;
  const d = await api(`/api/challenges/${cid}`);
  if (cid !== OPEN_CID) return;
  if (!d.challenge) { toast(d.error || "加载失败", "err"); return closeDrawer(true); }
  const c = d.challenge, keep = {draft: $("hintInput") ? $("hintInput").value : "", scroll: $("dBody") ? $("dBody").scrollTop : 0};
  const b = (act, label, icon, cls = "") => `<button class="btn sm ${cls}" onclick="chalAction(${c.id},'${act}')">${ic(icon)}${label}</button>`;
  const acts = [];
  if (c.status === "paused") acts.push(b("resume", "恢复", "play"));
  else if (c.status !== "solved") acts.push(b("pause", "暂停解题", "pause"));
  if (c.status === "running") acts.push(b("abort", "中止本次", "stop"));
  if (["giveup", "stuck", "solved", "paused"].includes(c.status)) acts.push(b("reset", "重置重打", "reset"));
  if (c.status !== "solved") acts.push(b("solve", "标记已解", "check"));
  acts.push(`<span class="grow"></span>`);
  if (!c.assigned) acts.push(b("delete", "删除", "trash", "danger"));
  const tabs = [["info", "概览", ""], ["flow", "过程", ""], ["ask", "提问", ""], ["attempts", "尝试", d.attempts.length],
    ["findings", "关键信息", FD.cid === cid && FD.items ? FD.items.length || "" : ""], ["files", "附件", (d.files || []).length], ["log", "日志", ""],
    ["writeup", "题解", (d.writeups || []).length || ""]];
  const assistBanner = (d.assists && d.assists.length)
    ? `<div style="margin:10px 0"><div style="display:flex;align-items:center;gap:6px;margin-bottom:6px;color:#c80">${ic("chat")}<b>待处理求助</b><span class="tag">${d.assists.length}</span></div>`
      + d.assists.map(a => assistCard(a, can("operator"))).join("") + `</div>`
    : "";
  const html = `
    <div class="d-head"><div class="d-top"><span class="d-id">#${c.id}</span>${catTag(c.category)}${stTag(c.status)}
        <button class="btn sm ghost icon d-x" onclick="closeDrawer()" title="关闭详情">${ic("x")}</button></div>
      <h2 class="nt">${esc(c.name)}</h2></div>
    <div class="d-kv">
      <div><span>分值</span><b>${c.points || "—"}</b></div><div><span>解出队伍</span><b>${c.solves >= 0 ? c.solves : "—"}</b></div>
      <div><span>难度</span><b>${esc(c.difficulty)}</b></div><div><span>优先级</span><b>${c.priority}</b></div>
      <div><span>花费</span><b>${money(c.cost_usd)}</b></div><div><span>在打</span><b>${c.assigned}</b></div></div>
    <div class="d-acts need-operator">${acts.join("")}</div>
    ${assistBanner}
    <div class="tabs">${tabs.map(([k, l, n]) => `<button class="${DRAWER_TAB === k ? "on" : ""}" data-tab="${k}" onclick="setDrawerTab('${k}')">${l}<span class="n">${n}</span></button>`).join("")}</div>
    <div class="d-body" id="dBody">${drawerBody(d)}</div>`;
  const same = DRAWER_SHOWN.cid === cid && DRAWER_SHOWN.tab === DRAWER_TAB && $("dBody");
  if (opts.soft && same && DRAWER_SHOWN.html === html) return;
  // 同一道题、同一页重画时，日志框和正在编辑的题解原样搬到新画的抽屉里：滚动位置、展开的输出、没保存的编辑都不丢
  const oldLog = same && DRAWER_TAB === "log" ? $("dLog") : null, logTop = oldLog ? oldLog.scrollTop : 0;
  const oldWu = same && DRAWER_TAB === "writeup" && WU.editing && WU.cid === cid && $("wuEdit") ? $("wuBox") : null;
  const oldFd = same && DRAWER_TAB === "findings" ? $("fdBox") : null;     // 关键信息页：列表和没提交的添加表单原样保留
  const oldFlow = same && DRAWER_TAB === "flow" ? $("flowBox") : null, askDraft = $("askInput") ? $("askInput").value : "";
  $("drawerPanel").innerHTML = html;
  DRAWER_SHOWN = {cid, tab: DRAWER_TAB, html};
  if (keep.draft && $("hintInput")) $("hintInput").value = keep.draft;
  if (oldLog) { $("dLog").replaceWith(oldLog); oldLog.scrollTop = logTop; }
  if (oldWu) $("wuBox").replaceWith(oldWu);
  if (oldFd && $("fdBox")) $("fdBox").replaceWith(oldFd);
  $("dBody").scrollTop = keep.scroll;
  if (oldFlow && $("flowBox")) $("flowBox").replaceWith(oldFlow);
  if (askDraft && $("askInput")) $("askInput").value = askDraft;
  if (DRAWER_TAB === "log") renderDrawerLog();
  if (DRAWER_TAB === "flow") renderFlow();
  if (DRAWER_TAB === "ask") renderAsk();
  if (DRAWER_TAB === "findings" && !oldFd && !opts.soft) loadFindings();
  if (DRAWER_TAB === "writeup" && !oldWu) loadWriteup();
}
function drawerBody(d) {
  const c = d.challenge;
  if (DRAWER_TAB === "attempts") {
    return d.attempts.length ? `<div class="table-wrap"><table class="tbl">
      <thead><tr><th>#</th><th>模型</th><th>Worker</th><th>结果</th><th class="num">步数</th><th class="num">Token</th><th class="num">花费</th><th class="num">耗时</th></tr></thead>
      <tbody>${d.attempts.map(a => `<tr><td class="id">#${a.id}${a.resumed_from ? `<div class="muted sm">续自 #${a.resumed_from}</div>` : ""}</td>
        <td class="modeltxt">${esc(a.model)}${a.runner ? ` <span class="tag plan nt" title="外部 agent">${esc(AGENT_NAME[a.runner] || a.runner)}</span>` : ""}</td><td class="mono sm">${esc(a.agent)}</td>
        <td>${a.ended_at ? (a.solved ? stTag("solved").replace(STLABEL.solved, "解出") : `<span class="mono sm">${esc(a.reason)}</span>`) : stTag("running")}</td>
        <td class="num">${a.steps}</td><td class="num">${ktok(a.prompt_tokens + a.completion_tokens)}</td><td class="num">${money(a.cost_usd)}</td>
        <td class="num">${dur((a.ended_at || Date.now() / 1000) - a.started_at)}</td></tr>` +
        (a.direction ? `<tr class="a-sub"><td></td><td colspan="7"><div class="a-dir"><span class="micro">分到的方向</span><span class="nt">${esc(a.direction)}</span></div></td></tr>` : "") +
        (a.digest ? `<tr><td></td><td colspan="7"><div class="digest">${esc(a.digest)}</div></td></tr>` : "")).join("")}</tbody></table></div>`
      : `<div class="empty">还没有尝试记录</div>`;
  }
  if (DRAWER_TAB === "files") {
    return (d.files || []).length ? `<p class="hint-line" style="margin:0 0 10px">自动识别的附件类型（压缩包会列出里面的文件）</p>
      <div class="table-wrap"><table class="tbl files-tbl"><tbody>${d.files.map(f => `<tr><td class="mono nt">${esc(f.path)}</td>
        <td class="num">${ktok(f.size)}B</td><td class="nt">${esc(f.type)}${f.entries && f.entries.length
          ? `<div class="entries">${f.entries.slice(0, 12).map(e => esc(e[0])).join(" · ")}${f.entries.length > 12 ? " …" : ""}</div>` : ""}</td></tr>`).join("")}
      </tbody></table></div>` : `<div class="empty">这道题没有附件</div>`;
  }
  if (DRAWER_TAB === "findings") return `<div id="fdBox">${findingsHtml(c.id)}</div>`;
  if (DRAWER_TAB === "flow") return `<div id="flowBox" class="flow"></div>`;
  if (DRAWER_TAB === "ask") return `<div class="askbox"><p class="hint-line" style="margin:0 0 10px">向一个旁观的模型提问，它根据这道题的解题记录回答。不会打断、也不会发给正在解题的 agent；想指挥 agent 请到「概览」里发提示。</p>
      <div id="askList" class="ask-list"></div>
      <div class="need-operator"><textarea id="askInput" rows="2" placeholder="例如：现在卡在哪一步？已经试过哪些方向？这个报错是什么意思？"></textarea>
        <div class="prow-actions" style="margin-top:8px"><button class="btn sm primary" id="askBtn" onclick="sendAsk(${c.id})">${ic("chat")}提问</button>
          <span class="muted sm">Ctrl / ⌘ + Enter 发送</span></div></div></div>`;
  if (DRAWER_TAB === "log") return `<div class="d-log" id="dLog"></div>`;
  if (DRAWER_TAB === "writeup") return `<div class="wu" id="wuBox"><div class="empty">加载中…</div></div>`;
  const inj = (d.injection || []).length ? `<div class="alert warn" style="margin:0 0 14px;border:0"><span class="micro">注意</span>
      <span>题目描述里有疑似针对 AI 的指令：${d.injection.map(x => `「${esc(x)}」`).join("；")}。agent 会被提醒不要照做。</span></div>` : "";
  const flag = c.flag ? `<div class="d-flag">${ic("flag")}<span class="flagtxt nt">${esc(c.flag)}</span>${copyBtn(c.flag)}
      <span class="muted sm">${esc(SOLVER_LABEL[c.solved_by] || c.solved_by || "")}</span></div>` : "";
  const hints = d.hints.length ? d.hints.map(h => `<div class="hint-item src-${esc(h.source)}"><span class="meta"><span>${HINT_SRC[h.source] || "平台官方"}</span> · ${hms(h.created_at)}</span>
      <div class="hint-body">${esc(h.content)}</div></div>`).join("") : `<div class="muted sm">还没有提示</div>`;
  return `${inj}${flag}
    ${c.remote ? `<h4>远程</h4><div class="inline"><code class="nt">${esc(c.remote)}</code>${copyBtn(c.remote)}</div>` : ""}
    <h4>描述</h4>${c.description ? `<div class="d-desc nt">${esc(c.description)}</div>` : `<div class="muted sm">（无）</div>`}
    <h4>给 agent 发提示 <span class="muted sm" style="font-weight:400">在打的 agent 下一步就会收到；没在打则下次开打时带上</span></h4>
    <div class="need-operator"><textarea id="hintInput" rows="2" placeholder="例如：注意 /admin 路由有 JWT 弱密钥；或：这是 RSA 共模攻击"></textarea>
      <div class="prow-actions" style="margin-top:8px"><button class="btn sm primary" onclick="sendHint(${c.id})">${ic("chat")}发送提示</button>
        <span class="muted sm">Ctrl / ⌘ + Enter 发送</span></div></div>
    <div style="margin-top:10px">${hints}</div>`;
}
const HINT_SRC = {human: "队友", platform: "平台官方", reviewer: "审查建议", planner: "规划建议"};

// ======== 关键信息（详情抽屉的「关键信息」页：agent 用 remember 记下的结构化记忆）========
// 显示顺序；dead_end（走不通的方向）单独放最后，标题叫「已排除的方向」
const FINDING_KINDS = ["offset", "address", "leak", "key", "credential", "endpoint", "vuln", "file", "constraint", "intermediate",
  "flag_part", "other", "dead_end"];
const FINDING_LABEL = {offset: "偏移", address: "地址", leak: "泄露", key: "密钥", credential: "凭据", endpoint: "端点", vuln: "漏洞点",
  file: "文件", constraint: "约束", intermediate: "中间结果", flag_part: "flag 片段", dead_end: "走不通", other: "其他"};
let FD = {cid: null, items: null}, FD_TIMER = 0;
async function loadFindings() {
  const cid = OPEN_CID; if (!cid) return;
  let rows;
  try { rows = await api(`/api/challenges/${cid}/findings`); } catch (e) { return; }
  if (cid !== OPEN_CID) return;
  FD = {cid, items: Array.isArray(rows) ? rows : []};
  const n = document.querySelector('#drawerPanel .tabs [data-tab="findings"] .n'); if (n) n.textContent = FD.items.length || "";
  const list = $("fdList"); if (list) list.innerHTML = findingsList();
}
// 活动流里来了这道题的 finding 事件：合并成一次请求
function scheduleFindings() { clearTimeout(FD_TIMER); FD_TIMER = setTimeout(loadFindings, 400); }
function findingsHtml(cid) {
  const opts = FINDING_KINDS.map(k => `<option value="${k}">${FINDING_LABEL[k]}</option>`).join("");
  return `<p class="hint-line" style="margin:0 0 12px">agent 确认的偏移、地址、密钥片段、漏洞点等会用 remember 记在这里；每个 agent 开打时都会带上，对话再长也不会丢</p>
    <div id="fdList">${FD.cid === cid && FD.items ? findingsList() : `<div class="empty">加载中…</div>`}</div>
    <div class="need-operator fd-add"><h4>手动添加</h4>
      <div class="fd-form"><select id="fdKind">${opts}</select>
        <input id="fdKey" placeholder="名字，如 ret 偏移" autocomplete="off">
        <input id="fdVal" placeholder="值，如 72" autocomplete="off">
        <select id="fdConf"><option value="confirmed">已确认</option><option value="likely">推测</option></select>
        <button class="btn sm primary" onclick="addFinding()">${ic("plus")}添加</button></div>
      <p class="hint-line" style="margin:6px 0 0">同一种类、同一名字只保留一条，再添加会更新它的值</p></div>`;
}
function findingsList() {
  const items = FD.items || [];
  if (!items.length) return `<div class="empty">还没有关键信息</div>`;
  const by = {};
  items.forEach(f => { const k = FINDING_LABEL[f.kind] ? f.kind : "other"; (by[k] = by[k] || []).push(f); });
  return FINDING_KINDS.filter(k => by[k]).map(k => `<div class="fd-group ${k === "dead_end" ? "dead" : ""}">
      <h4>${k === "dead_end" ? "已排除的方向" : FINDING_LABEL[k]}<span class="n">${by[k].length}</span></h4>
      ${by[k].map(f => `<div class="fd-item"><div class="fd-main"><span class="fd-key nt">${esc(f.key)}</span>
          ${f.value ? `<span class="fd-val nt">${esc(f.value)}</span>` : ""}</div>
        <div class="fd-meta">${f.confidence === "likely" ? `<span class="tag warn">推测</span>` : ""}
          <span class="nt">${esc(f.agent || "")}</span><span>${hm(f.updated_at || f.created_at || 0)}</span>
          <span class="need-operator fd-acts"><button class="btn xs ghost icon" title="修改" onclick="editFinding(${+f.id})">${ic("edit")}</button>
            <button class="btn xs ghost icon" title="删除" onclick="deleteFinding(${+f.id})">${ic("trash")}</button></span></div></div>`).join("")}
    </div>`).join("");
}
async function saveFinding(cid, body) {
  const r = await post(`/api/challenges/${cid}/findings`, body);
  if (!r || !r.ok) { toast((r && r.error) || "保存失败", "err"); return false; }
  await loadFindings();
  return true;
}
async function addFinding() {
  const cid = OPEN_CID, key = $("fdKey").value.trim(), value = $("fdVal").value.trim();
  if (!key) return toast("名字必填", "err");
  if (await saveFinding(cid, {kind: $("fdKind").value, key, value, confidence: $("fdConf").value})) {
    if ($("fdKey")) { $("fdKey").value = ""; $("fdVal").value = ""; $("fdKey").focus(); }
    toast("已记下", "ok");
  }
}
async function editFinding(id) {
  const f = (FD.items || []).find(x => x.id === id); if (!f) return;
  const value = await uiPrompt(`修改「${f.key}」的值`, {value: f.value || "", okText: "保存"}); if (value === null) return;
  if (await saveFinding(f.challenge_id, {kind: f.kind, key: f.key, value: value.trim(), confidence: f.confidence})) toast("已修改", "ok");
}
async function deleteFinding(id) {
  if (!(await uiConfirm("删除这条关键信息？之后开打的 agent 就看不到它了", {okText: "删除", danger: true}))) return;
  const r = await api(`/api/findings/${id}`, {method: "DELETE"});
  toast(r && r.ok ? "已删除" : ((r && r.error) || "删除失败"), r && r.ok ? "ok" : "err");
  loadFindings();
}

// ======== 题解（详情抽屉的「题解」页）========
const WU_LANGS = (window.I18N && window.I18N.langs) || {zh: "中文", en: "English", ja: "日本語", ko: "한국어"};  // i18n-skip
const WU_SHORT = {zh: "中", en: "EN", ja: "日", ko: "한"};  // i18n-skip
const WU_SOURCE = {auto: "解出后自动生成", manual: "手动生成", edited: "人工编辑"};
let WU = {cid: null, lang: null, data: null, editing: false, timer: null};
// 编辑框里的内容和已保存的不一样
function wuDirty() {
  const t = $("wuEdit");
  return !!(WU.editing && t && t.value !== ((WU.data && WU.data.writeup && WU.data.writeup.content) || ""));
}
// 要离开正在编辑的题解（切语言 / 切标签页 / 关抽屉 / 打开别的题）：改过内容先问；能离开就退出编辑状态
async function leaveWriteupEdit() {
  if (wuDirty() && !(await uiConfirm("放弃这份题解里还没保存的修改？", {okText: "放弃修改", danger: true}))) return false;
  WU.editing = false;
  return true;
}
async function openWriteup(cid, lang) {
  if (OPEN_CID && !(await leaveWriteupEdit())) return;
  if ((await openChallenge(cid)) === false) return;
  WU = {cid, lang, data: null, editing: false, timer: null};
  if (DRAWER_TAB === "writeup") renderDrawer(); else setDrawerTab("writeup");
}
async function loadWriteup(lang) {
  const cid = OPEN_CID; if (!cid) return;
  if (WU.cid !== cid) { clearTimeout(WU.timer); WU = {cid, lang: null, data: null, editing: false, timer: null}; }
  if (WU.editing && !$("wuEdit")) WU.editing = false;     // 编辑框已经不在了（被别的操作重画掉）：不能一直卡在「加载中」
  if (lang && lang !== WU.lang) {
    if (!(await leaveWriteupEdit())) return;
    WU.lang = lang;
  }
  const want = WU.lang || UI_LANG;
  const d = await api(`/api/challenges/${cid}/writeup?lang=${encodeURIComponent(WU_LANGS[want] ? want : "zh")}`);
  if (cid !== OPEN_CID || DRAWER_TAB !== "writeup" || !d || !d.ok) return;
  if (!WU.lang) {      // 第一次打开：优先界面语言；这种语言还没有、别的语言有，就先显示有的那份
    const have = Object.keys(d.meta || {}).filter(l => (d.meta[l].size || 0) > 0 || d.meta[l].status === "generating");
    const pick = have.includes(d.lang) || !have.length ? d.lang : have[0];
    WU.lang = pick;
    if (pick !== d.lang) return loadWriteup();
  }
  if (d.lang !== WU.lang) return;          // 用户在请求途中又切了语言：等那次的结果
  WU.data = d;
  if (!WU.editing) renderWriteup();
  clearTimeout(WU.timer);
  if (Object.values(d.meta || {}).some(m => m.status === "generating")) {
    WU.timer = setTimeout(() => { if (OPEN_CID === cid && DRAWER_TAB === "writeup" && !WU.editing) loadWriteup(); }, 3000);
  }
}
function renderWriteup() {
  const box = $("wuBox"); if (!box || !WU.data) return;
  const d = WU.data, w = d.writeup, meta = d.meta || {}, lang = WU.lang;
  const content = (w && w.content) || "", generating = !!(w && w.status === "generating");
  const ready = Object.keys(meta).filter(l => (meta[l].size || 0) > 0).length;
  const n = document.querySelector('#drawerPanel .tabs [data-tab="writeup"] .n'); if (n) n.textContent = ready || "";
  const langs = Object.entries(WU_LANGS).map(([l, name]) => {
    const m = meta[l], dot = m && m.status === "generating" ? `<i class="wu-dot busy"></i>` : m && m.size ? `<i class="wu-dot"></i>` : "";
    return `<button class="${l === lang ? "on" : ""}" onclick="loadWriteup('${l}')">${esc(name)}${dot}</button>`;
  }).join("");
  const acts = [];
  if (content && !WU.editing && !generating) {
    acts.push(`<button class="btn sm" title="复制 Markdown" onclick="copyText(WU.data.writeup.content)">${ic("copy")}复制</button>`);
    acts.push(`<a class="btn sm" title="下载 .md 文件" href="/api/challenges/${WU.cid}/writeup.md?lang=${lang}">${ic("download")}下载</a>`);
    acts.push(`<button class="btn sm need-operator" onclick="editWriteup()">${ic("edit")}编辑</button>`);
  }
  if (!generating && !WU.editing && d.can_generate) {
    acts.push(`<button class="btn sm need-operator ${content ? "" : "primary"}" onclick="genWriteup()">${ic(content ? "reset" : "doc")}${content ? "重新生成" : "生成题解"}</button>`);
  }
  let body;
  if (WU.editing) {
    body = `<textarea id="wuEdit" class="mono wu-edit" spellcheck="false">${esc(content)}</textarea>
      <div class="prow-actions"><button class="btn sm primary" onclick="saveWriteup()">${ic("check")}保存</button>
        <button class="btn sm" onclick="cancelWriteupEdit()">取消</button><span class="muted sm">Markdown 格式</span></div>`;
  } else if (generating) {
    body = `<div class="wu-state"><span class="spin"></span><span>正在生成题解，通常需要半分钟到一分钟</span></div>` +
      (content ? `<div class="md nt wu-old">${safeMd(content)}</div>` : "");
  } else if (content) {
    body = `<div class="md nt">${safeMd(content)}</div>`;
  } else {
    body = `<div class="empty">${d.can_generate ? "还没有这种语言的题解，点「生成题解」按解题记录整理一份" : esc(d.reason || "")}</div>`;
  }
  const err = w && w.status === "failed"
    ? `<div class="alert bad wu-err"><span>生成失败：</span><span class="nt">${esc(["interrupted", "cancelled"].includes(w.error) ? T("服务停止或重启，生成被中断") : w.error || "")}</span></div>` : "";
  const info = content && !WU.editing ? `<div class="wu-meta"><span>${WU_SOURCE[w.source] || ""}</span>${w.model && w.source !== "edited" ? ` · <span class="nt">${esc(w.model)}</span>` : ""}
      · <span class="nt">${fmtTime(w.updated_at)}</span>${w.cost_usd ? ` · <span class="nt">${money(w.cost_usd)}</span>` : ""}</div>` : "";
  box.innerHTML = `<div class="wu-bar"><div class="seg wu-langs nt">${langs}</div><span class="grow"></span>${acts.join("")}</div>${err}${info}${body}`;
}
// 渲染出错（比如浏览器栈不够）也要把工具栏画出来，正文退回成原样的纯文本，题解还能编辑 / 重新生成
function safeMd(content) {
  try { return mdToHtml(content); } catch (e) { return `<pre class="wu-raw">${esc(content)}</pre>`; }
}
async function genWriteup() {
  const cid = WU.cid, lang = WU.lang, w = WU.data && WU.data.writeup;
  // 人工改过的题解：重新生成会直接覆盖，没有备份，先确认
  if (w && w.content && w.source === "edited"
      && !(await uiConfirm("重新生成会覆盖人工修改过的题解，确定？", {okText: "重新生成", danger: true}))) return;
  const r = await post(`/api/challenges/${cid}/writeup`, {lang});
  if (!r.ok) return toast(r.error || "生成失败", "err");
  toast("开始生成题解", "ok");
  loadWriteup();
}
function editWriteup() {
  WU.editing = true; renderWriteup();
  const t = $("wuEdit"); if (t) { t.focus(); t.setSelectionRange(0, 0); }
}
function cancelWriteupEdit() { WU.editing = false; renderWriteup(); }
async function saveWriteup() {
  const r = await post(`/api/challenges/${WU.cid}/writeup/save`, {lang: WU.lang, content: $("wuEdit").value});
  if (!r.ok) return toast(r.error || "保存失败", "err");
  toast("题解已保存", "ok");
  WU.editing = false; loadWriteup();
}
async function loadDrawerLog() {
  const cid = OPEN_CID; if (!cid) return;
  const rows = await api(`/api/events/recent?limit=400&challenge_id=${cid}`);
  if (cid !== OPEN_CID || !Array.isArray(rows)) return;
  DRAWER_LOG = rows; DRAWER_LOG_VER++; renderDrawerLog(); renderFlow(); renderAsk();
}
// 这道题的全部事件（打开时拉的历史 + 之后实时来的）
function drawerEvents() {
  const seen = new Set(DRAWER_LOG.map(e => e.id));
  return DRAWER_LOG.concat(EVENTS.filter(e => e.challenge_id === OPEN_CID && !seen.has(e.id)));
}
// ---- 「过程」页：把日志按"一步"排成时间线（想法 → 命令 → 输出），比一行行的日志好读 ----
const FLOW_MARK = {flag: "ok", submit: "sig", help: "warn", finding: "info", direction: "plan", review: "plan", digest: "", note: "",
  approval: "bad", injection: "warn"};
function flowSteps(rows) {
  // 每个 worker 各自成步：think 开一步，tool_call 填进去（已有命令就另起一步），tool_result 收尾；其它类型是独立的"节点"
  const out = [], open = {};
  for (const e of rows) {
    if (e.type === "ask" || e.type === "answer") continue;
    const k = e.agent || "";
    if (e.type === "think") { open[k] = {kind: "step", agent: k, at: e.created_at, id: e.id, think: e.content || "", cmd: null, out: null}; out.push(open[k]); }
    else if (e.type === "tool_call") {
      if (!open[k] || open[k].cmd !== null) { open[k] = {kind: "step", agent: k, at: e.created_at, id: e.id, think: "", cmd: null, out: null}; out.push(open[k]); }
      open[k].cmd = evText(e); open[k].cid = e.id;
    } else if (e.type === "tool_result" && open[k] && open[k].cmd !== null && open[k].out === null) { open[k].out = e.content || ""; open[k].oid = e.id; open[k].end = e.created_at; }
    else { out.push({kind: "mark", agent: k, at: e.created_at, id: e.id, type: e.type, text: e.content || ""}); if (e.type === "digest") delete open[k]; }
  }
  return out;
}
function flowLive() {
  const ws = WORKERS.filter(w => w.state === "working" && w.challenge_id === OPEN_CID);
  if (!ws.length) return "";
  return `<div class="flow-live">` + ws.map(w => {
    const pct = w.max_steps ? Math.min(100, Math.round(100 * (w.steps || 0) / w.max_steps)) : 0;
    return `<div class="fl-w"><div class="fl-top"><span class="live-dot"></span><b class="mono">${esc(w.name)}</b>
        <span class="modeltxt">${esc(w.model || "")}</span>${w.runner ? `<span class="tag plan nt">${esc(AGENT_NAME[w.runner] || w.runner)}</span>` : ""}
        <span class="grow"></span><span class="mono sm">${w.steps || 0}${w.max_steps && !w.runner ? " / " + w.max_steps : ""} <span>步</span> · ${dur(w.elapsed)} · ${money(w.cost)}</span></div>
      ${w.max_steps && !w.runner ? `<div class="fl-bar"><i style="width:${pct}%"></i></div>` : ""}
      ${w.direction ? `<div class="sm"><span class="micro">分到的方向</span> <span class="nt">${esc(w.direction)}</span></div>` : ""}
      ${w.action ? `<div class="fl-now"><span class="micro">正在执行</span> <code class="nt">${esc(firstLine(w.action)).slice(0, 200)}</code></div>` : ""}</div>`;
  }).join("") + `</div>`;
}
function flowCard(s, n) {
  if (s.kind === "mark") {
    return `<div class="fs mark ${FLOW_MARK[s.type] || ""}" data-id="${s.id}"><div class="fs-rail"><i></i></div><div class="fs-main">
      <div class="fs-head"><span class="tag nt ${TYPE_CLS[s.type] || ""}">${TYPE_LABEL[s.type] || esc(s.type)}</span><span class="mono sm muted">${esc(s.agent)} · ${hms(s.at)}</span></div>
      <div class="fs-text nt">${esc(s.text)}</div></div></div>`;
  }
  const long = (s.out || "").split("\n").length > 8 || (s.out || "").length > 700, openOut = EXPANDED.has(s.oid);
  const took = s.end && s.end - s.at >= 1 ? ` · ${dur(s.end - s.at)}` : "";
  return `<div class="fs step${s.out === null && s.cmd !== null ? " running" : ""}" data-id="${s.id}"><div class="fs-rail"><b>${n}</b></div><div class="fs-main">
    <div class="fs-head"><span class="mono sm muted">${esc(s.agent)} · ${hms(s.at)}${took}</span>${s.out === null && s.cmd !== null ? `<span class="tag warn"><span>执行中</span></span>` : ""}</div>
    ${s.think ? `<div class="fs-think nt">${esc(s.think)}</div>` : ""}
    ${s.cmd !== null ? `<pre class="fs-cmd nt">${esc(s.cmd)}</pre>` : ""}
    ${s.out !== null ? `<div class="fs-outwrap"><pre class="fs-out nt${long && !openOut ? " clip" : ""}">${esc(s.out) || `<span class="muted">（无输出）</span>`}</pre>${long ? `<span class="more" onclick="toggleFlowOut(this, ${s.oid})">${openOut ? "收起" : "展开"}</span>` : ""}</div>` : ""}
  </div></div>`;
}
function toggleFlowOut(el, id) {
  const clipped = el.previousElementSibling.classList.toggle("clip");
  el.textContent = T(clipped ? "展开" : "收起");
  if (clipped) EXPANDED.delete(id); else EXPANDED.add(id);
}
function renderFlow() {
  const box = $("flowBox"); if (!box || DRAWER_TAB !== "flow") return;
  const steps = flowSteps(drawerEvents()).slice(-300);
  const body = $("dBody"), atBottom = body ? body.scrollHeight - body.scrollTop - body.clientHeight < 80 : true;
  let n = 0;
  const html = flowLive() + (steps.length ? `<div class="flow-list">${steps.map(s => flowCard(s, s.kind === "step" ? ++n : 0)).join("")}</div>`
    : `<div class="empty">这道题还没有解题记录</div>`);
  if (box.dataset.html === html) return;
  box.innerHTML = html; box.dataset.html = html;
  if (body && (atBottom || !box.dataset.init)) { body.scrollTop = body.scrollHeight; box.dataset.init = "1"; }
}
// ---- 「提问」页：旁路提问 ----
function renderAsk() {
  const box = $("askList"); if (!box || DRAWER_TAB !== "ask") return;
  const rows = drawerEvents().filter(e => e.type === "ask" || e.type === "answer");
  const waiting = rows.length && rows[rows.length - 1].type === "ask";
  const html = (rows.length ? rows.map(e => `<div class="ask-item ${e.type === "ask" ? "q" : "a"}"><span class="meta"><span>${e.type === "ask" ? "提问" : "回答"}</span> · ${hms(e.created_at)}</span>
      <div class="hint-body nt">${esc(e.content)}</div></div>`).join("") : `<div class="muted sm" style="margin-bottom:10px">还没有提问</div>`)
    + (waiting ? `<div class="ask-item a wait"><span class="live-dot"></span> <span>正在回答…</span></div>` : "");
  if (box.dataset.html === html) return;
  box.innerHTML = html; box.dataset.html = html;
  box.scrollTop = box.scrollHeight;
}
async function sendAsk(cid) {
  const q = $("askInput").value.trim(); if (!q) return toast("问题为空", "err");
  $("askBtn").disabled = true;
  const r = await post(`/api/challenges/${cid}/ask`, {question: q, lang: UI_LANG});
  if ($("askBtn")) $("askBtn").disabled = false;
  if (!r.ok) return toast(r.error || "提问失败", "err");
  $("askInput").value = ""; renderAsk();
}
// 日志框：同一份数据只往后追加新来的几条（不重画整个框：展开的输出、选中的文字、滚动位置都不受影响）
function renderDrawerLog() {
  const box = $("dLog"); if (!box) return;
  const seen = new Set(DRAWER_LOG.map(e => e.id));
  const rows = DRAWER_LOG.concat(EVENTS.filter(e => e.challenge_id === OPEN_CID && !seen.has(e.id))).slice(-600);
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
  const key = `${OPEN_CID}:${DRAWER_LOG_VER}`, last = +box.dataset.last || 0;
  const maxId = rows.reduce((m, e) => Math.max(m, +e.id || 0), 0);
  if (box.dataset.key === key && last && box.querySelector(".ev")) {
    const fresh = rows.filter(e => e.id > last);
    if (fresh.length) {
      box.insertAdjacentHTML("beforeend", fresh.map(e => evRow(e, false)).join(""));
      const evs = box.querySelectorAll(".ev");
      for (let i = 0; i < evs.length - 600; i++) evs[i].remove();
    }
    box.dataset.last = String(Math.max(last, maxId));
  } else {
    box.innerHTML = rows.length ? rows.map(e => evRow(e, false)).join("") : `<div class="empty">这道题还没有活动记录</div>`;
    box.dataset.key = key; box.dataset.last = String(maxId);
  }
  if (atBottom || !box.dataset.init) { box.scrollTop = box.scrollHeight; box.dataset.init = "1"; }
}
async function sendHint(cid) {
  const content = $("hintInput").value.trim(); if (!content) return toast("提示内容为空", "err");
  const r = await post(`/api/challenges/${cid}/hint`, {content});
  if (r.ok) {
    toast(r.delivered_live ? "提示已发送，在打的 agent 下一步就会收到" : "提示已保存，下次开打时带上", "ok");
    $("hintInput").value = ""; renderDrawer();
  } else toast(r.error || "发送失败", "err");
}
async function chalAction(cid, act) {
  let body = {};
  if (act === "solve") { const f = await uiPrompt("填写 flag（可留空）", {okText: "标记已解"}); if (f === null) return; body = {flag: f}; }
  if (act === "reset" && !(await uiConfirm("重置后题目回到待打状态并清空 flag，确定？", {okText: "重置", danger: true}))) return;
  if (act === "delete" && !(await uiConfirm("删除这道题（尝试记录会保留），确定？", {okText: "删除", danger: true}))) return;
  const r = await post(`/api/challenges/${cid}/${act}`, body);
  toast(r.ok ? "已执行" : (r.error || "操作失败"), r.ok ? "ok" : "err");
  if (act === "delete" && r.ok) closeDrawer(true); else renderDrawer();
  loadChallenges(); loadStats();
}

// ======== 共享线索 ========
const KIND_LABEL = {cred: "凭据", endpoint: "服务地址", technique: "技巧", artifact: "产物", flag: "flag", note: "备注"};
let FACTS = [];
async function loadFacts() {
  const scopeSel = $("factScope"), keep = scopeSel.value, newSel = $("factNewScope"), keepNew = newSel.value;
  const chOpts = ALL_CHALLENGES.map(c => `<option value="${c.id}">#${c.id} ${esc(c.name)}</option>`).join("");
  scopeSel.innerHTML = `<option value="">全部范围</option><option value="global">只看全局</option>` + chOpts;
  scopeSel.value = keep;
  newSel.innerHTML = `<option value="">全局（所有题可见）</option>` + chOpts;
  newSel.value = keepNew;
  const q = new URLSearchParams({query: $("factQuery").value.trim(), scope: scopeSel.value, kind: $("factKind").value});
  const rows = await api("/api/facts?" + q);
  if (!Array.isArray(rows)) return;
  FACTS = rows;
  $("factCount").textContent = `${rows.length} 条`;
  const op = can("operator");
  $("factRows").innerHTML = rows.length ? rows.map(f => `<tr>
      <td><span class="pin ${f.pinned ? "on" : ""}" title="置顶" ${op ? `onclick="togglePin(${f.id}, ${!f.pinned})"` : ""}>${ic("pin")}</span></td>
      <td>${f.challenge_id ? `<a class="link nt" onclick="openChallenge(${f.challenge_id})">#${f.challenge_id} ${esc((CHMAP[f.challenge_id] || {}).name || "")}</a>` : `<span class="tag">全局</span>`}</td>
      <td><span class="tag">${esc(KIND_LABEL[f.kind] || f.kind)}</span></td><td class="nt" style="white-space:pre-wrap;word-break:break-word">${esc(f.content)}</td>
      <td class="muted sm nt">${esc(f.source)}</td><td class="muted sm" style="white-space:nowrap;font-variant-numeric:tabular-nums">${fmtTime(f.created_at)}</td>
      <td class="need-operator" style="white-space:nowrap"><button class="btn xs ghost icon" title="编辑" onclick="editFact(${f.id})">${ic("edit")}</button>
        <button class="btn xs ghost icon" title="删除" onclick="deleteFact(${f.id})">${ic("trash")}</button></td></tr>`).join("")
    : `<tr><td colspan="7" class="empty-row">还没有线索。agent 解题时用 record_fact 记下的发现会出现在这里。</td></tr>`;
}
async function addFact() {
  const content = $("factContent").value.trim(); if (!content) return toast("内容为空", "err");
  const r = await post("/api/facts", {content, kind: $("factNewKind").value, challenge_id: $("factNewScope").value || null,
    pinned: $("factNewPin").checked});
  if (r.ok) { $("factContent").value = ""; toast("已添加", "ok"); loadFacts(); } else toast(r.error || "失败", "err");
}
async function editFact(id) {
  const f = FACTS.find(x => x.id === id); if (!f) return;
  const content = await uiPrompt("修改线索内容", {value: f.content, okText: "保存"}); if (content === null) return;
  const r = await post(`/api/facts/${id}`, {content}); toast(r.ok ? "已修改" : (r.error || "失败"), r.ok ? "ok" : "err"); loadFacts();
}
async function togglePin(id, pinned) { await post(`/api/facts/${id}`, {pinned}); loadFacts(); }
async function deleteFact(id) {
  if (!(await uiConfirm("删除这条线索？", {okText: "删除", danger: true}))) return;
  const r = await post(`/api/facts/${id}/delete`); toast(r.ok ? "已删除" : (r.error || "失败"), r.ok ? "ok" : "err"); loadFacts();
}

// ======== 人工协助台 ========
const ASSIST_KIND = {info: "信息 / 思路", cookie: "Cookie / 登录态", file: "资源文件", other: "其它"};

async function loadAssists() {
  const status = $("assistStatus").value || "open";
  const r = await api("/api/assists?status=" + status);
  if (!r || !r.ok) return;
  const items = r.items || [];
  $("assistCount").textContent = `${items.length} 条`;
  if (!items.length) {
    const emptyMsg = status === "open"
      ? "没有待处理的求助。agent 卡住、需要人工给 Cookie / 资源 / 关键信息时会出现在这里。"
      : "还没有任何协助请求。";
    $("assistList").innerHTML = `<div class="muted" style="padding:16px 2px">${esc(emptyMsg)}</div>`;
    return;
  }
  const op = can("operator");
  $("assistList").innerHTML = items.map(a => assistCard(a, op)).join("");
}

function assistCard(a, op) {
  const open = a.status === "open";
  const kindLabel = ASSIST_KIND[a.kind] || a.kind;
  const chal = a.challenge
    ? `<a class="link nt" onclick="openChallenge(${a.challenge_id})">#${a.challenge_id} ${esc(a.challenge)}</a>`
    : `#${a.challenge_id}`;
  const badges = `<span class="tag">${esc(kindLabel)}</span>`
    + (open && a.waiting ? ` <span class="tag" style="color:#c80">等待中</span>` : "")
    + (a.status === "answered" ? ` <span class="tag">已回填</span>` : "")
    + (a.status === "dismissed" ? ` <span class="tag muted">已忽略</span>` : "");
  const head = `<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px">${badges}
      <span class="muted sm nt">${chal} · ${esc(a.category || "")} · ${esc(a.agent || "")}</span>
      <span style="flex:1"></span><span class="muted sm nt">${fmtTime(a.created_at)}</span></div>`;
  const need = `<div class="nt" style="white-space:pre-wrap;word-break:break-word;margin-bottom:8px">${esc(a.need || "")}</div>`;
  let body;
  if (!open) {
    const files = (a.answer_files || "").split("\n").filter(Boolean)
      .map(f => `<span class="tag nt">${esc(f)}</span>`).join(" ");
    body = (a.answer ? `<div class="nt" style="white-space:pre-wrap;word-break:break-word">${esc(a.answer)}</div>` : "")
      + (files ? `<div style="margin-top:6px">${files}</div>` : "")
      + (a.answered_by ? `<div class="muted sm nt" style="margin-top:6px">${esc(a.answered_by)}</div>` : "");
  } else if (op) {
    body = `<textarea id="ans_${a.id}" rows="2" placeholder="回填文本：Cookie、登录态、关键信息、提示……"></textarea>
      <div style="display:flex;align-items:center;gap:8px;margin-top:6px"><input type="file" id="file_${a.id}" multiple>
        <span style="flex:1"></span>
        <button class="btn xs ghost" onclick="dismissAssist(${a.id})">忽略</button>
        <button class="btn xs primary" onclick="respondAssist(${a.id})">回填并发送</button></div>`;
  } else {
    body = `<div class="muted sm">需要操作员权限才能回填</div>`;
  }
  return `<div class="panel" style="margin-bottom:10px">${head}${need}${body}</div>`;
}

async function respondAssist(id) {
  const ta = $("ans_" + id), fi = $("file_" + id);
  const answer = (ta ? ta.value : "").trim();
  const files = fi ? [...(fi.files || [])] : [];
  if (!answer && !files.length) return toast("回填文本和文件至少要有一个", "err");
  const fd = new FormData();
  fd.append("answer", answer);
  for (const f of files) fd.append("files", f);
  let r;
  try { r = await (await fetch(`/api/assists/${id}/respond`, authed({method: "POST", body: fd}))).json(); }
  catch (e) { return toast("失败", "err"); }
  if (r.ok) {
    toast(r.reopened ? "已回填，并重开了该题" : "已回填，已发给 agent", "ok");
    loadAssists(); loadStats();
    if (OPEN_CID) renderDrawer();              // 从题目详情回填的：横幅里这条随即消失
  } else toast(r.error || "失败", "err");
}

async function dismissAssist(id) {
  if (!(await uiConfirm("忽略这条求助？agent 不会收到这次回填。", {okText: "忽略", danger: true}))) return;
  const r = await post(`/api/assists/${id}/dismiss`);
  if (r.ok) {
    toast("已忽略", "ok"); loadAssists(); loadStats();
    if (OPEN_CID) renderDrawer();
  } else toast(r.error || "失败", "err");
}

// ======== 工具库 ========
const TB = {data: null, state: "all", cat: "all", open: {}, timer: 0};
const TB_CATS = {general: "通用", web: "Web", crypto: "密码学", pwn: "Pwn", reverse: "逆向", forensics: "取证 / 隐写"};
const tbSize = (n) => n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : n >= 1024 ? Math.round(n / 1024) + " KB" : n + " B";
const tbActive = (t) => t.job && (t.job.status === "queued" || t.job.status === "running");
async function loadTools() {
  const d = await api("/api/toolbox");
  if (!d || !Array.isArray(d.tools)) return;
  TB.data = d;
  renderTools();
  clearTimeout(TB.timer);
  if (d.busy && CUR_VIEW === "tools") TB.timer = setTimeout(loadTools, 2000);     // 有安装在跑：轮询进度
}
function tbSeg(id, items, cur, fn) {
  $(id).innerHTML = items.map(([k, label, n]) => `<button class="${k === cur ? "on" : ""}" onclick="${fn}('${k}')">` +
    `<span>${esc(label)}</span>${n === undefined ? "" : ` <span class="n">${n}</span>`}</button>`).join("");
}
function setToolState(s) { TB.state = s; renderTools(); }
function setToolCat(c) { TB.cat = c; renderTools(); }
function toggleToolLog(id) { TB.open[id] = !TB.open[id]; renderTools(); }
function renderTools() {
  const d = TB.data; if (!d) return;
  const inImage = d.scope.startsWith("image:");
  $("tbScope").innerHTML = inImage ? `<span>检测的是命令沙箱镜像</span> <b class="mono">${esc(d.scope.slice(6))}</b>`
    : `<span>检测的是 HawFlag 所在的这台机器（或容器）</span>`;
  const note = $("tbNote");
  const msg = d.error ? "检测失败，下面的状态可能不准；点「重新检测」再试一次。"
    : inImage ? "已开启 Docker 命令沙箱：命令在沙箱镜像里执行，工具要装进镜像（重新构建镜像）；自定义工具包会自动只读挂进沙箱。"
    : !(d.managers.apt || d.managers.brew) ? "这台机器上没有可用的 apt / Homebrew（或不是 root）：只能自动安装 pip 能装的工具，其它的请手动安装后点「重新检测」。" : "";
  note.style.display = msg ? "" : "none"; note.textContent = msg;
  const n = d.tools.filter(t => t.installed).length;
  $("navTools").textContent = `${n}/${d.tools.length}`;
  tbSeg("tbState", [["all", "全部", d.tools.length], ["yes", "已安装", n], ["no", "未安装", d.tools.length - n]], TB.state, "setToolState");
  tbSeg("tbCat", [["all", "全部分类"]].concat(Object.keys(TB_CATS).map(k => [k, TB_CATS[k]])), TB.cat, "setToolCat");
  $("tbRestore").checked = !!d.auto_restore;
  const missingBasic = d.tools.filter(t => t.basic && !t.installed && t.installable && !tbActive(t));
  $("tbBasicBtn").style.display = missingBasic.length ? "" : "none";
  // 「一键全部安装」：还有能自动装的就显示；缺的全是基础工具时只留上面那个按钮，免得两个按钮做同一件事
  const missingAll = d.tools.filter(t => !t.installed && t.installable && !tbActive(t));
  $("tbAllBtn").style.display = missingAll.length > missingBasic.length ? "" : "none";
  const rows = d.tools.filter(t => (TB.cat === "all" || t.cat === TB.cat) &&
    (TB.state === "all" || (TB.state === "yes") === t.installed));
  $("tbRows").innerHTML = rows.map(t => {
    const j = t.job, act = tbActive(t);
    const st = act ? (j.status === "running" ? `<span class="tag warn">安装中</span>` : `<span class="tag">排队中</span>`)
      : t.installed ? `<span class="tag ok">已安装</span>`
      : j && j.status === "failed" ? `<span class="tag bad" title="${esc(j.error || "")}">安装失败</span>`
      : `<span class="tag">未安装</span>`;
    const logBtn = j && j.log ? `<button class="btn xs ghost" onclick="toggleToolLog('${t.id}')">日志</button>` : "";
    const btn = act || t.installed ? "" : t.installable
      ? `<button class="btn xs need-admin" title="${esc(t.how)}" onclick="installTools(['${t.id}'])">${j && j.status === "failed" ? "重试" : "安装"}</button>`
      : !inImage ? `<span class="muted sm">需手动安装</span>` : "";
    const manual = !t.installed && !t.installable && t.manual && !inImage ? `<div class="muted sm">${esc(t.manual)}</div>` : "";
    const log = TB.open[t.id] && j && j.log ? `<tr class="tb-log"><td colspan="5"><pre class="mono">${esc(j.log)}</pre></td></tr>` : "";
    return `<tr><td><b class="mono">${esc(t.name)}</b>${t.basic ? ` <span class="tag sig" title="默认镜像自带">基础</span>` : ""}</td>
      <td><span>${esc(TB_CATS[t.cat] || t.cat)}</span></td>
      <td><span>${esc(t.desc)}</span>${t.size ? ` <span class="muted sm mono">${esc(t.size)}</span>` : ""}${manual}</td>
      <td>${st}</td><td class="tb-act">${logBtn}${btn}</td></tr>${log}`;
  }).join("") || `<tr><td colspan="5" class="empty-row">没有符合条件的工具</td></tr>`;
  $("tbCustom").innerHTML = d.custom.map(c => `<tr><td><b class="mono">${esc(c.name)}</b></td>
      <td>${esc(c.desc || "—")}</td><td class="mono sm">${esc(c.usage || "—")}</td>
      <td class="mono sm" title="${esc((c.top || []).join("  "))}">${esc(inImage ? "/opt/hawflag-tools/" + c.id : c.path)}</td>
      <td class="num mono sm">${tbSize(c.size || 0)}</td>
      <td class="tb-act"><span class="need-admin"><button class="btn xs ghost" onclick="editTool('${c.id}')">改说明</button><button class="btn xs ghost danger" onclick="deleteTool('${c.id}')">删除</button></span></td></tr>`).join("")
    || `<tr><td colspan="6" class="empty-row">还没有自定义工具</td></tr>`;
}
async function refreshTools() {
  $("tbRows").innerHTML = `<tr><td colspan="5" class="empty-row">正在检测…</td></tr>`;
  await post("/api/toolbox/refresh"); await loadTools(); toast("已重新检测", "ok");
}
async function installTools(ids) {
  const r = await post("/api/toolbox/install", {ids});
  if (!r.ok) return toast(r.error || "安装失败", "err");
  toast("已开始安装，可以先去做别的", "ok"); loadTools();
}
async function installBasicTools() {
  const ids = TB.data.tools.filter(t => t.basic && !t.installed && t.installable && !tbActive(t)).map(t => t.id);
  if (ids.length && await uiConfirm("安装所有缺少的基础工具？可能需要几分钟。", {okText: "安装"})) installTools(ids);
}
async function installAllTools() {
  const ids = TB.data.tools.filter(t => !t.installed && t.installable && !tbActive(t)).map(t => t.id);
  if (ids.length && await uiConfirm("安装所有还没装的工具？数量多、体积大，可能需要十几分钟以上，会占用几个 GB 磁盘；安装期间可以照常使用。", {okText: "全部安装"})) installTools(ids);
}
async function setToolRestore() { await post("/api/toolbox/settings", {auto_restore: $("tbRestore").checked}); toast("已保存", "ok"); }
async function uploadTool() {
  const name = $("tbName").value.trim(), f = $("tbFile").files[0];
  if (!name) return toast("名称必填", "err");
  if (!f) return toast("请选择要上传的文件", "err");
  const fd = new FormData();
  fd.append("name", name); fd.append("desc", $("tbDesc").value); fd.append("usage", $("tbUsage").value); fd.append("file", f);
  $("tbUpBtn").disabled = true;
  let r;
  try { r = await (await fetch("/api/toolbox/custom", authed({method: "POST", body: fd}))).json(); }
  catch (e) { r = {ok: false, error: "上传失败"}; }
  $("tbUpBtn").disabled = false;
  if (!r.ok) return toast(r.error || "上传失败", "err");
  toast("已上传，下次开打 agent 就能用", "ok");
  $("tbName").value = $("tbDesc").value = $("tbUsage").value = ""; $("tbFile").value = "";
  loadTools();
}
async function editTool(id) {
  const c = TB.data.custom.find(x => x.id === id); if (!c) return;
  const desc = await uiDialog({message: "说明（会告诉 agent）", input: true, value: c.desc || ""});
  if (desc === null || desc === false || desc === undefined) return;
  const usage = await uiDialog({message: "用法（可选）", input: true, value: c.usage || ""});
  if (usage === null || usage === false || usage === undefined) return;
  const r = await post(`/api/toolbox/custom/${id}`, {desc, usage});
  toast(r.ok ? "已保存" : (r.error || "保存失败"), r.ok ? "ok" : "err"); loadTools();
}
async function deleteTool(id) {
  if (!(await uiConfirm("删除这个自定义工具？文件会一起删掉。", {okText: "删除", danger: true}))) return;
  const r = await api(`/api/toolbox/custom/${id}`, {method: "DELETE"});
  toast(r.ok ? "已删除" : (r.error || "删除失败"), r.ok ? "ok" : "err"); loadTools();
}

// ======== 题型指南 ========
let SKILL_CUR = "web";
async function loadSkills() {
  const list = await api("/api/skills");
  if (!Array.isArray(list)) return;
  if (!list.some(s => s.category === SKILL_CUR)) SKILL_CUR = list[0] ? list[0].category : "web";
  $("skillTabs").innerHTML = list.map(s => `<a class="${s.category === SKILL_CUR ? "on" : ""}" onclick="openSkill('${esc(s.category)}')">
      <span>${esc(s.category)}</span>${s.source === "override" ? `<span class="tag sig">已改</span>` : ""}</a>`).join("");
  openSkill(SKILL_CUR, true);
}
async function openSkill(cat, skipTabs) {
  SKILL_CUR = cat;
  const d = await api(`/api/skills/${cat}`);
  $("skillText").value = d.content || "";
  $("skillName").textContent = cat;
  $("skillSrc").textContent = d.source === "override" ? "当前是改过的版本（「恢复内置」可还原）" : "当前是内置版本";
  if (!skipTabs) loadSkills();
}
async function saveSkill() {
  const r = await post(`/api/skills/${SKILL_CUR}`, {content: $("skillText").value});
  toast(r.ok ? "已保存，下次开打生效" : (r.error || "保存失败"), r.ok ? "ok" : "err"); loadSkills();
}
async function resetSkill() {
  if (!(await uiConfirm("恢复内置版本，丢弃修改？", {okText: "恢复内置", danger: true}))) return;
  const r = await post(`/api/skills/${SKILL_CUR}/reset`); toast(r.ok ? "已恢复内置" : "失败", r.ok ? "ok" : "err"); loadSkills();
}

// ======== 团队（账号 / 操作记录）========
const ROLE_LABEL = {viewer: "只读", operator: "可操作", admin: "管理员"};
async function loadTeam() {
  const me = await api("/api/auth/me");
  $("acctFirst").style.display = me.accounts_enabled ? "none" : "";
  $("acctList").style.display = me.accounts_enabled ? "" : "none";
  $("acctMode").textContent = me.accounts_enabled ? "已启用登录" : "单人模式（未启用登录）";
  if (me.accounts_enabled) {
    const users = await api("/api/users");
    $("userRows").innerHTML = (users || []).map(u => `<tr><td class="mono nt">${esc(u.username)}</td>
      <td><select style="width:auto" onchange="setRole(${u.id}, this.value)">${Object.entries(ROLE_LABEL).map(([k, v]) =>
        `<option value="${k}" ${k === u.role ? "selected" : ""}>${v} ${k}</option>`).join("")}</select></td>
      <td>${u.disabled ? stTag("giveup").replace(STLABEL.giveup, "已停用") : stTag("solved").replace(STLABEL.solved, "正常")}</td>
      <td class="muted sm">${fmtTime(u.created_at)}</td>
      <td style="white-space:nowrap"><button class="btn xs" onclick="toggleUser(${u.id}, ${!u.disabled})">${u.disabled ? "启用" : "停用"}</button>
        <button class="btn xs" onclick="resetPassword(${u.id})">重置密码</button>
        <button class="btn xs danger" onclick="deleteUser(${u.id})">删除</button></td></tr>`).join("");
  }
  loadAudit();
}
async function enableAccounts() {
  const username = $("firstUser").value.trim(), password = $("firstPass").value;
  const r = await post("/api/users", {username, password, role: "admin"});
  if (r.ok) { toast("已启用登录", "ok"); setTimeout(() => location.reload(), 600); } else toast(r.error || "失败", "err");
}
async function addUser() {
  const r = await post("/api/users", {username: $("nuName").value.trim(), password: $("nuPass").value, role: $("nuRole").value});
  if (r.ok) { $("nuName").value = $("nuPass").value = ""; toast("已添加", "ok"); loadTeam(); } else toast(r.error || "失败", "err");
}
async function setRole(id, role) { const r = await post(`/api/users/${id}`, {role}); toast(r.ok ? "已修改" : (r.error || "失败"), r.ok ? "ok" : "err"); loadTeam(); }
async function toggleUser(id, disabled) { const r = await post(`/api/users/${id}`, {disabled}); toast(r.ok ? "已修改" : (r.error || "失败"), r.ok ? "ok" : "err"); loadTeam(); }
async function resetPassword(id) {
  const pw = await uiPrompt("新密码（至少 8 位）", {type: "password"}); if (!pw) return;
  const r = await post(`/api/users/${id}`, {password: pw}); toast(r.ok ? "已重置，对方需要重新登录" : (r.error || "失败"), r.ok ? "ok" : "err");
}
async function deleteUser(id) {
  if (!(await uiConfirm("删除这个账号？", {okText: "删除", danger: true}))) return;
  const r = await post(`/api/users/${id}/delete`); toast(r.ok ? "已删除" : (r.error || "失败"), r.ok ? "ok" : "err"); loadTeam();
}
async function loadAudit() {
  const rows = await api("/api/audit?" + new URLSearchParams({username: $("auditUser").value.trim()}));
  if (!Array.isArray(rows)) return;
  $("auditRows").innerHTML = rows.length ? rows.map(a => `<tr><td class="muted sm" style="white-space:nowrap;font-variant-numeric:tabular-nums">${fmtTime(a.ts)}</td>
      <td><span class="mono nt">${esc(a.username)}</span> ${a.role ? `<span class="muted sm">${esc(a.role)}</span>` : ""}</td>
      <td class="muted sm mono">${esc(a.ip)}</td><td class="mono sm nt">${esc(a.method)} ${esc(a.path)}</td>
      <td>${a.status >= 400 ? `<span class="tag bad">${a.status}</span>` : `<span class="tag ok">${a.status}</span>`}</td>
      <td class="sm">${esc(a.detail)}</td></tr>`).join("") : `<tr><td colspan="6" class="empty-row">暂无</td></tr>`;
}

// ======== 模型战绩 ========
async function loadModelStats() {
  const rows = await api("/api/stats/models?since_hours=" + $("statSince").value);
  if (!Array.isArray(rows)) return;
  // 排行：按模型汇总
  const by = {};
  rows.forEach(r => {
    const m = by[r.model] = by[r.model] || {attempts: 0, solved: 0, cost: 0, secs: 0};
    m.attempts += r.attempts; m.solved += r.solved; m.cost += r.cost_usd || 0; m.secs += (r.avg_seconds || 0) * r.attempts;
  });
  const board = Object.entries(by).sort((a, b) => b[1].solved - a[1].solved || b[1].solved / b[1].attempts - a[1].solved / a[1].attempts);
  $("modelBoard").innerHTML = board.length ? board.map(([m, v], i) => {
    const rate = v.attempts ? v.solved / v.attempts : 0;
    return `<tr><td class="num">${i + 1}</td><td class="modeltxt">${esc(m)}</td><td class="num">${v.solved} / ${v.attempts}</td>
      <td><div class="meterbar"><div class="bar"><i style="width:${(100 * rate).toFixed(1)}%"></i></div><span>${Math.round(100 * rate)}%</span></div></td>
      <td class="num">${money(v.cost)}</td><td class="num">${v.solved ? money(v.cost / v.solved) : "—"}</td>
      <td class="num">${dur(v.attempts ? v.secs / v.attempts : 0)}</td></tr>`;
  }).join("") : `<tr><td colspan="7" class="empty-row">暂无数据，跑过题之后这里会出现统计</td></tr>`;
  // 热力图：模型 × 题型的解出率（单色系：颜色越深解出率越高）
  const models = board.map(([m]) => m), cats = CAT_ORDER.filter(cat => rows.some(r => catOf(r.category) === cat));
  const cell = {}; rows.forEach(r => { cell[r.model + "|" + catOf(r.category)] = r; });
  const heat = $("heat");
  if (!models.length) { heat.innerHTML = `<div class="empty">暂无数据</div>`; heat.style.gridTemplateColumns = "1fr"; $("heatScale").innerHTML = ""; }
  else {
    heat.style.gridTemplateColumns = `minmax(110px, max-content) repeat(${cats.length}, minmax(68px, 1fr))`;
    heat.innerHTML = `<div></div>` + cats.map(c => `<div class="hh">${esc(c)}</div>`).join("") + models.map(m => `<div class="hm" title="${esc(m)}">${esc(m)}</div>` +
      cats.map(cat => {
        const r = cell[m + "|" + cat];
        if (!r) return `<div class="hc none">—</div>`;
        const pct = Math.round(100 * r.solve_rate), mix = Math.round(8 + 82 * r.solve_rate);
        return `<div class="hc" tabindex="0" title="${esc(m)} · ${esc(cat)}: ${r.solved}/${r.attempts} (${pct}%)"
          style="background:color-mix(in oklab, var(--signal) ${mix}%, var(--surface));color:${mix > 52 ? "#1a0a03" : "var(--ink)"}">${pct}%<small>${r.solved}/${r.attempts}</small></div>`;
      }).join("")).join("");
    $("heatScale").innerHTML = `<span>0%</span><i style="background:linear-gradient(90deg, color-mix(in oklab, var(--signal) 8%, var(--surface)), color-mix(in oklab, var(--signal) 90%, var(--surface)))"></i><span>100%</span>`;
  }
  // 明细表
  $("modelRows").innerHTML = rows.length ? rows.map(r => `<tr><td class="modeltxt">${esc(r.model)}</td><td>${catTag(r.category)}</td>
      <td class="num">${r.attempts}</td><td class="num">${r.solved}</td>
      <td><div class="meterbar"><div class="bar"><i style="width:${Math.round(100 * r.solve_rate)}%"></i></div><span>${Math.round(100 * r.solve_rate)}%</span></div></td>
      <td class="num">${(r.avg_steps || 0).toFixed(1)}</td><td class="num">${dur(r.avg_seconds)}</td><td class="num">${ktok((r.prompt_tokens || 0) + (r.completion_tokens || 0))}</td>
      <td class="num">${money(r.cost_usd)}</td><td class="num">${r.cost_per_solve != null ? money(r.cost_per_solve) : "—"}</td><td class="num">${r.giveups || 0}</td></tr>`).join("")
    : `<tr><td colspan="11" class="empty-row">暂无数据，跑过题之后这里会出现统计</td></tr>`;
}
async function loadRecommend() {
  const q = new URLSearchParams({goal: $("recGoal").value, min_attempts: $("recMin").value || 3});
  const d = await api("/api/models/recommend?" + q);
  if (!d || !d.items) return;
  const modeText = {off: "按战绩选模型：已关闭（只看建议）", suggest: "按战绩选模型：只给建议", auto: "按战绩选模型：自动生效中"};
  $("recMode").textContent = modeText[d.mode] || "";
  const cats = Object.keys(d.items);
  $("recRows").innerHTML = cats.length ? cats.map(cat => { const r = d.items[cat]; return `<tr><td>${catTag(cat)}</td>
      <td class="modeltxt">${esc(r.profile)}（${esc(r.model)}）</td><td class="num">${r.attempts}</td><td class="num">${Math.round(100 * r.solve_rate)}%</td>
      <td class="num">${money(r.cost_per_attempt)}</td><td class="modeltxt">${esc((d.current || {})[cat] || "默认")}</td></tr>`; }).join("")
    : `<tr><td colspan="6" class="empty-row">数据还不够：每个模型在某题型至少尝试 ${d.min_attempts} 次后才会给出推荐</td></tr>`;
}
async function applyRecommend() {
  if (!(await uiConfirm("用推荐结果覆盖这些题型的「按题型指定」路由？", {okText: "写入路由"}))) return;
  const r = await post("/api/models/recommend/apply", {goal: $("recGoal").value, min_attempts: +($("recMin").value || 3)});
  toast(r.ok ? "已写入路由" : (r.error || "失败"), r.ok ? "ok" : "err"); loadRecommend();
}

// ======== 推送渠道 ========
let NOTIFY_TYPES = [], NOTIFY_EVENTS = {};
async function loadNotifyTypes() { if (!NOTIFY_TYPES.length) { const t = await api("/api/notify/types"); NOTIFY_TYPES = t.types; NOTIFY_EVENTS = t.events; } }
function addNotify(d) {
  d = d || {events: ["solved"], enabled: true, include_flag: true, type: "feishu"};
  const row = $("notifyTpl").content.cloneNode(true).querySelector(".nrow");
  row.dataset.origId = d.id || "";
  row.querySelector(".n_id").value = d.id || "";
  row.querySelector(".n_enabled").checked = d.enabled !== false;
  row.querySelector(".n_flag").checked = d.include_flag !== false;
  row.querySelector(".n_inbound").checked = !!d.inbound;
  row.querySelector(".n_chat").value = d.chat_id || "";
  row.querySelector(".n_url").placeholder = d.url_set ? `已配置 ${d.url_hint || ""}（留空=不改）` : "https://…";
  row.querySelector(".n_secret").placeholder = d.secret_set ? "已配置（留空=不改）" : "可选";
  row.querySelector(".n_bot").placeholder = d.bot_token_set ? "已配置（留空=不改）" : "123456:ABC…";
  const sel = row.querySelector(".n_type");
  sel.innerHTML = NOTIFY_TYPES.map(t => `<option value="${esc(t.id)}" ${t.id === d.type ? "selected" : ""}>${esc(t.name)}</option>`).join("");
  const retitle = () => syncTitle(row, ".n_id", ".n_title", ".n_tag", (NOTIFY_TYPES.find(x => x.id === sel.value) || {}).name, "新渠道");
  sel.onchange = () => { onNotifyType(row); retitle(); };
  row.querySelector(".n_id").addEventListener("input", () => { retitle(); onNotifyType(row); });
  const evs = d.events || ["solved"];
  row.querySelector(".n_events").innerHTML = Object.entries(NOTIFY_EVENTS).map(([k, v]) =>
    `<label><input type="checkbox" value="${esc(k)}" ${evs.includes(k) ? "checked" : ""}> ${esc(v)}</label>`).join("");
  $("notifyList").appendChild(row);
  onNotifyType(row); retitle(); markDirty();
}
function onNotifyType(row) {
  const t = NOTIFY_TYPES.find(x => x.id === row.querySelector(".n_type").value);
  const fields = t ? t.fields : [];
  ["url", "secret", "bot_token", "chat_id"].forEach(f => row.querySelector(".n_f_" + f).style.display = fields.includes(f) ? "" : "none");
  row.querySelector(".n_hint").textContent = t ? t.hint : "";
  const typ = row.querySelector(".n_type").value, id = row.querySelector(".n_id").value.trim() || "<名称>";
  const canIn = typ === "telegram" || typ === "webhook";
  row.querySelector(".n_f_inbound").style.display = canIn ? "" : "none";
  row.querySelector(".n_inbound_hint").textContent = typ === "telegram"
    ? "Telegram：后台自动收消息，只接受上面 chat_id 那个聊天里的消息。"
    : typ === "webhook" ? `其它 IM / 自建机器人：POST ${location.origin}/api/inbound/${id}，正文 {"text": "/hint 题号 内容"}，`
      + "请求头 X-HawFlag-Signature: sha256=<用签名密钥对正文做 HMAC-SHA256>。" : "";
}
function gatherNotify() {
  return [...document.querySelectorAll("#notifyList .nrow")].map(r => ({
    id: r.querySelector(".n_id").value.trim(), orig_id: r.dataset.origId || "", type: r.querySelector(".n_type").value,
    enabled: r.querySelector(".n_enabled").checked, include_flag: r.querySelector(".n_flag").checked,
    inbound: r.querySelector(".n_inbound").checked,
    url: r.querySelector(".n_url").value.trim(), secret: r.querySelector(".n_secret").value,
    bot_token: r.querySelector(".n_bot").value, chat_id: r.querySelector(".n_chat").value.trim(),
    events: [...r.querySelectorAll(".n_events input:checked")].map(c => c.value),
  })).filter(n => n.id);
}
async function testNotify(btn) {
  const id = btn.closest(".nrow").querySelector(".n_id").value.trim();
  if (!id) return toast("先填写名称", "err");
  const channels = gatherNotify();
  if (dupIds(channels)) return toast("推送渠道名称不能重复", "err");
  btn.disabled = true;
  try {
    const s = await post("/api/notify", {channels});          // 先存，测试用的是保存后的配置
    if (!s.ok) return toast(s.error || "保存失败", "err");
    syncOrigIds("#notifyList .nrow", ".n_id");
    const r = await post("/api/notify/test", {id});
    toast(r.ok ? `${id}：测试消息已发送` : `${id} 失败：${r.error}`, r.ok ? "ok" : "err");
  } finally { btn.disabled = false; }
}
async function syncNow() {
  toast("正在与平台同步…");
  const r = await post("/api/sync/now");
  toast(r.ok ? `同步完成：新题 ${r.added || 0} · 队友已解 ${r.team_solved || 0} · 新提示 ${r.hints || 0}${(r.errors || []).length ? " · 有错误" : ""}`
    : (r.error || "同步失败"), r.ok ? "ok" : "err");
  loadChallenges(); loadStats();
}

// ======== 快速跳转（⌘K / Ctrl+K）与快捷键 ========
const PAL = {items: [], shown: [], idx: 0};
function paletteItems() {
  const items = [];
  VIEW_ORDER.forEach((v, i) => { if (canSee(v)) items.push({group: "页面", label: VIEWS[v], key: pad2(i + 1), run: () => showView(v)}); });
  if (can("operator")) {
    items.push(STATS.running ? {group: "操作", label: "停止解题", icon: "stop", run: stopSwarm} : {group: "操作", label: "启动解题", icon: "play", run: startSwarm});
    items.push({group: "操作", label: "添加题目", icon: "plus", run: () => { showView("chal"); togglePanel("addPanel", true); }});
    items.push({group: "操作", label: "立即同步一次", icon: "refresh", run: syncNow});
    items.push({group: "操作", label: "添加线索", icon: "plus", run: () => { showView("facts"); togglePanel("factPanel", true); }});
  }
  // 从平台拉题要改平台连接相关的数据，服务端只允许管理员（/api/platforms/*）
  if (can("admin")) items.push({group: "操作", label: "从平台拉题", icon: "download", run: () => { showView("chal"); togglePanel("importPanel", true); }});
  items.push({group: "操作", label: "切换主题（自动 / 浅色 / 深色）", icon: "auto", run: cycleTheme});
  // 切换语言：每种语言用它自己的名字（不翻译），放在一组里
  Object.entries((window.I18N && window.I18N.langs) || {zh: "中文", en: "English"}).forEach(([code, name]) => {
    if (code !== UI_LANG) items.push({group: "语言", label: name, data: true, icon: "arrow", run: () => setLang(code)});
  });
  ALL_CHALLENGES.forEach(c => items.push({group: "题目", label: `#${c.id} ${c.name}`, data: true, st: c.status, run: () => openChallenge(c.id)}));
  return items;
}
function openPalette() {
  PAL.items = paletteItems();
  $("palette").classList.add("show");
  $("palInput").value = ""; PAL.idx = 0; renderPalette();
  setTimeout(() => $("palInput").focus(), 0);
}
function closePalette() { $("palette").classList.remove("show"); }
function renderPalette() {
  const q = $("palInput").value.trim().toLowerCase();
  const match = (it) => !q || it.label.toLowerCase().includes(q) || T(it.label).toLowerCase().includes(q) || (it.key && it.key.includes(q));
  PAL.shown = PAL.items.filter(match).slice(0, 60);
  PAL.idx = Math.min(PAL.idx, Math.max(0, PAL.shown.length - 1));
  let html = "", last = "";
  PAL.shown.forEach((it, i) => {
    if (it.group !== last) { html += `<div class="pal-group">${it.group}</div>`; last = it.group; }
    html += `<div class="pal-item ${i === PAL.idx ? "on" : ""}" data-i="${i}">
      ${it.key ? `<span class="pi-k">${it.key}</span>` : it.icon ? ic(it.icon) : it.st ? sg(it.st) : ""}
      <span class="${it.data ? "nt" : ""}">${esc(it.label)}</span>${it.st ? `<span class="pi-hint">${STLABEL[it.st] || ""}</span>` : ""}</div>`;
  });
  $("palList").innerHTML = html || `<div class="empty">没有匹配的结果</div>`;
  const on = $("palList").querySelector(".pal-item.on"); if (on) on.scrollIntoView({block: "nearest"});
}
function runPalette(i) { const it = PAL.shown[i]; if (!it) return; closePalette(); it.run(); }
function initPalette() {
  $("palInput").addEventListener("input", () => { PAL.idx = 0; renderPalette(); });
  $("palInput").addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); PAL.idx = Math.min(PAL.idx + 1, PAL.shown.length - 1); renderPalette(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); PAL.idx = Math.max(PAL.idx - 1, 0); renderPalette(); }
    else if (e.key === "Enter" && !e.isComposing) { e.preventDefault(); runPalette(PAL.idx); }
  });
  $("palList").addEventListener("click", (e) => { const it = e.target.closest(".pal-item"); if (it) runPalette(+it.dataset.i); });
  $("palList").addEventListener("mousemove", (e) => {
    const it = e.target.closest(".pal-item"); if (!it || +it.dataset.i === PAL.idx) return;
    PAL.idx = +it.dataset.i; $("palList").querySelectorAll(".pal-item").forEach(x => x.classList.toggle("on", x === it));
  });
}
function showShortcuts() {
  const rows = [["⌘K / Ctrl+K", "快速跳转：页面、题目、常用操作"], ["1 – 9", "切换页面"], ["/", "聚焦当前页的搜索框"],
    ["Esc", "关闭详情或弹窗，或退出输入框"], ["Ctrl / ⌘ + Enter", "在题目详情里发送提示"], ["?", "显示这份快捷键说明"]];
  const d = $("dlg");
  d.innerHTML = `<div class="dlg-box" role="dialog" aria-modal="true"><h3>快捷键</h3>
    <table class="keys">${rows.map(([k, v]) => `<tr><td><kbd>${k}</kbd></td><td>${v}</td></tr>`).join("")}</table>
    <div class="dlg-actions"><button class="btn primary" id="dlgOk">知道了</button></div></div>`;
  d.classList.add("show");
  const close = () => { d.classList.remove("show"); d.innerHTML = ""; document.removeEventListener("keydown", onKey, true); };
  const onKey = (e) => { if (["Escape", "Enter", "?"].includes(e.key)) { e.preventDefault(); e.stopPropagation(); close(); } };
  document.addEventListener("keydown", onKey, true);
  $("dlgOk").onclick = close; d.onclick = (e) => { if (e.target === d) close(); };
  setTimeout(() => $("dlgOk").focus(), 0);
}
const SEARCH_INPUT = {chal: "fText", act: "actQuery", facts: "factQuery"};
document.addEventListener("keydown", (e) => {
  if ($("dlg").classList.contains("show")) return;
  const tag = (document.activeElement && document.activeElement.tagName) || "";
  const typing = /INPUT|TEXTAREA|SELECT/.test(tag) || (document.activeElement && document.activeElement.isContentEditable);
  if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
    e.preventDefault(); $("palette").classList.contains("show") ? closePalette() : openPalette(); return;
  }
  if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && document.activeElement && document.activeElement.id === "askInput" && OPEN_CID) {
    e.preventDefault(); sendAsk(OPEN_CID); return;
  }
  if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && document.activeElement && document.activeElement.id === "hintInput" && OPEN_CID) {
    e.preventDefault(); sendHint(OPEN_CID); return;
  }
  if (e.key === "Enter" && !e.isComposing && document.activeElement && ["fdKey", "fdVal"].includes(document.activeElement.id) && OPEN_CID) {
    e.preventDefault(); addFinding(); return;
  }
  if (e.key === "Escape") {
    if ($("palette").classList.contains("show")) closePalette();
    else if (OPEN_CID) closeDrawer();
    else if (typing) document.activeElement.blur();
    return;
  }
  if (typing || e.metaKey || e.ctrlKey || e.altKey || $("palette").classList.contains("show")) return;
  if (/^[0-9]$/.test(e.key)) { const v = VIEW_ORDER[(+e.key || 10) - 1]; if (v && canSee(v)) showView(v); }
  else if (e.key === "/" && SEARCH_INPUT[CUR_VIEW]) { e.preventDefault(); $(SEARCH_INPUT[CUR_VIEW]).focus(); }
  else if (e.key === "?") { e.preventDefault(); showShortcuts(); }
});

// ======== 启动 ========
let TICKS = 0;
async function tick() {
  TICKS++;
  try {
    await loadStats();
    loadApprovals();
    if (CUR_VIEW === "dash") {
      await loadChallenges();
      await loadWorkers();
      renderBoard();
      if (TICKS % 10 === 0) loadTimeline();
      if (TICKS % 5 === 0) loadReadiness();
    } else if (CUR_VIEW === "chal") loadChallenges();
    // 详情的「过程」页要显示在打的 worker：不在总览页时也刷新 worker 状态
    if (OPEN_CID && DRAWER_TAB === "flow") { if (CUR_VIEW !== "dash") await loadWorkersQuiet(); renderFlow(); }
    // 正在抽屉里输入（发提示、添加关键信息）时不刷新，避免打断输入
    const ae = document.activeElement, typingInDrawer = ae && /INPUT|TEXTAREA|SELECT/.test(ae.tagName) && $("drawerPanel").contains(ae);
    if (OPEN_CID && !typingInDrawer && DRAWER_TAB !== "writeup") renderDrawer({soft: true});
  } catch (e) { /* 离线：下一轮再试 */ }
}
(async () => {
  setTheme(getTheme());
  document.querySelectorAll("#langSeg button").forEach(b => b.classList.toggle("on", b.dataset.l === UI_LANG));
  $("langSelM").value = UI_LANG;
  if (!/Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)) $("cmdkKey").textContent = "Ctrl K";
  // 导航是真链接（可 Tab 聚焦、可在新标签页打开）；普通点击由页面自己切换
  document.querySelectorAll("#nav a, a[href^='#']").forEach(a => {
    a.addEventListener("click", (e) => {
      const v = (a.getAttribute("href") || "").replace(/^#\/?/, "");
      if (!VIEWS[v] || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button) return;
      e.preventDefault(); showView(v);
    });
  });
  window.addEventListener("popstate", onHashNav);
  window.addEventListener("hashchange", onHashNav);
  initPalette(); initDropzone(); initConfigNav(); renderTypeChips(); glider(false); renderNotifyBtn();
  $("feed").addEventListener("scroll", () => {
    const f = $("feed");
    if (FEED.unseen && f.scrollHeight - f.scrollTop - f.clientHeight < 40) { FEED.unseen = 0; showNewPill(); }
  }, {passive: true});
  try { await initAuth(); } catch (e) { /* 离线时按单人模式显示 */ }
  loadProviders().catch(() => {});
  loadWorkspaces().catch(() => {});
  await loadStats().catch(() => {});
  await loadChallenges().catch(() => {});
  const start = hashView();
  showView(VIEWS[start] && canSee(start) ? start : "dash", {replace: true});
  loadApprovals().catch(() => {});
  startSSE();
  setInterval(tick, 3000);
  setInterval(renderClock, 1000);
})();
