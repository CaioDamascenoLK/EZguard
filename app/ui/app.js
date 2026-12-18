"use strict";
// EZguard: interface. Conversa com o serviço pelo comando `call` do Tauri.

const T = window.__TAURI__;
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const fmt = new Intl.NumberFormat("pt-BR");

// ---------- ponte com o app (ou dados de demonstração fora do Tauri) ----------
const demo = !T;

// ---------- modo demonstração (abrir o index.html no navegador) ----------
const Demo = {
  handlers: {},
  listen(name, fn) {
    (this.handlers[name] = this.handlers[name] || []).push(fn);
  },
  emit(name, p) {
    (this.handlers[name] || []).forEach((f) => f(p));
  },
  async call(req) {
    const now = Date.now() / 1000;
    switch (req.type) {
      case "status":
        return {
          version: "0.1.0", web_protection: true, dns_active: true, process_protection: true, startup_watch: true, game_mode: false,
          today: { threats: 3, sites: 47, ads: 12873, dns_queries: 58312, files_scanned: 0 }, total_threats: 18,
          signatures: 1084233, yara_rules: 3211, blocked_domains: 412880, quarantine: 2, last_update: now - 1300,
          scanning: false, updating: false, user_allow: ["s.youtube.com"], user_block: ["site-chato.com"],
        };
      case "list_startup":
        return [
          { id: "1", kind: "run_key", name: "Discord (caio)", command: "C:\\Users\\caio\\AppData\\Local\\Discord\\Update.exe --processStart Discord.exe", enabled: true },
          { id: "2", kind: "run_key", name: "Steam (caio)", command: '"C:\\Program Files (x86)\\Steam\\steam.exe" -silent', enabled: false },
          { id: "3", kind: "startup_folder", name: "OneNote.lnk (caio)", command: "C:\\Users\\caio\\...\\Startup\\OneNote.lnk", enabled: true },
          { id: "4", kind: "task", name: "GoogleUpdateTaskMachineUA", command: "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe /ua /installsource scheduler", enabled: true },
          { id: "5", kind: "service", name: "NVIDIA Display Container LS", command: "C:\\Program Files\\NVIDIA Corporation\\Display.NvContainer\\NVDisplay.Container.exe", enabled: true },
        ];
      case "list_lists":
        return [
          { id: "urlhaus", name: "URLhaus (sites que espalham malware)", category: "ameacas", enabled: true, domains: 2412 },
          { id: "tif", name: "HaGeZi TIF Mini (golpes, phishing e malware)", category: "ameacas", enabled: true, domains: 120544 },
          { id: "sb", name: "StevenBlack (anúncios + malware)", category: "anuncios", enabled: true, domains: 81234 },
          { id: "pro", name: "HaGeZi Pro (anúncios + rastreadores)", category: "anuncios", enabled: true, domains: 208690 },
        ];
      case "recent_dns":
        return [
          { domain: "ads.doubleclick.net", verdict: "ad" }, { domain: "www.google.com", verdict: "allow" },
          { domain: "login-nubank-seguro.xyz", verdict: "threat" }, { domain: "discord.com", verdict: "allow" },
          { domain: "app-measurement.com", verdict: "ad" }, { domain: "github.com", verdict: "allow" },
        ];
      case "list_quarantine":
        return [
          { id: "a", threat: "Win.Trojan.Agent-1234", original_path: "C:\\Users\\caio\\Downloads\\free-robux.exe", size: 482113, when: now - 3600 },
          { id: "b", threat: "EICAR-Test-File", original_path: "C:\\Users\\caio\\Desktop\\eicar.com", size: 68, when: now - 86400 },
        ];
      default:
        return true;
    }
  },
};
async function call(req) {
  if (demo) return Demo.call(req);
  return T.core.invoke("call", { req });
}
function listen(name, fn) {
  if (demo) return Demo.listen(name, fn);
  return T.event.listen(name, (e) => fn(e.payload));
}
async function invoke(cmd, args) {
  if (demo) return null;
  return T.core.invoke(cmd, args || {});
}

// ---------- utilidades ----------
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function baseName(p) {
  return String(p).split(/[\\/]/).pop();
}
function ago(secs) {
  if (!secs) return "nunca";
  const d = Math.max(0, Date.now() / 1000 - secs);
  if (d < 60) return "agora há pouco";
  if (d < 3600) return `há ${Math.floor(d / 60)} min`;
  if (d < 86400) return `há ${Math.floor(d / 3600)} h`;
  return `há ${Math.floor(d / 86400)} dia(s)`;
}
function bytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}
function toast(msg, color) {
  const t = document.createElement("div");
  t.className = "toast";
  if (color) t.style.setProperty("--c", color);
  t.innerHTML = msg;
  $("#toasts").appendChild(t);
  setTimeout(() => {
    t.classList.add("out");
    setTimeout(() => t.remove(), 300);
  }, 3800);
}
async function safe(req, okMsg) {
  try {
    const r = await call(req);
    if (okMsg) toast(okMsg);
    return r;
  } catch (e) {
    toast(`⚠️ ${esc(e)}`, "var(--red)");
    throw e;
  }
}

// números que sobem animando
function countTo(el, value) {
  const from = Number(el.dataset.v || 0);
  el.dataset.v = value;
  if (from === value || document.body.classList.contains("still")) {
    el.textContent = fmt.format(value);
    return;
  }
  const t0 = performance.now();
  const dur = 700;
  const step = (t) => {
    const k = Math.min(1, (t - t0) / dur);
    const e = 1 - Math.pow(1 - k, 3);
    el.textContent = fmt.format(Math.round(from + (value - from) * e));
    if (k < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

// ---------- janela ----------
if (!demo) {
  const w = T.window.getCurrentWindow();
  $("#wMin").onclick = () => w.minimize();
  $("#wMax").onclick = () => w.toggleMaximize();
  $("#wClose").onclick = () => w.hide();
}

// ---------- navegação ----------
let page = "home";
function go(p) {
  page = p;
  $$(".nav").forEach((b) => b.classList.toggle("active", b.dataset.page === p));
  $$(".page").forEach((s) => s.classList.toggle("active", s.id === `page-${p}`));
  ({ startup: loadStartup, web: loadWeb, quarantine: loadQuarantine, settings: refreshStatus }[p] || (() => {}))();
}
$$(".nav").forEach((b) => (b.onclick = () => go(b.dataset.page)));

// ---------- status ----------
let status = null;
let connected = false;

function setConn(on) {
  connected = on;
  const c = $("#conn");
  c.className = "conn " + (on ? "on" : "off");
  c.querySelector("span").textContent = on ? "Serviço ativo" : "Serviço desligado";
  if (on) refreshStatus();
  else renderHero();
}

async function refreshStatus() {
  try {
    status = await call({ type: "status" });
  } catch {
    return;
  }
  render();
}

function renderHero() {
  const wrap = $("#shieldwrap");
  const s = status;
  let level = "ok";
  let eyebrow = "Proteção em tempo real";
  let title = "Você está protegido";
  let sub = "O EZguard está vigiando processos, inicialização e sites.";
  if (!connected || !s) {
    level = "bad";
    eyebrow = "Atenção";
    title = "Serviço desligado";
    sub = "A proteção não está rodando. Reinstale o EZguard ou inicie o serviço \"EZguard Proteção\".";
  } else {
    const off = [];
    if (!s.process_protection) off.push("processos");
    if (!s.web_protection) off.push("web");
    if (s.web_protection && !s.dns_active) off.push("web (porta ocupada)");
    if (off.length) {
      level = "warn";
      eyebrow = "Quase lá";
      title = "Proteção parcial";
      sub = `Desligado: ${off.join(", ")}. Toque nos botões abaixo pra ligar.`;
    } else if (s.game_mode) {
      eyebrow = "Modo jogo";
      sub = "Protegendo em silêncio. Bom jogo! 🎮";
    }
    if (s.scanning) sub = "Scan em andamento…";
  }
  wrap.className = "shieldwrap " + (level === "ok" ? "" : level);
  document.body.classList.toggle("danger", level === "bad");
  $("#sMark").setAttribute("d", level === "ok" ? "M45 55l10 10 21-22" : "M60 38v24M60 74v.5");
  $("#heroEyebrow").textContent = eyebrow;
  $("#heroTitle").textContent = title;
  $("#heroSub").textContent = sub;
}

function render() {
  const s = status;
  if (!s) return;
  renderHero();
  const chip = (id, on) => {
    const c = $(id);
    c.classList.toggle("on", !!on);
    c.classList.toggle("off", !on);
  };
  chip("#chipProc", s.process_protection);
  chip("#chipStart", s.startup_watch);
  chip("#chipWeb", s.web_protection && s.dns_active);
  countTo($("#stThreats"), s.today.threats);
  countTo($("#stSites"), s.today.sites);
  countTo($("#stAds"), s.today.ads);
  countTo($("#stQueries"), s.today.dns_queries);
  $("#kvSigs").textContent = fmt.format(s.signatures);
  $("#kvYara").textContent = fmt.format(s.yara_rules);
  $("#kvDomains").textContent = fmt.format(s.blocked_domains);
  $("#kvUpdate").textContent = s.updating ? "atualizando…" : ago(s.last_update);
  $("#kvTotal").textContent = fmt.format(s.total_threats);
  $("#ver").textContent = `EZguard ${s.version}`;
  $("#aboutVer").textContent = `versão ${s.version}`;
  $("#setSigs").textContent = `${fmt.format(s.signatures)} assinaturas, ${fmt.format(s.yara_rules)} regras YARA · ${ago(s.last_update)}`;
  $("#btnUpdate").classList.toggle("spin", !!s.updating);
  $("#btnUpdate span").textContent = s.updating ? "Atualizando…" : "Atualizar";
  const q = $("#badgeQuar");
  q.hidden = !s.quarantine;
  q.textContent = s.quarantine;
  $("#tgGame").checked = s.game_mode;
  $("#tgProc").checked = s.process_protection;
  $("#tgWeb").checked = $("#tgWeb2").checked = s.web_protection;
  document.body.classList.toggle("still", s.game_mode || !$("#tgAnim").checked);
}

$("#chipProc").onclick = () => toggle("set_process_protection", !status?.process_protection);
$("#chipWeb").onclick = () => toggle("set_web_protection", !status?.web_protection);
$("#chipStart").onclick = () => go("startup");
async function toggle(type, on) {
  await safe({ type, on });
  refreshStatus();
}
$("#tgGame").onchange = (e) => toggle("set_game_mode", e.target.checked);
$("#tgProc").onchange = (e) => toggle("set_process_protection", e.target.checked);
$("#tgWeb").onchange = $("#tgWeb2").onchange = (e) => toggle("set_web_protection", e.target.checked);
$("#tgAnim").onchange = () => {
  try { localStorage.setItem("anim", $("#tgAnim").checked ? "1" : "0"); } catch {}
  render();
};
try { $("#tgAnim").checked = localStorage.getItem("anim") !== "0"; } catch {}

const updateNow = async () => {
  await safe({ type: "update_now" }, "Atualização pedida. Pode levar alguns minutos na primeira vez.");
  setTimeout(refreshStatus, 600);
};
$("#btnUpdate").onclick = updateNow;
$("#btnUpdate2").onclick = updateNow;

// ---------- atividade ----------
const feed = [];
function pushFeed(color, title, detail) {
  feed.unshift({ color, title, detail, t: new Date() });
  feed.length = Math.min(feed.length, 40);
  $("#feed").innerHTML = feed
    .map(
      (f) => `<li style="--c:${f.color}"><i class="dot"></i><div class="txt"><b>${esc(f.title)}</b><p>${esc(f.detail)}</p></div><time>${f.t.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" })}</time></li>`
    )
    .join("");
}

// ---------- decisões (suspeito / inicialização) ----------
const queue = [];
function enqueue(item) {
  const key = item.key;
  if (queue.some((q) => q.key === key)) return;
  queue.push(item);
  if (queue.length === 1) showModal();
  else $("#mCount").textContent = `+${queue.length - 1} esperando`;
}
function showModal() {
  const it = queue[0];
  if (!it) {
    $("#modal").hidden = true;
    return;
  }
  $("#modal").hidden = false;
  $("#mIcon").textContent = it.icon;
  $("#mTitle").textContent = it.title;
  $("#mPath").textContent = it.path;
  $("#mReasons").innerHTML = it.reasons.map((r) => `<li class="${r.cls || ""}">${esc(r.text)}</li>`).join("");
  $("#mBtns").innerHTML = "";
  it.buttons.forEach((b) => {
    const el = document.createElement("button");
    el.className = "btn " + (b.cls || "ghost");
    el.textContent = b.label;
    el.onclick = async () => {
      el.disabled = true;
      try { await b.act(); } catch {}
      queue.shift();
      showModal();
    };
    $("#mBtns").appendChild(el);
  });
  $("#mCount").textContent = queue.length > 1 ? `+${queue.length - 1} esperando` : "";
}

function verdictReasons(v) {
  if (!v) return [{ text: "Não deu pra checar o arquivo do programa." }];
  if (v.kind === "clean") return [{ text: "O arquivo do programa passou limpo no scan.", cls: "good" }];
  if (v.kind === "malicious") return [{ text: `Detectado como ${v.name}!`, cls: "bad" }];
  if (v.kind === "suspicious") return v.reasons.map((r) => ({ text: r }));
  return [{ text: "Não deu pra ler o arquivo do programa." }];
}

// ---------- eventos do serviço ----------
listen("ezguard://conn", (on) => setConn(on));
listen("ezguard://event", (ev) => {
  switch (ev.type) {
    case "threat":
      pushFeed("var(--red)", `Ameaça: ${ev.name}`, `${baseName(ev.path)} · ${ev.action}`);
      scanHits.push({ kind: "red", title: ev.name, path: ev.path, note: ev.action });
      renderScanHits();
      break;
    case "suspicious":
      pushFeed("var(--amber)", "Arquivo suspeito", baseName(ev.path));
      scanHits.push({ kind: "amber", title: "Suspeito", path: ev.path, note: ev.reasons.join(" · ") });
      renderScanHits();
      enqueue({
        key: "s:" + ev.path,
        icon: "⚠️",
        title: "Esse arquivo parece suspeito",
        path: ev.path,
        reasons: ev.reasons.map((text) => ({ text })),
        buttons: [
          { label: "Mandar pra quarentena", cls: "danger", act: () => safe({ type: "quarantine_file", path: ev.path }, "Arquivo trancado na quarentena 🔒") },
          { label: "Confio nele", act: () => safe({ type: "trust_file", path: ev.path }, "Ok, não aviso mais desse arquivo") },
        ],
      });
      break;
    case "new_startup": {
      const e = ev.entry;
      pushFeed("var(--cyan)", "Novo na inicialização", e.name);
      const b = $("#badgeStartup");
      b.hidden = false;
      b.textContent = Number(b.textContent || 0) + 1;
      enqueue({
        key: "n:" + e.id,
        icon: "🚀",
        title: `"${e.name}" quer iniciar com o Windows`,
        path: e.command,
        reasons: verdictReasons(ev.verdict),
        buttons: [
          { label: "Remover", cls: "danger", act: () => safe({ type: "remove_startup", id: e.id }, "Removido da inicialização") },
          { label: "Desligar", act: () => safe({ type: "set_startup", id: e.id, enabled: false }, "Desligado") },
          { label: "Permitir", cls: "primary", act: async () => {} },
        ],
      });
      break;
    }
    case "site_blocked":
      pushFeed("var(--amber)", "Site perigoso bloqueado", ev.domain);
      break;
    case "scan_progress":
      showScanRun(true);
      $("#scanCount").textContent = fmt.format(ev.scanned);
      $("#scanCur").textContent = ev.current;
      setFound(ev.found);
      break;
    case "scan_done":
      showScanRun(false);
      pushFeed("var(--green)", ev.cancelled ? "Scan cancelado" : "Scan terminado", `${fmt.format(ev.scanned)} arquivos · ${ev.found} encontrado(s) · ${ev.seconds}s`);
      toast(ev.found ? `🛡️ Scan terminou: ${ev.found} problema(s) resolvido(s) ou pra decidir` : `✅ Scan terminou: ${fmt.format(ev.scanned)} arquivos, tudo limpo`, ev.found ? "var(--amber)" : "var(--green)");
      $("#scanResultsCard").hidden = false;
      $("#scanResultsTitle").textContent = ev.found ? "Encontrado" : "Tudo limpo ✨";
      if (!ev.found) $("#scanResults").innerHTML = `<li class="empty">Nenhuma ameaça em ${fmt.format(ev.scanned)} arquivos.</li>`;
      refreshStatus();
      break;
    case "updated":
      pushFeed("var(--green)", "Assinaturas atualizadas", `${fmt.format(ev.signatures)} assinaturas · ${fmt.format(ev.domains)} domínios`);
      refreshStatus();
      break;
    case "stats_changed":
      scheduleRefresh();
      break;
  }
});
let refreshTimer = null;
function scheduleRefresh() {
  if (refreshTimer) return;
  refreshTimer = setTimeout(() => {
    refreshTimer = null;
    refreshStatus();
  }, 400);
}

// ---------- scan ----------
let scanHits = [];
function showScanRun(on) {
  $("#scanIdle").hidden = on;
  $("#scanRun").hidden = !on;
}
function setFound(n) {
  const f = $("#scanFound");
  f.textContent = n ? `${n} encontrado(s)` : "Nenhuma ameaça até agora";
  f.classList.toggle("hit", n > 0);
}
function renderScanHits() {
  if (!scanHits.length) return;
  $("#scanResultsCard").hidden = false;
  $("#scanResults").innerHTML = scanHits
    .map((h) => `<li><div class="kind ${h.kind}"><svg viewBox="0 0 24 24"><path d="M12 3l8 3.5v5.2c0 4.6-3.3 8.4-8 9.3-4.7-.9-8-4.7-8-9.3V6.5z"/></svg></div><div class="main"><b>${esc(h.title)} · ${esc(baseName(h.path))}</b><p>${esc(h.note)}</p></div></li>`)
    .join("");
}
async function startScan(req) {
  scanHits = [];
  $("#scanResults").innerHTML = "";
  $("#scanResultsCard").hidden = true;
  $("#scanCount").textContent = "0";
  $("#scanCur").textContent = "começando…";
  setFound(0);
  try {
    await safe(req);
    showScanRun(true);
    go("scan");
  } catch {}
}
$("#btnQuick").onclick = () => startScan({ type: "quick_scan" });
$("#btnScanQuick").onclick = () => startScan({ type: "quick_scan" });
$("#btnPickFolder").onclick = async () => {
  const p = await invoke("pick_folder");
  if (p) startScan({ type: "scan", path: p });
};
$("#btnPickFile").onclick = async () => {
  const p = await invoke("pick_file");
  if (p) startScan({ type: "scan", path: p });
};
$("#btnCancel").onclick = () => safe({ type: "cancel_scan" });
listen("ezguard://drop", (paths) => {
  $("#drop").classList.remove("over");
  if (paths && paths.length) startScan({ type: "scan", path: paths[0] });
});
// destaque visual quando arrasta por cima da janela
if (!demo) {
  T.event.listen("tauri://drag-enter", () => $("#drop").classList.add("over"));
  T.event.listen("tauri://drag-leave", () => $("#drop").classList.remove("over"));
}

// ---------- inicialização ----------
const KIND = {
  run_key: { label: "Registro", icon: '<path d="M4 7h16M4 12h16M4 17h10"/>' },
  startup_folder: { label: "Pasta Inicializar", icon: '<path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>' },
  task: { label: "Tarefa agendada", icon: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>' },
  service: { label: "Serviço", icon: '<rect x="4" y="4" width="16" height="16" rx="3"/><path d="M9 9h6v6H9z"/>' },
};
let startupItems = [];
let startupKind = "all";
async function loadStartup() {
  $("#badgeStartup").hidden = true;
  $("#badgeStartup").textContent = "";
  $("#startupList").innerHTML = `<li class="empty">Lendo o que inicia com o Windows…</li>`;
  try {
    startupItems = await call({ type: "list_startup" });
  } catch {
    startupItems = [];
  }
  renderStartup();
}
function renderStartup() {
  const q = $("#startupSearch").value.trim().toLowerCase();
  const items = startupItems.filter(
    (e) => (startupKind === "all" || e.kind === startupKind) && (!q || (e.name + e.command).toLowerCase().includes(q))
  );
  if (!items.length) {
    $("#startupList").innerHTML = `<li class="empty">Nada aqui.</li>`;
    return;
  }
  $("#startupList").innerHTML = items
    .map((e, i) => {
      const k = KIND[e.kind] || KIND.run_key;
      const canRemove = e.kind !== "service";
      return `<li class="${e.enabled ? "" : "off"}" style="animation-delay:${Math.min(i, 20) * 18}ms">
        <div class="kind"><svg viewBox="0 0 24 24">${k.icon}</svg></div>
        <div class="main"><b>${esc(e.name)}</b><p class="mono" title="${esc(e.command)}">${esc(e.command || "–")}</p></div>
        <span class="tag">${k.label}</span>
        <label class="switch"><input type="checkbox" data-id="${esc(e.id)}" ${e.enabled ? "checked" : ""}/><span></span></label>
        ${canRemove ? `<button class="iconbtn" data-rm="${esc(e.id)}" title="Remover"><svg viewBox="0 0 24 24"><path d="M5 7h14M10 7V5h4v2M7 7l1 12h8l1-12"/></svg></button>` : `<span style="width:34px"></span>`}
      </li>`;
    })
    .join("");
  $$("#startupList input[data-id]").forEach(
    (inp) =>
      (inp.onchange = async () => {
        try {
          startupItems = await safe({ type: "set_startup", id: inp.dataset.id, enabled: inp.checked }, inp.checked ? "Ligado" : "Desligado");
          renderStartup();
        } catch {
          inp.checked = !inp.checked;
        }
      })
  );
  $$("#startupList [data-rm]").forEach(
    (b) =>
      (b.onclick = async () => {
        const e = startupItems.find((x) => x.id === b.dataset.rm);
        if (!confirm(`Remover "${e?.name}" da inicialização?`)) return;
        startupItems = await safe({ type: "remove_startup", id: b.dataset.rm }, "Removido");
        renderStartup();
      })
  );
}
$$("#startupSeg button").forEach(
  (b) =>
    (b.onclick = () => {
      $$("#startupSeg button").forEach((x) => x.classList.toggle("on", x === b));
      startupKind = b.dataset.k;
      renderStartup();
    })
);
$("#startupSearch").oninput = renderStartup;
$("#btnStartupRefresh").onclick = loadStartup;

// ---------- web ----------
async function loadWeb() {
  await refreshStatus();
  const s = status;
  if (s) {
    $("#webState").textContent = !s.web_protection
      ? "Desligado: nenhum site está sendo filtrado."
      : s.dns_active
      ? `${fmt.format(s.blocked_domains)} domínios bloqueados · ${fmt.format(s.today.ads)} anúncios e ${fmt.format(s.today.sites)} sites perigosos barrados hoje`
      : "Ligado, mas a porta 53 está ocupada por outro programa (ex.: hotspot do Windows).";
    renderUserDomains();
  }
  try {
    const lists = await call({ type: "list_lists" });
    renderLists(lists);
  } catch {}
  loadDnsLog();
}
function renderLists(lists) {
  $("#lists").innerHTML = lists
    .map(
      (l) => `<div class="listcard glass"><div class="top"><span class="cat ${l.category}">${l.category === "ameacas" ? "Ameaças" : "Anúncios"}</span><label class="switch"><input type="checkbox" data-list="${esc(l.id)}" ${l.enabled ? "checked" : ""}/><span></span></label></div><b>${esc(l.name)}</b><small>${l.domains ? fmt.format(l.domains) + " domínios" : l.enabled ? "baixando…" : "desligada"}</small></div>`
    )
    .join("");
  $$("[data-list]").forEach(
    (i) =>
      (i.onchange = async () => {
        const lists = await safe({ type: "set_list", id: i.dataset.list, enabled: i.checked });
        renderLists(lists);
        if (i.checked) safe({ type: "update_now" });
      })
  );
}
function renderUserDomains() {
  const s = status;
  const chips = [
    ...s.user_block.map((d) => `<span class="dchip block">⛔ ${esc(d)}<button data-forget="${esc(d)}">✕</button></span>`),
    ...s.user_allow.map((d) => `<span class="dchip allow">✓ ${esc(d)}<button data-forget="${esc(d)}">✕</button></span>`),
  ];
  $("#userDomains").innerHTML = chips.join("") || `<span class="muted">Nenhum ainda.</span>`;
  $$("[data-forget]").forEach((b) => (b.onclick = () => domainAct("forget_domain", b.dataset.forget)));
}
async function domainAct(type, domain) {
  if (!domain) return;
  await safe({ type, domain }, type === "block_domain" ? `⛔ ${esc(domain)} bloqueado` : type === "allow_domain" ? `✓ ${esc(domain)} liberado` : "Removido");
  $("#domInput").value = "";
  setTimeout(loadWeb, 300);
}
$("#btnBlock").onclick = () => domainAct("block_domain", $("#domInput").value.trim());
$("#btnAllow").onclick = () => domainAct("allow_domain", $("#domInput").value.trim());
$("#domInput").onkeydown = (e) => e.key === "Enter" && domainAct("block_domain", e.target.value.trim());

const VLABEL = { threat: "PERIGO", ad: "ANÚNCIO", allow: "OK" };
async function loadDnsLog() {
  if (page !== "web") return;
  try {
    const log = await call({ type: "recent_dns" });
    $("#dnsLog").innerHTML = log.length
      ? log
          .slice(0, 120)
          .map(
            (l) => `<li><span class="v ${l.verdict}">${VLABEL[l.verdict]}</span><span class="d">${esc(l.domain)}</span>${
              l.verdict === "allow" ? `<button data-b="${esc(l.domain)}">Bloquear</button>` : `<button data-a="${esc(l.domain)}">Liberar</button>`
            }</li>`
          )
          .join("")
      : `<li class="empty">Nenhuma consulta ainda.</li>`;
    $$("#dnsLog [data-b]").forEach((b) => (b.onclick = () => domainAct("block_domain", b.dataset.b)));
    $$("#dnsLog [data-a]").forEach((b) => (b.onclick = () => domainAct("allow_domain", b.dataset.a)));
  } catch {}
}
setInterval(() => page === "web" && !document.hidden && loadDnsLog(), 2500);

// ---------- quarentena ----------
async function loadQuarantine() {
  let list = [];
  try {
    list = await call({ type: "list_quarantine" });
  } catch {}
  $("#quarList").innerHTML = list.length
    ? list
        .map(
          (q, i) => `<li style="animation-delay:${i * 25}ms"><div class="kind red"><svg viewBox="0 0 24 24"><rect x="4" y="9" width="16" height="11" rx="2.5"/><path d="M8 9V7a4 4 0 0 1 8 0v2"/></svg></div>
          <div class="main"><b>${esc(q.threat)} · ${esc(baseName(q.original_path))}</b><p class="mono">${esc(q.original_path)}</p></div>
          <span class="tag">${bytes(q.size)} · ${new Date(q.when * 1000).toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" })}</span>
          <button class="btn small ghost" data-restore="${esc(q.id)}">Restaurar</button>
          <button class="btn small danger" data-del="${esc(q.id)}">Apagar</button></li>`
        )
        .join("")
    : `<li class="empty">Vazia 🎉 nada trancado aqui.</li>`;
  $$("[data-restore]").forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm("Restaurar esse arquivo? Só faça isso se tiver certeza que ele é seguro.")) return;
        const p = await safe({ type: "restore_quarantine", id: b.dataset.restore });
        toast(`Restaurado em <span class="mono">${esc(p)}</span>`);
        loadQuarantine();
        refreshStatus();
      })
  );
  $$("[data-del]").forEach(
    (b) =>
      (b.onclick = async () => {
        await safe({ type: "delete_quarantine", id: b.dataset.del }, "Apagado pra sempre 🗑️");
        loadQuarantine();
        refreshStatus();
      })
  );
}

// ---------- início ----------
(async () => {
  if (demo) {
    setConn(true);
    return;
  }
  const on = await invoke("connected");
  setConn(!!on);
})();
setInterval(() => connected && !document.hidden && refreshStatus(), 5000);

if (demo) {
  setTimeout(() => {
    Demo.emit("ezguard://event", { type: "updated", signatures: 1084233, domains: 412880 });
    Demo.emit("ezguard://event", { type: "site_blocked", domain: "login-nubank-seguro.xyz" });
    Demo.emit("ezguard://event", { type: "threat", path: "C:\\Users\\caio\\Downloads\\free-robux.exe", name: "Win.Trojan.Agent-1234", action: "processo encerrado e arquivo na quarentena" });
    if (location.hash === "#modal")
      Demo.emit("ezguard://event", { type: "suspicious", path: "C:\\Users\\caio\\AppData\\Local\\Temp\\x7f\\boleto.pdf.exe", reasons: ["extensão dupla (.pdf.exe) disfarçando um executável", "executável sem assinatura digital rodando de uma pasta temporária/oculta"] });
    const p = new URLSearchParams(location.search).get("page");
    if (p) go(p);
  }, 300);
}
