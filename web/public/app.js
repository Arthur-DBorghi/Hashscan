"use strict";
// Painel do hashscan. Tudo roda no navegador: não há fetch nem servidor.
// O conteúdo é inserido sempre com textContent (caminhos de arquivo podem ter qualquer caractere).
// O histórico fica no IndexedDB deste navegador; nada vai para a nuvem.

const SEV = ["high", "medium", "low", "info", "unknown"];
const SEV_LABEL = { high: "Alta", medium: "Média", low: "Baixa", info: "Info", unknown: "?" };
const $ = (id) => document.getElementById(id);

let current = null;        // relatório na tela (normalizado)
let previous = null;       // scan anterior da mesma máquina e pasta (comparação)
let newPaths = new Set();  // arquivos com alerta novo em relação ao anterior
let activeSev = "all";     // "all", uma severidade ou "new"
let view = "list";         // "list" ou "folders"
const collapsed = new Set();

const SKIP_INFO = {
  "só na nuvem": "Arquivo do OneDrive (ou outra nuvem) que não está baixado. Não foi lido para não forçar o download.",
  "sem acesso": "O sistema negou a leitura: arquivo protegido do Windows ou de outro usuário.",
  "erro de leitura": "O arquivo estava em uso ou travado por outro programa.",
  "maior que o limite": "Maior que o limite definido com --max-size.",
  "link simbólico": "Atalho de sistema. Não é seguido para não sair da pasta nem entrar em loop.",
  "YARA falhou": "As regras YARA não terminaram a tempo (10 s) ou deram erro. O hash e as heurísticas foram verificados mesmo assim.",
  "heurística falhou": "Não foi possível ler o começo do arquivo para as heurísticas.",
};

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return node;
}

// --- leitura ---------------------------------------------------------------
async function decodeFragment(b64url) {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  return JSON.parse(await new Response(stream).text());
}

const reasonKey = (reason) => String(reason || "").split(" (")[0];

// Aceita o resumo do agente (flagged) ou o relatório completo do CLI (files).
// Guarda só o necessário (o relatório do CLI pode ter milhares de arquivos limpos).
function normalize(data) {
  if (!data || data.tool !== "hashscan" || !data.summary) {
    throw new Error("Isso não parece um relatório do hashscan.");
  }
  const flagged = data.flagged ?? (data.files || []).filter((f) => f.findings && f.findings.length);
  const skipped = data.skipped || [];
  let byReason = data.skipped_by_reason;
  if (!byReason) {
    byReason = {};
    for (const s of skipped) byReason[reasonKey(s.reason)] = (byReason[reasonKey(s.reason)] || 0) + 1;
  }
  const generated_at = data.generated_at || new Date().toISOString();
  return {
    id: data.id || `${data.host || "?"}|${data.root || "?"}|${generated_at}`,
    tool: "hashscan", version: data.version, example: !!data.example,
    generated_at, host: data.host || "", root: data.root || "", elapsed_s: data.elapsed_s,
    summary: data.summary, flagged, truncated: data.truncated || 0,
    skipped_by_reason: byReason, skipped: skipped.slice(0, 100),
  };
}

function topSeverity(file) {
  return file.findings.map((f) => f.severity || "unknown")
    .sort((a, b) => SEV.indexOf(a) - SEV.indexOf(b))[0];
}

function formatSize(n) {
  if (n == null) return "–";
  const u = ["B", "KB", "MB", "GB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}

const fmtDate = (iso) => (iso ? new Date(iso).toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" }) : "");
const findingKeys = (f) => f.findings.map((x) => `${f.path}|${x.type === "hash" ? "hash" : x.rule}`);
const folderOf = (path) => { const i = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/")); return i > 0 ? path.slice(0, i) : path; };
const fileName = (path) => path.slice(folderOf(path).length + 1) || path;

// --- histórico (IndexedDB) ---------------------------------------------------
const store = {
  db: null,
  enabled() {
    try { return localStorage.getItem("hashscan.history") !== "off"; } catch { return true; }
  },
  setEnabled(on) {
    try { localStorage.setItem("hashscan.history", on ? "on" : "off"); } catch { /* sem armazenamento */ }
  },
  async open() {
    if (this.db) return this.db;
    if (!("indexedDB" in window)) return null;
    this.db = await new Promise((resolve) => {
      try {
        const req = indexedDB.open("hashscan", 1);
        req.onupgradeneeded = () => req.result.createObjectStore("reports", { keyPath: "id" });
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
      } catch { resolve(null); }
    });
    return this.db;
  },
  async tx(mode, fn) {
    const db = await this.open();
    if (!db) return null;
    return new Promise((resolve) => {
      const t = db.transaction("reports", mode);
      const req = fn(t.objectStore("reports"));
      t.oncomplete = () => resolve(req ? req.result : null);
      t.onerror = () => resolve(null);
    });
  },
  put(r) { return this.tx("readwrite", (s) => s.put({ ...r, saved_at: new Date().toISOString() })); },
  async all() {
    const list = (await this.tx("readonly", (s) => s.getAll())) || [];
    return list.sort((a, b) => (b.generated_at || "").localeCompare(a.generated_at || ""));
  },
  get(id) { return this.tx("readonly", (s) => s.get(id)); },
  remove(id) { return this.tx("readwrite", (s) => s.delete(id)); },
  clear() { return this.tx("readwrite", (s) => s.clear()); },
};

// --- confiáveis (localStorage, só neste navegador) ------------------------------
const trusted = {
  key: "hashscan.trusted",
  all() {
    try { return JSON.parse(localStorage.getItem(this.key) || "{}"); } catch { return {}; }
  },
  save(map) {
    try { localStorage.setItem(this.key, JSON.stringify(map)); } catch { /* sem armazenamento */ }
  },
  has(sha) { return !!sha && sha in this.all(); },
  add(f) {
    const map = this.all();
    map[f.sha256] = { sha256: f.sha256, path: f.path,
      rules: f.findings.filter((x) => x.type !== "hash").map((x) => x.rule || x.type),
      added_at: new Date().toISOString() };
    this.save(map);
  },
  remove(sha) { const map = this.all(); delete map[sha]; this.save(map); },
};

// Hash de malware conhecido nunca pode ser marcado como confiável.
const canTrust = (f) => !!f.sha256 && !f.findings.some((x) => x.type === "hash");
const isTrusted = (f) => canTrust(f) && trusted.has(f.sha256);
const visibleFlagged = () => current.flagged.filter((f) => !isTrusted(f));

async function findPrevious(report) {
  if (report.example) return window.HASHSCAN_EXEMPLO_ANTERIOR ? normalize(window.HASHSCAN_EXEMPLO_ANTERIOR) : null;
  const list = await store.all();
  return list.find((r) => r.id !== report.id && r.host === report.host && r.root === report.root
    && (r.generated_at || "") < (report.generated_at || "")) || null;
}

// --- desenho ---------------------------------------------------------------
async function show(data, { save = true } = {}) {
  current = normalize(data);
  activeSev = "all";
  collapsed.clear();
  showSection("report");
  $("example-banner").hidden = !current.example;
  $("error").hidden = true;

  const s = current.summary;
  const root = current.root || "relatório";
  $("r-root").textContent = root === "~" ? "Pasta do usuário (~)" : root;
  $("r-sub").textContent = [current.host && `Máquina: ${current.host}`, fmtDate(current.generated_at),
    current.version && `hashscan ${current.version}`].filter(Boolean).join(" · ");
  $("c-scanned").textContent = s.scanned.toLocaleString("pt-BR");
  $("c-flagged").textContent = s.flagged.toLocaleString("pt-BR");
  $("c-flagged").classList.toggle("alert", s.flagged > 0);
  $("c-skipped").textContent = s.skipped.toLocaleString("pt-BR");
  $("c-time").textContent = current.elapsed_s != null ? `${current.elapsed_s.toFixed(1)} s` : "–";

  $("truncated").hidden = !current.truncated;
  $("truncated").textContent = current.truncated
    ? `Mostrando ${current.flagged.length} de ${current.flagged.length + current.truncated} suspeitos. O relatório completo está no seu computador.`
    : "";

  previous = await findPrevious(current);
  renderCompare();
  renderChips();
  renderSkipped();
  renderTrusted();
  $("search").value = "";
  render();

  if (save && !current.example && store.enabled()) {
    await store.put(current);
    renderRecent();
  }
  $("saved-note").textContent = current.example
    ? "🔒 Exemplo: nada é guardado."
    : store.enabled()
      ? "🔒 Este relatório ficou guardado só neste navegador (histórico local). Nada vai para a nuvem."
      : "🔒 Histórico desligado: recarregar a página limpa o painel. Nada vai para a nuvem.";
}

function renderCompare() {
  const box = $("compare");
  newPaths = new Set();
  if (!previous) { box.hidden = true; return; }
  const before = new Set(previous.flagged.flatMap(findingKeys));
  for (const f of current.flagged) if (findingKeys(f).some((k) => !before.has(k))) newPaths.add(f.path);
  const nowPaths = new Set(current.flagged.map((f) => f.path));
  const resolved = previous.flagged.filter((f) => !nowPaths.has(f.path));

  const parts = [];
  parts.push(newPaths.size ? `${newPaths.size} com alerta novo` : "nenhum alerta novo");
  parts.push(resolved.length ? `${resolved.length} que não aparece${resolved.length > 1 ? "m" : ""} mais` : "nenhum resolvido");
  const children = [
    el("strong", {}, `Comparado com o scan de ${fmtDate(previous.generated_at)}: `), parts.join(" · "), "."];
  if (resolved.length) {
    children.push(el("details", { class: "resolved" },
      el("summary", {}, "Ver os que não aparecem mais"),
      el("ul", {}, ...resolved.map((f) => el("li", {}, f.path,
        el("span", { class: "muted" }, ` — ${f.findings.map(ruleTitle).join(", ")}`))))));
  }
  box.replaceChildren(...children);
  box.hidden = false;
}

function renderChips() {
  const counts = {};
  const list = visibleFlagged();
  for (const f of list) counts[topSeverity(f)] = (counts[topSeverity(f)] || 0) + 1;
  const chips = $("filters");
  chips.replaceChildren();
  const addChip = (key, label, cls = "") => chips.append(el("button", {
    class: `chip ${cls}`, type: "button", "aria-pressed": String(key === activeSev),
    onclick: (e) => {
      activeSev = key;
      for (const c of chips.children) c.setAttribute("aria-pressed", String(c === e.currentTarget));
      render();
    },
  }, label));
  if (activeSev !== "all" && activeSev !== "new" && !counts[activeSev]) activeSev = "all";
  addChip("all", `Todos (${list.length})`);
  const nNew = list.filter((f) => newPaths.has(f.path)).length;
  if (nNew) addChip("new", `Novos (${nNew})`, "chip-new");
  for (const k of SEV) if (counts[k]) addChip(k, `${SEV_LABEL[k]} (${counts[k]})`);
}

function renderSkipped() {
  const entries = Object.entries(current.skipped_by_reason || {}).sort((a, b) => b[1] - a[1]);
  const box = $("skipped-box");
  box.hidden = entries.length === 0;
  if (!entries.length) return;
  const total = entries.reduce((n, [, c]) => n + c, 0);
  $("skipped-title").textContent = `Ignorados (${total.toLocaleString("pt-BR")}): por que alguns arquivos não foram analisados`;
  $("skipped-reasons").replaceChildren(...entries.map(([reason, n]) => el("li", {},
    el("strong", {}, `${reason}: ${n.toLocaleString("pt-BR")}`),
    el("span", { class: "muted" }, ` — ${SKIP_INFO[reason] || "Motivo registrado pelo hashscan."}`))));
  const sample = current.skipped || [];
  $("skipped-sample-wrap").hidden = sample.length === 0;
  $("skipped-sample-title").textContent = sample.length < total
    ? `Exemplos (${sample.length} de ${total.toLocaleString("pt-BR")})` : "Arquivos";
  $("skipped-sample").replaceChildren(...sample.map((s) => el("li", {}, s.path,
    el("span", { class: "muted" }, ` — ${s.reason}`))));
}

function fileRow(f) {
  const sev = topSeverity(f);
  const reasons = f.findings.map((x) => el("span", { class: "reason" },
    el("button", { class: "rule-btn", type: "button", title: "O que é isso?",
      onclick: () => explain(x) }, ruleTitle(x)),
    el("span", { class: "rule" }, ` ${x.rule || "hash"}`)));
  const copy = el("button", { class: "copy", type: "button", title: "Copiar SHA-256",
    onclick: (e) => { navigator.clipboard?.writeText(f.sha256); e.currentTarget.textContent = "copiado"; } }, "copiar");
  const isNew = newPaths.has(f.path);
  const vt = current.example ? "" : el("a", {
    class: "copy vt", href: `https://www.virustotal.com/gui/file/${encodeURIComponent(f.sha256)}`,
    target: "_blank", rel: "noopener noreferrer", title: "Procurar este SHA-256 no VirusTotal",
    onclick: (e) => { if (!confirmVirusTotal()) e.preventDefault(); } }, "VirusTotal ↗");
  const trustBtn = canTrust(f)
    ? el("button", { class: "btn ghost small-btn", type: "button",
        title: "Parar de alertar sobre este arquivo (só neste navegador; exporte para o agente)",
        onclick: () => { trusted.add(f); refreshTrusted(); $("trusted-box").open = true; } }, "Confiável")
    : el("span", { class: "muted small", title: "Hash de malware conhecido não pode ser marcado como confiável" }, "—");
  return el("tr", { class: isNew ? "is-new" : "" },
    el("td", {}, el("span", { class: `sev ${sev}` }, SEV_LABEL[sev] || sev),
      isNew ? el("span", { class: "badge-new" }, "novo") : ""),
    el("td", { class: "path" }, view === "folders" ? fileName(f.path) : f.path),
    el("td", {}, ...reasons),
    el("td", {}, formatSize(f.size)),
    el("td", { class: "hash", title: f.sha256 },
      el("span", { class: "hash-short" }, `${(f.sha256 || "").slice(0, 12)}…`),
      el("span", { class: "hash-full" }, f.sha256 || ""), copy, vt),
    el("td", { class: "no-print actions-cell" }, trustBtn));
}

function render() {
  const q = $("search").value.trim().toLowerCase();
  const bySev = (a, b) => SEV.indexOf(topSeverity(a)) - SEV.indexOf(topSeverity(b));
  const list = visibleFlagged()
    .filter((f) => activeSev === "all" || (activeSev === "new" ? newPaths.has(f.path) : topSeverity(f) === activeSev))
    .filter((f) => !q || f.path.toLowerCase().includes(q) ||
      f.findings.some((x) => `${x.rule || ""} ${x.detail || ""} ${ruleTitle(x)}`.toLowerCase().includes(q)))
    .sort(bySev);

  const any = visibleFlagged().length > 0;
  $("ok").hidden = any;
  $("ok").textContent = current.flagged.length && !any
    ? "✓ Nenhum alerta além dos marcados como confiáveis."
    : "✓ Nenhum arquivo suspeito encontrado.";
  $("table").hidden = !any;
  $("view-toggle").hidden = !any;
  for (const b of $("view-toggle").children) b.setAttribute("aria-pressed", String(b.dataset.view === view));

  if (view === "list") {
    $("rows").replaceChildren(...list.map(fileRow));
    return;
  }
  // Por pasta: grupos ordenados pela severidade mais alta e depois pela quantidade.
  const groups = new Map();
  for (const f of list) {
    const d = folderOf(f.path);
    if (!groups.has(d)) groups.set(d, []);
    groups.get(d).push(f);
  }
  const ordered = [...groups.entries()].sort((a, b) =>
    SEV.indexOf(topSeverity(a[1][0])) - SEV.indexOf(topSeverity(b[1][0])) || b[1].length - a[1].length);
  const rows = [];
  for (const [dir, files] of ordered) {
    const sev = topSeverity(files[0]);
    const open = !collapsed.has(dir);
    rows.push(el("tr", { class: "group" }, el("td", { colspan: "6" },
      el("button", { class: "group-btn", type: "button", "aria-expanded": String(open),
        onclick: () => { open ? collapsed.add(dir) : collapsed.delete(dir); render(); } },
        el("span", { class: "caret" }, open ? "▾" : "▸"),
        el("span", { class: "group-path" }, dir),
        el("span", { class: "group-count" }, `${files.length} arquivo${files.length > 1 ? "s" : ""}`),
        el("span", { class: `sev ${sev}` }, SEV_LABEL[sev] || sev)))));
    if (open) rows.push(...files.map(fileRow));
  }
  $("rows").replaceChildren(...rows);
}

function refreshTrusted() {
  renderChips();
  renderTrusted();
  render();
}

function renderTrusted() {
  const here = current.flagged.filter(isTrusted);
  const all = Object.values(trusted.all());
  const box = $("trusted-box");
  box.hidden = all.length === 0;
  if (!all.length) return;
  $("trusted-title").textContent = `Marcados como confiáveis (${all.length}` +
    (here.length !== all.length ? `; ${here.length} neste relatório)` : ")");
  $("trusted-list").replaceChildren(...all.map((t) => el("li", {}, t.path || t.sha256,
    el("span", { class: "muted" }, ` — ${t.sha256.slice(0, 12)}… `),
    el("button", { class: "copy", type: "button", onclick: () => { trusted.remove(t.sha256); refreshTrusted(); } }, "desfazer"))));
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const safeName = (s) => String(s || "").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "relatorio";
const stamp = () => (current.generated_at || new Date().toISOString()).slice(0, 16).replace(/[:T]/g, "-");

function exportTrusted() {
  const data = { tool: "hashscan", type: "allowlist", version: 1, exported_at: new Date().toISOString(),
    entries: Object.values(trusted.all()) };
  download("hashscan-confiaveis.json", JSON.stringify(data, null, 2), "application/json");
}

// CSV com ";" e BOM: abre direto no Excel em português, com acentos certos.
function exportCsv() {
  const cell = (v) => {
    let t = String(v ?? "");
    if (/^[=+\-@]/.test(t)) t = `'${t}`;  // evita que o Excel trate um nome de arquivo como fórmula
    return /[";\n\r]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
  };
  const head = ["severidade", "novo", "confiavel", "arquivo", "pasta", "regras", "motivos", "tamanho_bytes", "sha256"];
  const lines = [head.join(";")];
  for (const f of [...current.flagged].sort((a, b) => SEV.indexOf(topSeverity(a)) - SEV.indexOf(topSeverity(b)))) {
    lines.push([SEV_LABEL[topSeverity(f)] || topSeverity(f), newPaths.has(f.path) ? "sim" : "não",
      isTrusted(f) ? "sim" : "não", fileName(f.path), folderOf(f.path),
      f.findings.map((x) => x.rule || x.type).join(" | "), f.findings.map((x) => x.detail || "").join(" | "),
      f.size ?? "", f.sha256].map(cell).join(";"));
  }
  download(`hashscan-${safeName(current.host)}-${stamp()}.csv`, "\ufeff" + lines.join("\r\n"), "text/csv;charset=utf-8");
}

function confirmVirusTotal() {
  try { if (sessionStorage.getItem("hashscan.vt") === "ok") return true; } catch { /* segue */ }
  const ok = confirm("Abrir o VirusTotal com o SHA-256 deste arquivo?\n\n" +
    "O hash sai deste navegador e vai para o VirusTotal (Google). O arquivo em si não é enviado. " +
    "Esta pergunta não aparece de novo até você fechar a aba.");
  if (ok) { try { sessionStorage.setItem("hashscan.vt", "ok"); } catch { /* segue */ } }
  return ok;
}

// --- histórico na tela ------------------------------------------------------------
function historyRow(r, compact = false) {
  const sev = r.summary.by_severity || {};
  const sevText = SEV.filter((k) => sev[k]).map((k) => `${sev[k]} ${SEV_LABEL[k].toLowerCase()}`).join(", ");
  const open = el("button", { class: "btn ghost small-btn", type: "button",
    onclick: async () => show(await store.get(r.id), { save: false }) }, "Abrir");
  const cells = [
    el("td", {}, fmtDate(r.generated_at)),
    el("td", { class: "path" }, r.root === "~" ? "Pasta do usuário (~)" : r.root),
    el("td", {}, r.host),
    el("td", {}, `${r.summary.flagged} suspeito${r.summary.flagged === 1 ? "" : "s"}`,
      sevText ? el("span", { class: "muted small" }, ` (${sevText})`) : ""),
  ];
  const actions = [open];
  if (!compact) {
    actions.push(el("button", { class: "btn ghost small-btn danger", type: "button",
      onclick: async () => { await store.remove(r.id); renderHistory(); renderRecent(); } }, "Apagar"));
  }
  return el("tr", {}, ...cells, el("td", { class: "actions-cell" }, ...actions));
}

async function renderRecent() {
  const list = (await store.all()).slice(0, 5);
  $("recent").hidden = list.length === 0;
  $("recent-rows").replaceChildren(...list.map((r) => historyRow(r, true)));
}

async function renderHistory() {
  const list = await store.all();
  $("history-empty").hidden = list.length > 0;
  $("history-table").hidden = list.length === 0;
  $("history-clear").hidden = list.length === 0;
  $("history-rows").replaceChildren(...list.map((r) => historyRow(r)));
  $("history-toggle").checked = store.enabled();
}

function showSection(name) {
  for (const id of ["empty", "report", "history-view"]) $(id).hidden = id !== name;
}

// --- explicação das regras -------------------------------------------------
function ruleKey(finding) {
  return finding.type === "hash" ? "hash" : (finding.rule || "");
}

function ruleTitle(finding) {
  const info = (window.HASHSCAN_REGRAS || {})[ruleKey(finding)];
  return info ? info.titulo : (finding.detail || finding.rule || finding.type);
}

function explain(finding) {
  const info = (window.HASHSCAN_REGRAS || {})[ruleKey(finding)] || {
    titulo: finding.rule || "Regra personalizada",
    procura: "Regra que não faz parte das regras embutidas do hashscan (provavelmente adicionada com --rules).",
    falso: "Depende de como a regra foi escrita.",
    fazer: "Veja o arquivo .yar da regra para entender o que ela procura.",
  };
  const sev = finding.severity || "unknown";
  $("rd-sev").className = `sev ${sev}`;
  $("rd-sev").textContent = SEV_LABEL[sev] || sev;
  $("rd-title").textContent = info.titulo;
  $("rd-rule").textContent = ruleKey(finding) || finding.type;
  $("rd-procura").textContent = info.procura;
  $("rd-falso").textContent = info.falso;
  $("rd-fazer").textContent = info.fazer;
  $("rd-detail").textContent = finding.detail ? `Neste arquivo: ${finding.detail}` : "";
  $("rule-dialog").showModal();
}

function showExample() {
  if (!window.HASHSCAN_EXEMPLO) return;
  history.replaceState(null, "", `${location.pathname}#exemplo`);
  show(window.HASHSCAN_EXEMPLO, { save: false });
}

function fail(err) {
  $("error").hidden = false;
  $("error").textContent = `Não consegui abrir o relatório: ${err.message || err}`;
}

async function readFile(file) {
  try { await show(JSON.parse(await file.text())); } catch (e) { fail(e); }
}

// --- eventos ---------------------------------------------------------------
document.addEventListener("DOMContentLoaded", async () => {
  $("search").addEventListener("input", () => current && render());
  for (const b of document.querySelectorAll("[data-exemplo]")) b.addEventListener("click", showExample);
  for (const b of $("view-toggle").children) {
    b.addEventListener("click", () => { view = b.dataset.view; render(); });
  }
  $("card-skipped").addEventListener("click", () => {
    if ($("skipped-box").hidden) return;
    $("skipped-box").open = true;
    $("skipped-box").scrollIntoView({ behavior: "smooth", block: "start" });
  });
  $("export-csv").addEventListener("click", () => current && exportCsv());
  $("print").addEventListener("click", () => window.print());
  $("trusted-export").addEventListener("click", exportTrusted);
  $("trusted-clear").addEventListener("click", () => {
    if (!confirm("Limpar a lista de confiáveis deste navegador?")) return;
    trusted.save({}); current && refreshTrusted();
  });
  // Na impressão, abre os blocos recolhidos e mostra todas as pastas.
  let reopen = [];
  window.addEventListener("beforeprint", () => {
    reopen = [...document.querySelectorAll("#report details:not([open])")];
    for (const d of reopen) d.open = true;
    if (collapsed.size) { reopen.collapsed = new Set(collapsed); collapsed.clear(); render(); }
  });
  window.addEventListener("afterprint", () => {
    for (const d of reopen) d.open = false;
    if (reopen.collapsed) { for (const c of reopen.collapsed) collapsed.add(c); render(); }
  });
  $("open-history").addEventListener("click", () => { showSection("history-view"); renderHistory(); });
  $("history-back").addEventListener("click", () => showSection(current ? "report" : "empty"));
  $("history-toggle").addEventListener("change", (e) => store.setEnabled(e.target.checked));
  $("history-clear").addEventListener("click", async () => {
    if (!confirm("Apagar todo o histórico guardado neste navegador?")) return;
    await store.clear(); renderHistory(); renderRecent();
  });
  $("rule-dialog").addEventListener("click", (e) => {  // clicar fora fecha
    if (e.target === e.currentTarget) e.currentTarget.close();
  });
  $("file").addEventListener("change", (e) => e.target.files[0] && readFile(e.target.files[0]));

  let depth = 0;
  window.addEventListener("dragenter", (e) => { e.preventDefault(); depth++; $("dropzone").hidden = false; });
  window.addEventListener("dragleave", () => { if (--depth <= 0) { depth = 0; $("dropzone").hidden = true; } });
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => {
    e.preventDefault(); depth = 0; $("dropzone").hidden = true;
    const f = e.dataTransfer.files[0];
    if (f) readFile(f);
  });

  renderRecent();
  // O agente pode abrir o painel numa aba que já estava aberta: aí só o # muda.
  window.addEventListener("hashchange", handleHash);
  handleHash();
});

async function handleHash() {
  if (location.hash === "#exemplo") { showExample(); return; }
  const m = location.hash.match(/^#r=([A-Za-z0-9_-]+)$/);
  if (m) {
    // Tira os dados do endereço assim que forem lidos.
    history.replaceState(null, "", location.pathname);
    try { await show(await decodeFragment(m[1])); } catch (e) { fail(e); }
  }
}
