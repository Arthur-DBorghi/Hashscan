"use strict";
// Painel do hashscan. Tudo roda no navegador: não há fetch nem servidor.
// O conteúdo é inserido sempre com textContent (caminhos de arquivo podem ter qualquer caractere).

const SEV = ["high", "medium", "low", "info", "unknown"];
const SEV_LABEL = { high: "Alta", medium: "Média", low: "Baixa", info: "Info", unknown: "?" };
const $ = (id) => document.getElementById(id);
let current = null;
let activeSev = "all";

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

// Aceita o resumo do agente (flagged) ou o relatório completo do CLI (files).
function normalize(data) {
  if (!data || data.tool !== "hashscan" || !data.summary) {
    throw new Error("Isso não parece um relatório do hashscan.");
  }
  const flagged = data.flagged ?? (data.files || []).filter((f) => f.findings && f.findings.length);
  return { ...data, flagged, truncated: data.truncated || 0 };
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

// --- desenho ---------------------------------------------------------------
function show(data) {
  current = normalize(data);
  activeSev = "all";
  $("example-banner").hidden = !current.example;
  $("error").hidden = true;
  $("empty").hidden = true;
  $("report").hidden = false;

  const s = current.summary;
  const root = current.root || "relatório";
  $("r-root").textContent = root === "~" ? "Pasta do usuário (~)" : root;
  const when = current.generated_at ? new Date(current.generated_at).toLocaleString("pt-BR") : "";
  $("r-sub").textContent = [current.host && `Máquina: ${current.host}`, when,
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

  const counts = {};
  for (const f of current.flagged) counts[topSeverity(f)] = (counts[topSeverity(f)] || 0) + 1;
  const chips = $("filters");
  chips.replaceChildren();
  const addChip = (key, label) => chips.append(el("button", {
    class: "chip", type: "button", "aria-pressed": String(key === activeSev),
    onclick: (e) => {
      activeSev = key;
      for (const c of chips.children) c.setAttribute("aria-pressed", String(c === e.currentTarget));
      render();
    },
  }, label));
  addChip("all", `Todos (${current.flagged.length})`);
  for (const k of SEV) if (counts[k]) addChip(k, `${SEV_LABEL[k]} (${counts[k]})`);

  $("search").value = "";
  render();
}

function render() {
  const q = $("search").value.trim().toLowerCase();
  const list = current.flagged
    .filter((f) => activeSev === "all" || topSeverity(f) === activeSev)
    .filter((f) => !q || f.path.toLowerCase().includes(q) ||
      f.findings.some((x) => `${x.rule || ""} ${x.detail || ""}`.toLowerCase().includes(q)))
    .sort((a, b) => SEV.indexOf(topSeverity(a)) - SEV.indexOf(topSeverity(b)));

  $("ok").hidden = current.flagged.length > 0;
  $("table").hidden = current.flagged.length === 0;
  const rows = list.map((f) => {
    const sev = topSeverity(f);
    const reasons = f.findings.map((x) => el("span", { class: "reason" },
      el("button", { class: "rule-btn", type: "button", title: "O que é isso?",
        onclick: () => explain(x) }, ruleTitle(x)),
      el("span", { class: "rule" }, ` ${x.rule || "hash"}`)));
    const copy = el("button", { class: "copy", type: "button", title: "Copiar SHA-256",
      onclick: (e) => { navigator.clipboard?.writeText(f.sha256); e.currentTarget.textContent = "copiado"; } }, "copiar");
    return el("tr", {},
      el("td", {}, el("span", { class: `sev ${sev}` }, SEV_LABEL[sev] || sev)),
      el("td", { class: "path" }, f.path),
      el("td", {}, ...reasons),
      el("td", {}, formatSize(f.size)),
      el("td", { class: "hash", title: f.sha256 }, `${(f.sha256 || "").slice(0, 12)}…`, copy));
  });
  $("rows").replaceChildren(...rows);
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
  show(window.HASHSCAN_EXEMPLO);
}

function fail(err) {
  $("error").hidden = false;
  $("error").textContent = `Não consegui abrir o relatório: ${err.message || err}`;
}

async function readFile(file) {
  try { show(JSON.parse(await file.text())); } catch (e) { fail(e); }
}

// --- eventos ---------------------------------------------------------------
document.addEventListener("DOMContentLoaded", async () => {
  $("search").addEventListener("input", () => current && render());
  for (const b of document.querySelectorAll("[data-exemplo]")) b.addEventListener("click", showExample);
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

  if (location.hash === "#exemplo") showExample();
  const m = location.hash.match(/^#r=([A-Za-z0-9_-]+)$/);
  if (m) {
    // Tira os dados do endereço (e do histórico) assim que forem lidos.
    history.replaceState(null, "", location.pathname);
    try { show(await decodeFragment(m[1])); } catch (e) { fail(e); }
  }
});
