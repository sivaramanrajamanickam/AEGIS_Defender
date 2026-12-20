// AEGIS dashboard. All data is inserted with textContent (no innerHTML of scan data) to avoid self-XSS from hostile targets.
const $ = (s, r = document) => r.querySelector(s);
let TOKEN = sessionStorage.getItem("aegis_token") || "";
const el = (t, a = {}, ...kids) => { const e = document.createElement(t); for (const [k, v] of Object.entries(a)) k === "class" ? e.className = v : k.startsWith("on") ? e.addEventListener(k.slice(2), v) : e.setAttribute(k, v); for (const c of kids.flat()) e.append(c instanceof Node ? c : document.createTextNode(c ?? "")); return e; };
async function api(p, o = {}) { const r = await fetch("/api" + p, { ...o, headers: { Authorization: "Bearer " + TOKEN, "Content-Type": "application/json" } }); if (r.status === 401) { login(); throw new Error("auth"); } if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText); return r.json(); }
const TABS = { overview: "Overview", new: "New assessment", vulns: "Vulnerability explorer", coverage: "Coverage", tools: "Tool status", history: "History & reports" };
let tab = "overview", current = null, filters = { sev: "", q: "", ver: "" };
function nav() { const n = $("#nav"); n.replaceChildren(...Object.entries(TABS).map(([k, v]) => el("button", { class: k === tab ? "on" : "", onclick: () => { tab = k; render(); } }, v))); }
function login() { const m = $("#main"); m.replaceChildren(el("div", { class: "card" }, el("h3", {}, "Access token"), el("p", { class: "mu" }, "Enter the AEGIS_TOKEN shown in the server console."), el("input", { id: "tk", type: "password", style: "width:360px" }), " ", el("button", { class: "act", onclick: () => { TOKEN = $("#tk").value; sessionStorage.setItem("aegis_token", TOKEN); render(); } }, "Sign in"))); }
const sevb = s => el("span", { class: "sev " + s }, s);
async function render() { nav(); if (!TOKEN) return login(); try { await ({ overview, new: newScan, vulns, coverage, tools, history }[tab])(); } catch (e) { if (e.message !== "auth") $("#main").replaceChildren(el("div", { class: "card bad" }, "Error: " + e.message)); } }
async function overview() {
  const sc = await api("/scans"); const m = $("#main"); m.replaceChildren(el("h2", {}, "Overview"));
  if (!sc.length) return m.append(el("div", { class: "card" }, "No assessments yet. Start one under ‘New assessment’."));
  m.append(el("div", { class: "card" }, el("table", {}, el("tr", {}, ...["Target", "Profile", "Status", "Findings", ""].map(h => el("th", {}, h))), ...sc.slice(0, 10).map(s => el("tr", {}, el("td", {}, s.url), el("td", {}, s.profile), el("td", { class: s.status === "done" ? "ok" : "partial" }, s.status), el("td", {}, ...Object.entries(s.counts).map(([k, v]) => [sevb(k), " " + v + " "])), el("td", {}, el("button", { class: "act", onclick: () => { current = s.id; tab = "vulns"; render(); } }, "Open")))))));
}
async function newScan() {
  const m = $("#main"); const f = (id, lab, v = "", t = "text") => el("div", {}, el("label", {}, lab), el("input", { id, type: t, value: v, style: "width:100%" }));
  m.replaceChildren(el("h2", {}, "New assessment"), el("div", { class: "card" },
    el("p", { class: "mu" }, "Scans run only against targets you are authorised to test. Authorisation is recorded in the audit log and expires."),
    el("div", { class: "row" }, f("url", "Target URL (https://…)"), f("by", "Authorised by (client / contact)")),
    el("div", { class: "row" }, f("stmt", "Authorisation reference (e.g. email/contract ref + date)"), f("repo", "Source code path (optional, on server)")),
    el("div", { class: "row" }, el("div", {}, el("label", {}, "Profile"), el("select", { id: "prof" }, el("option", { value: "passive" }, "A – Passive (headers, TLS, DNS, JS)"), el("option", { value: "active_safe", selected: "" }, "B – Active safe (+exposed files, CORS, nuclei, nmap, ZAP baseline)"))),
      f("rps", "Max requests/second", "5", "number"), f("days", "Authorisation valid (days)", "7", "number"), f("excl", "Excluded paths (comma separated, e.g. /admin/*)")),
    el("p", {}, el("label", {}, el("input", { type: "checkbox", id: "off" }), " Offline (skip CISA KEV / EPSS lookups)")),
    el("button", { class: "act", onclick: async () => { try { const r = await api("/scans", { method: "POST", body: JSON.stringify({ url: $("#url").value, authorised_by: $("#by").value, statement: $("#stmt").value, profile: $("#prof").value, repo: $("#repo").value || null, max_rps: +$("#rps").value, days: +$("#days").value, exclude_paths: $("#excl").value.split(",").map(x => x.trim()).filter(Boolean), offline: $("#off").checked }) }); live(r.target_id); } catch (e) { alert(e.message); } } }, "Start assessment")));
}
async function live(tid) {
  const m = $("#main"); const log = el("pre", {}); m.replaceChildren(el("h2", {}, "Live scan progress"), el("div", { class: "card" }, log));
  const t = setInterval(async () => { const p = await api("/progress/" + tid); log.textContent = p.events.map(e => `[${e.tool}] ${e.msg}`).join("\n"); if (p.status === "done" || p.status === "failed") { clearInterval(t); current = p.scan_id; tab = "vulns"; render(); } }, 2000);
}
async function pickScan() { if (current) return current; const s = await api("/scans"); current = s[0]?.id; return current; }
async function vulns() {
  const id = await pickScan(); const m = $("#main"); if (!id) return m.replaceChildren(el("div", { class: "card" }, "No scans."));
  const d = await api("/scans/" + id); m.replaceChildren(el("h2", {}, "Vulnerability explorer – " + d.target));
  m.append(el("div", { class: "tiles" }, ...Object.entries(d.sev).map(([k, v]) => el("div", { class: "tile " + k }, el("b", {}, v), k))));
  if (d.attack_paths.length) m.append(el("div", { class: "card" }, el("h3", {}, "Attack paths"), ...d.attack_paths.map(p => el("div", {}, sevb(p.severity), " ", el("b", {}, p.name), el("div", { class: "mu" }, p.narrative)))));
  const ctl = el("div", { class: "card row" },
    el("div", {}, el("label", {}, "Severity"), el("select", { onchange: e => { filters.sev = e.target.value; draw(); } }, ...["", "critical", "high", "medium", "low", "info"].map(s => el("option", { value: s }, s || "all")))),
    el("div", {}, el("label", {}, "Verification"), el("select", { onchange: e => { filters.ver = e.target.value; draw(); } }, ...["", "confirmed", "likely", "needs_manual", "informational", "false_positive"].map(s => el("option", { value: s }, s || "all")))),
    el("div", {}, el("label", {}, "Search (title/asset/url/tool)"), el("input", { oninput: e => { filters.q = e.target.value.toLowerCase(); draw(); } })));
  const box = el("div", { class: "card" }); m.append(ctl, box);
  function draw() {
    const rows = d.findings.filter(f => (!filters.sev || f.severity === filters.sev) && (!filters.ver || f.verification === filters.ver) && (!filters.q || (f.title + f.asset + f.url + f.sources.join()).toLowerCase().includes(filters.q)));
    box.replaceChildren(el("div", { class: "mu" }, rows.length + " findings"), ...rows.map(f => el("details", {}, el("summary", {}, sevb(f.severity), " " + f.title + " ", el("span", { class: "mu" }, `priority ${f.priority} · ${f.verification} · ${f.sources.join(", ")}`)),
      el("p", {}, el("b", {}, "Where: "), f.url || f.asset), f.impact ? el("p", {}, el("b", {}, "Impact: "), f.impact) : "", f.evidence ? el("pre", {}, f.evidence) : "", f.remediation ? el("p", {}, el("b", {}, "Fix: "), f.remediation) : "", f.cve.length ? el("p", {}, "CVE: " + f.cve.join(", ")) : "", f.cwe.length ? el("p", {}, "CWE: " + f.cwe.join(", ")) : "")));
  } draw();
}
async function coverage() {
  const id = await pickScan(); const m = $("#main"); if (!id) return; const d = await api("/scans/" + id);
  m.replaceChildren(el("h2", {}, "Coverage – what was and was NOT tested"), el("div", { class: "card" }, d.coverage.summary),
    el("div", { class: "card" }, el("table", {}, el("tr", {}, ...["Capability", "Status", "Covered by", "Needs / note"].map(h => el("th", {}, h))), ...d.coverage.rows.map(r => el("tr", {}, el("td", {}, r.name), el("td", { class: r.status }, r.status.replace("_", " ")), el("td", {}, r.covered_by.join(", ") || "–"), el("td", {}, r.needs + " " + r.note + (r.detail && r.detail !== "ok" ? " [" + r.detail + "]" : "")))))));
}
async function tools() {
  const t = await api("/tools"); const m = $("#main");
  m.replaceChildren(el("h2", {}, "Tool management"), el("div", { class: "card" }, el("table", {}, el("tr", {}, ...["Tool", "State", "Licence", "Cost", "Integrated", "Notes"].map(h => el("th", {}, h))), ...t.map(x => el("tr", {}, el("td", {}, x.name), el("td", { class: x.operational ? "ok" : x.installed ? "bad" : "partial" }, x.operational ? "operational (" + x.mode + ")" : x.installed ? "installed but failing" : "not installed"), el("td", {}, x.licence), el("td", { class: x.free ? "ok" : "partial" }, x.cost), el("td", {}, x.adapter ? "yes" : "no"), el("td", {}, (x.alternative ? "use " + x.alternative + ". " : "") + x.notes))))));
}
async function history() {
  const s = await api("/scans"); const m = $("#main");
  m.replaceChildren(el("h2", {}, "History & reports"), el("div", { class: "card" }, el("table", {}, el("tr", {}, ...["Scan", "Target", "Status", "Reports"].map(h => el("th", {}, h))), ...s.map(x => el("tr", {}, el("td", {}, x.id), el("td", {}, x.url), el("td", {}, x.status), el("td", {}, ...["html", "json", "csv"].map(f => el("button", { class: "act", style: "margin-right:6px", onclick: async () => { const r = await fetch(`/api/scans/${x.id}/report.${f}`, { headers: { Authorization: "Bearer " + TOKEN } }); const b = URL.createObjectURL(await r.blob()); const a = el("a", { href: b, download: `aegis_${x.id}.${f}` }); document.body.append(a); a.click(); a.remove(); } }, f.toUpperCase()))))))));
}
render();
