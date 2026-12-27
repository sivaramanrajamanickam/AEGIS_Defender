// AEGIS dashboard. Scan data is inserted with textContent only (never innerHTML): a hostile target cannot script the dashboard.
const $ = (s, r = document) => r.querySelector(s);
let TOKEN = sessionStorage.getItem("aegis_token") || "";
const store = { get: (k, d) => { try { return localStorage.getItem(k) || d; } catch { return d; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch { } } };
const el = (t, a = {}, ...kids) => { const e = document.createElement(t); for (const [k, v] of Object.entries(a)) k === "class" ? e.className = v : k.startsWith("on") ? e.addEventListener(k.slice(2), v) : e.setAttribute(k, v); for (const c of kids.flat()) if (c !== null && c !== undefined && c !== false) e.append(c instanceof Node ? c : document.createTextNode(c)); return e; };
async function api(p, o = {}) { const r = await fetch("/api" + p, { ...o, headers: { Authorization: "Bearer " + TOKEN, "Content-Type": "application/json" } }); if (r.status === 401) { login(); throw new Error("auth"); } if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText); return r.json(); }
const sevb = s => el("span", { class: "sev " + s }, s);
const TABS = { scans: "Assessments", new: "New assessment", host: "Computer audit", own: "My website's files", fix: "Fix list", coverage: "What was tested", intel: "New threats", tools: "Tools" };
let tab = "scans", current = null, F = { sev: "", status: "open", q: "" };
const STACKS = [["nginx", "Nginx"], ["apache", "Apache"], ["iis", "IIS"], ["node", "Node.js"], ["php", "PHP"], ["wordpress", "WordPress"], ["cloudflare", "Cloudflare"], ["dns", "DNS"], ["general", "Other / commands"]];
const STATUS = { open: "To do", in_progress: "In progress", fixed: "Fixed", accepted_risk: "Accepted risk" };

function nav() { $("#nav").replaceChildren(...Object.entries(TABS).map(([k, v]) => el("button", { class: k === tab ? "on" : "", onclick: () => { tab = k; render(); } }, v))); }
function login() { $("#main").replaceChildren(el("div", { class: "card" }, el("h3", {}, "Sign in"), el("p", { class: "mu" }, "Enter the AEGIS_TOKEN shown in the server console."), el("input", { id: "tk", type: "password", style: "width:340px" }), " ", el("button", { class: "act", onclick: () => { TOKEN = $("#tk").value; sessionStorage.setItem("aegis_token", TOKEN); render(); } }, "Sign in"))); }
async function render() { nav(); if (!TOKEN) return login(); try { await ({ scans, new: newScan, host: hostAudit, own: ownCheck, fix, coverage, intel, tools }[tab])(); } catch (e) { if (e.message !== "auth") $("#main").replaceChildren(el("div", { class: "card bad" }, "Error: " + e.message)); } }
function copyBtn(text) { const b = el("button", { class: "ghost copy", onclick: async e => { e.stopPropagation(); try { await navigator.clipboard.writeText(text); b.textContent = "Copied ✓"; } catch { b.textContent = "Select & copy manually"; } setTimeout(() => b.textContent = "Copy", 1800); } }, "Copy"); return b; }
async function download(url, name) { const r = await fetch(url, { headers: { Authorization: "Bearer " + TOKEN } }); const b = URL.createObjectURL(await r.blob()); const a = el("a", { href: b, download: name }); document.body.append(a); a.click(); a.remove(); }
async function openReport(id, client) { const r = await fetch(`/api/scans/${id}/report.html${client ? "?client=true" : ""}`, { headers: { Authorization: "Bearer " + TOKEN } }); const u = URL.createObjectURL(new Blob([await r.text()], { type: "text/html" })); window.open(u, "_blank"); }

// ---------- Assessments -------------------------------------------------------------------
async function scans() {
  const sc = await api("/scans"); const m = $("#main"); m.replaceChildren(el("h2", {}, "Assessments"));
  if (!sc.length) return m.append(el("div", { class: "card start" }, el("h3", {}, "Start here"), el("p", {}, "No assessments yet. Click ‘New assessment’, enter the client's site and your authorisation reference, and AEGIS will check the common weaknesses and tell you exactly how to fix each one.")));
  m.append(...sc.map(s => el("div", { class: "card" }, el("div", { class: "row" }, el("div", {}, el("b", {}, s.url), el("div", { class: "mu" }, `${s.profile} · ${new Date(s.started * 1000).toLocaleString()} · ${s.status}`)),
    el("div", {}, ...Object.entries(s.counts).map(([k, v]) => [sevb(k), ` ${v}  `])), el("div", { style: "flex:0" }, el("button", { class: "act", onclick: () => { current = s.id; tab = "fix"; render(); } }, "Open fix list →"))))));
}

// ---------- Computer audit ------------------------------------------------------------------
async function hostAudit() {
  const m = $("#main"), f = (id, lab, v = "", ph = "") => el("div", {}, el("label", {}, lab), el("input", { id, value: v, placeholder: ph, style: "width:100%" }));
  const go = async (report) => { try { const r = await api("/host/audit", { method: "POST", body: JSON.stringify({ authorised_by: $("#hby").value || "self", statement: $("#hst").value || "Audit of own computer by its owner", check_updates: $("#hup").checked, malware_path: $("#hmp").value || null, report }) }); current = r.scan_id; tab = "fix"; render(); } catch (e) { alert(e.message); } };
  m.replaceChildren(el("h2", {}, "Computer audit (Windows 10/11, Linux)"),
    el("div", { class: "card" }, el("p", { class: "mu" }, "Read-only: AEGIS reads settings, open ports and live connections. It changes nothing and sends nothing anywhere. Run AEGIS as Administrator (Windows) or with sudo (Linux) for the full picture; anything skipped is listed as 'not assessed', never guessed."),
      el("div", { class: "row" }, f("hby", "Owner / who consented", "self"), f("hst", "Consent reference (client machines)", "", "e.g. email 18 Dec 2026, ref PT-042")),
      el("div", { class: "row" }, f("hmp", "Also scan this folder for malware (optional)", "", "C:\\inetpub\\wwwroot  or  /var/www"), el("div", {}, el("label", { style: "display:flex;gap:8px;align-items:center;margin-top:26px" }, el("input", { type: "checkbox", id: "hup" }), " Windows: check Windows Update for pending updates (needs internet)"))),
      el("button", { class: "act", onclick: () => go(null) }, "Audit this computer now")),
    el("div", { class: "card" }, el("h3", { style: "margin-top:0" }, "A client's computer"), el("p", { class: "mu" }, "Ask the client to run collect_windows.bat (Windows) or collect_linux.py (Linux) from the AEGIS 'collectors' folder, then send you the .json file. Load it here:"),
      el("input", { type: "file", id: "hfile", accept: ".json" }), " ", el("button", { class: "ghost", onclick: async () => { const fl = $("#hfile").files[0]; if (!fl) return alert("Choose the .json file first"); try { await go(JSON.parse(await fl.text())); } catch (e) { alert("Could not read file: " + e.message); } } }, "Analyse imported report")));
}
// ---------- My website's files: code, logs, suspicious files, changes ------------------------------
async function ownCheck() {
  const OWN = {
    code: ["Unlocked addresses", "Reads your site's source code and lists every address that shows or changes data without asking for a login or a role.", "Folder with the source code", "C:\\sites\\school"],
    log: ["Signs of a break-in", "Reads your web server's log: guessed passwords, secret files handed out, lists of people copied, scripts that changed data.", "Log file or folder", "C:\\logs\\access.log"],
    file: ["Suspicious file", "Judges a file or folder without opening or running it. With a free key, VirusTotal and MalwareBazaar are asked about its fingerprint. The file itself never leaves this computer.", "File or folder", "C:\\Users\\me\\Downloads\\invoice.pdf"],
    watch: ["Changed files", "The first look remembers every file of your site. Later looks tell you what is new, changed or gone.", "Your site's folder", "C:\\sites\\school"] };
  const m = $("#main"); m.replaceChildren(el("h2", {}, "My website's files"), el("p", { class: "mu" }, "For your own site. Everything is read on the computer AEGIS runs on; nothing is changed or uploaded."));
  for (const [k, [title, what, label, ph]] of Object.entries(OWN)) {
    const inp = el("input", { placeholder: ph, style: "width:100%", "aria-label": label }), yes = el("input", { type: "checkbox" }), res = el("div", {});
    const btn = el("button", { class: "act", onclick: async () => {
      btn.disabled = true; res.replaceChildren(el("p", { class: "mu" }, "Reading…"));
      try {
        const r = await api("/own/" + k, { method: "POST", body: JSON.stringify({ paths: [inp.value], accept: yes.checked }) });
        res.replaceChildren(el("p", {}, el("b", {}, r.complete ? `${r.findings} point(s) to look at. ` : "Not assessed. "), r.summary), r.lines.length ? el("pre", { style: "max-height:260px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere" }, r.lines.join("\n")) : null,
          r.findings ? el("button", { class: "ghost", onclick: () => { current = r.scan_id; tab = "fix"; render(); } }, "Open fix list →") : null);
      } catch (e) { res.replaceChildren(el("p", { class: "bad" }, "Error: " + e.message)); }
      btn.disabled = false; } }, "Check");
    m.append(el("div", { class: "card" }, el("h3", { style: "margin-top:0" }, title), el("p", { class: "mu" }, what), el("label", {}, label), inp,
      k === "watch" ? el("p", {}, el("label", { style: "display:flex;gap:8px;align-items:center" }, yes, " The changes are my own: remember the new state")) : null, el("p", {}, btn), res));
  }
}
// ---------- New assessment ------------------------------------------------------------------
async function newScan() {
  const m = $("#main"); const f = (id, lab, v = "", t = "text", ph = "") => el("div", {}, el("label", {}, lab), el("input", { id, type: t, value: v, placeholder: ph, style: "width:100%" }));
  m.replaceChildren(el("h2", {}, "New assessment"), el("div", { class: "card" },
    el("p", { class: "mu" }, "Only test systems you own or have written permission to test. The reference you enter is stored in the audit log and the scan stops when it expires."),
    el("div", { class: "row" }, f("url", "Website address", "", "text", "https://client.example"), f("by", "Authorised by (client name / contact)")),
    el("div", { class: "row" }, f("stmt", "Authorisation reference", "", "text", "e.g. email 18 Dec 2026, ref PT-042"), f("repo", "Source code folder on server (optional)")),
    el("div", { class: "row" }, el("div", {}, el("label", {}, "How deep?"), el("select", { id: "prof" }, el("option", { value: "passive" }, "Passive – only looks at what the site publicly serves"), el("option", { value: "active_safe", selected: "" }, "Active-safe (recommended) – adds probes for exposed files, CORS, scanners"), el("option", { value: "advanced" }, "Advanced – also tests rate limiting / login lockout (needs the approval box)"))),
      f("rps", "Max requests/second", "5", "number"), f("days", "Authorisation valid (days)", "7", "number"), f("excl", "Excluded paths (comma separated)", "", "text", "/admin/*")),
    el("p", {}, el("label", { style: "display:flex;gap:8px;align-items:center" }, el("input", { type: "checkbox", id: "adv" }), " I approve Advanced testing (sends bursts of requests and a few failed logins with a made-up user; client must have agreed)")),
    el("p", {}, el("label", { style: "display:flex;gap:8px;align-items:center" }, el("input", { type: "checkbox", id: "zapa", onchange: e => { if (e.target.checked) { $("#prof").value = "advanced"; } } }), " ZAP ACTIVE attack scan (Advanced only, needs the approval box above). It submits forms and sends attack payloads and can create junk data: only on a test copy of the site or with the client's explicit OK.")),
    el("p", {}, el("b", {}, "Optional tools, only when you tick them: "), ...[["gobuster", "Gobuster (tries about 270 common names to find hidden pages)"], ["sqlmap", "sqlmap (looks for database holes; test copy only)"], ["xsstrike", "XSStrike (looks for script holes; test copy only)"]].map(([id, lab]) => el("label", { style: "display:flex;gap:8px;align-items:center" }, el("input", { type: "checkbox", class: "opt", value: id }), " " + lab))),
    el("p", {}, el("label", { style: "display:flex;gap:8px;align-items:center" }, el("input", { type: "checkbox", id: "off" }), " Offline (skip live CISA/EPSS lookups; uses cached snapshot)")),
    el("div", { class: "card" }, el("h3", { style: "margin-top:0" }, "Site crawl"),
      el("p", { class: "mu" }, "AEGIS follows links inside the authorised scope (GET only; it never presses logout/delete/pay links and never submits forms). Subdomains and other hosts are followed only if they are in scope."),
      el("div", { class: "row" }, f("pages", "Max pages per crawl", "150", "number"), f("depth", "Max link depth", "4", "number"), f("incl", "Extra in-scope hosts (comma separated)", "", "text", "*.client.com")),
      el("p", {}, el("label", { style: "display:flex;gap:8px;align-items:center" }, el("input", { type: "checkbox", id: "crawl", checked: "" }), " Crawl the site (untick for home page + known paths only)")),
      el("p", {}, el("label", { style: "display:flex;gap:8px;align-items:center" }, el("input", { type: "checkbox", id: "vis" }), " Visitor view: open pages like an ordinary visitor and watch for surprise redirects, hidden layers, stolen typing and harmful outside scripts (needs Playwright; the browser also contacts the other sites the page loads from)")),
      el("p", {}, el("label", { style: "display:flex;gap:8px;align-items:center" }, el("input", { type: "checkbox", id: "jsc" }), " Also explore JavaScript-built pages with a headless browser (needs Playwright installed on this PC; the browser can only read - writes are blocked)"))),
    el("div", { class: "card" }, el("h3", { style: "margin-top:0" }, "Test accounts (optional) - see the site as a signed-in user"),
      el("p", { class: "mu" }, "Use accounts the CLIENT created for this test. Passwords are kept in memory for this scan only: never saved, never in reports. One login attempt per account, so nothing gets locked. Add two accounts of different roles (e.g. user and admin) to test whether one can reach the other's pages."),
      el("div", { class: "row" }, f("a1l", "Account 1 label", "user"), f("a1u", "Username / email"), f("a1p", "Password", "", "password"), f("a1c", "...or session cookie (SSO/MFA sites)", "", "password")),
      el("div", { class: "row" }, f("a2l", "Account 2 label", "admin"), f("a2u", "Username / email"), f("a2p", "Password", "", "password"), f("a2c", "...or session cookie", "", "password")),
      el("div", { class: "row" }, f("lurl", "Login page address (optional - AEGIS looks for it)", "", "text", "https://client.example/login"),
        el("div", { style: "grid-column:1/-1" }, el("label", {}, "Controlled test manifest (optional JSON: identities, disposable test records, who owns them: see docs/LAB_AND_TESTING.md)"), el("textarea", { id: "mani", rows: 4, placeholder: '{"disposable":true,"identities":["alice","bob"],"resources":[{"name":"alice-doc","owner":"alice","read":"/api/documents/1"}]}' }), el("label", { style: "display:flex;gap:8px;align-items:center" }, el("input", { type: "checkbox", id: "wapp", onchange: e => { if (e.target.checked) { $("#prof").value = "advanced"; } } }), " Also allow WRITE tests (POST/PUT/PATCH/DELETE) on the manifest's disposable records only: needs Advanced + the approval box; use a test copy with seeded records.")),
        el("div", {}, el("label", {}, "Username box id (optional, e.g. #credential)"), el("input", { id: "usel", placeholder: "#credential" })), el("div", {}, el("label", {}, "Password box id (optional, e.g. #password)"), el("input", { id: "psel", placeholder: "#password" })), el("div", {}, el("label", {}, "Check after login (optional, e.g. /api/me)"), el("input", { id: "vurl", placeholder: "/api/me" })), el("div", {}, el("label", {}, "...must contain (optional)"), el("input", { id: "vtxt", placeholder: "your username" })), el("div", {}, el("label", {}, "Login type"), el("select", { id: "lmode" }, el("option", { value: "form" }, "Normal web form (auto-uses the browser if the page draws its own form)"), el("option", { value: "manual" }, "I log in myself in a visible Chrome window (best: works with CAPTCHA, MFA, SSO; no password typed here)"), el("option", { value: "browser" }, "Real browser, AEGIS types the password (JavaScript sites: React, Next.js, Vue)"), el("option", { value: "json" }, "JSON API login")))),
      el("p", {}, el("label", { style: "display:flex;gap:8px;align-items:center" }, el("input", { type: "checkbox", id: "acok" }), " The client supplied these accounts for this assessment and agreed to signed-in testing"))),
    el("button", { class: "act", onclick: async () => { try { const r = await api("/scans", { method: "POST", body: JSON.stringify({ url: $("#url").value, authorised_by: $("#by").value, statement: $("#stmt").value, profile: $("#prof").value, repo: $("#repo").value || null, max_rps: +$("#rps").value, days: +$("#days").value, exclude_paths: $("#excl").value.split(",").map(x => x.trim()).filter(Boolean), offline: $("#off").checked, advanced_approved: $("#adv").checked, crawl: $("#crawl").checked, js_crawl: $("#jsc").checked, visitor_view: $("#vis").checked, zap_active: $("#zapa").checked, with_tools: [...document.querySelectorAll(".opt:checked")].map(x => x.value), max_pages: +$("#pages").value, max_depth: +$("#depth").value, include: $("#incl").value.split(",").map(x => x.trim()).filter(Boolean).concat($("#incl").value.trim() ? [new URL($("#url").value).hostname] : []), login_url: $("#lurl").value, login_mode: $("#lmode").value, user_selector: $("#usel").value, verify_url: $("#vurl").value, verify_text: $("#vtxt").value, pass_selector: $("#psel").value, accounts_authorised: $("#acok").checked, manifest: ($("#mani").value.trim() ? JSON.parse($("#mani").value) : null), approve_write_tests: $("#wapp").checked, accounts: [["a1l", "a1u", "a1p", "a1c"], ["a2l", "a2u", "a2p", "a2c"]].map(([l, u, p, c]) => ({ label: $("#" + l).value || "user", username: $("#" + u).value, password: $("#" + p).value, cookie: $("#" + c).value, _l: $("#" + l).value })).filter(a => a.password || a.cookie || ($("#lmode").value === "manual" && (a._l || a.username))) }) }); ["a1p", "a1c", "a2p", "a2c"].forEach(i => { $("#" + i).value = ""; }); live(r.target_id); } catch (e) { alert(e.message); } } }, "Start assessment")));
}
async function live(tid) {
  const m = $("#main"), log = el("pre", {}); m.replaceChildren(el("h2", {}, "Scanning…"), el("p", { class: "mu" }, "You can leave this page; the scan continues on the server."), el("div", { class: "card" }, log));
  const t = setInterval(async () => { try { const p = await api("/progress/" + tid); log.textContent = p.events.map(e => `[${e.tool}] ${e.msg}`).join("\n") || "starting…"; if (p.status === "done" || p.status === "failed") { clearInterval(t); current = p.scan_id; tab = "fix"; render(); } } catch { clearInterval(t); } }, 2000);
}
async function pick() { if (current) return current; const s = await api("/scans"); current = s[0]?.id; return current; }

// ---------- Fix list (main screen) --------------------------------------------------------
async function fix() {
  const id = await pick(), m = $("#main"); if (!id) return m.replaceChildren(el("div", { class: "card" }, "No assessments yet."));
  const d = await api("/scans/" + id), stack = store.get("aegis_stack", "nginx");
  const byId = Object.fromEntries(d.findings.map(f => [f.id, f]));
  const live = d.findings.filter(f => f.verification !== "false_positive");
  const done = live.filter(f => ["fixed", "accepted_risk"].includes(f.fix_status)).length;
  m.replaceChildren(el("h2", {}, d.target));

  // summary + actions
  const pct = live.length ? Math.round(done / live.length * 100) : 100;
  m.append(el("div", { class: "card" }, el("div", { class: "row" },
    el("div", {}, el("b", {}, `${done} of ${live.length} issues resolved`), el("div", { class: "bar", style: "margin-top:6px" }, el("i", { style: `width:${pct}%` })), el("div", { class: "mu", style: "margin-top:6px" }, d.coverage.summary)),
    el("div", { style: "flex:0 0 auto" }, el("button", { class: "act", onclick: () => openReport(id, true) }, "Client report"), " ", el("button", { class: "ghost", onclick: () => openReport(id, false) }, "Technical report"), " ", el("button", { class: "ghost", onclick: () => download(`/api/scans/${id}/report.csv`, `aegis_${id}.csv`) }, "CSV")))));

  const crawls = (d.assets || []).filter(a => a.type === "crawl_summary"), sess = (d.assets || []).filter(a => a.type === "auth_session"), pages = (d.assets || []).filter(a => a.type === "page");
  if (crawls.length || sess.length) m.append(el("div", { class: "card" }, el("h3", { style: "margin-top:0" }, "What AEGIS looked at"),
    ...sess.map(x => el("div", { style: "margin:4px 0" }, el("b", {}, `Signed-in as '${x.value}': `), x.ok ? "✔ " : "✘ NOT tested – ", x.detail)),
    ...crawls.map(x => el("div", { style: "margin:4px 0" }, el("b", {}, `Crawl (${x.value}): `), x.detail, x.out_of_scope_hosts && x.out_of_scope_hosts.length ? ` Other hosts seen but not in scope: ${x.out_of_scope_hosts.join(", ")}.` : "")),
    pages.length ? el("details", {}, el("summary", {}, `${pages.length} pages fetched`), el("table", {}, el("tr", {}, ...["Page", "Status", "Seen as", "Title"].map(h => el("th", {}, h))), ...pages.slice(0, 300).map(p => el("tr", {}, el("td", {}, p.value), el("td", {}, p.status), el("td", {}, p.as), el("td", {}, p.title || ""))))) : ""));

  const ports = (d.assets || []).filter(a => a.type === "open_port");
  if (ports.length) m.append(el("div", { class: "card" }, el("h3", { style: "margin-top:0" }, `Open ports (${ports.filter(p => p.exposure === "network").length} reachable from the network)`),
    el("table", {}, el("tr", {}, ...["Port", "Reachable from", "Looks like", "Program"].map(h => el("th", {}, h))), ...ports.sort((a, b) => (a.exposure === "network" ? 0 : 1) - (b.exposure === "network" ? 0 : 1)).map(p => el("tr", {}, el("td", {}, p.value), el("td", { class: p.exposure === "network" ? "bad" : "ok" }, p.exposure === "network" ? "network / internet" : "this computer only"), el("td", {}, p.service || "–"), el("td", {}, p.process || "–"))))));

  // fix-first card
  const top = d.plan.filter(g => g.ids.some(i => !["fixed", "accepted_risk"].includes(byId[i].fix_status))).slice(0, 3);
  if (top.length) m.append(el("div", { class: "card start" }, el("h3", { style: "margin-top:0" }, "Fix these first"), el("ol", {}, ...top.map(g => el("li", {}, sevb(g.max_sev), " ", el("b", {}, g.root_cause), ` – ${g.count} item(s)${g.fix ? ". " + g.fix : ""}`)))));
  if (d.attack_paths.length) m.append(el("div", { class: "card" }, el("h3", { style: "margin-top:0" }, "How weaknesses combine"), ...d.attack_paths.map(p => el("div", { style: "margin:6px 0" }, sevb(p.severity), " ", el("b", {}, p.name), el("div", { class: "mu" }, p.narrative)))));

  // controls
  const stackSel = el("select", { onchange: e => { store.set("aegis_stack", e.target.value); fix(); } }, ...STACKS.map(([v, l]) => el("option", { value: v, ...(v === stack ? { selected: "" } : {}) }, l)));
  const chips = (key, vals, labels) => el("div", { class: "chips" }, ...vals.map(v => el("button", { class: "ghost" + (F[key] === v ? " on" : ""), onclick: () => { F[key] = v; draw(); chipsRefresh(); } }, labels[v] || v || "All")));
  const tiles = el("div", { class: "tiles" }, ...["critical", "high", "medium", "low", "info"].map(s => el("div", { class: `tile ${s}${F.sev === s ? " sel" : ""}`, onclick: () => { F.sev = F.sev === s ? "" : s; fix(); } }, el("b", {}, d.sev[s]), s)));
  m.append(tiles, el("div", { class: "card row" }, el("div", {}, el("label", {}, "Show"), chips("status", ["", "open", "in_progress", "fixed", "accepted_risk"], { "": "All", ...STATUS })),
    el("div", { style: "flex:0;min-width:200px" }, el("label", {}, "Client's server / platform (for snippets)"), stackSel), el("div", { style: "flex:0;min-width:200px" }, el("label", {}, "Search"), el("input", { style: "width:100%", oninput: e => { F.q = e.target.value.toLowerCase(); draw(); } }))));
  const chipsRefresh = () => fix();
  const box = el("div", {}); m.append(box);

  function draw() {
    box.replaceChildren();
    for (const g of d.plan) {
      const items = g.ids.map(i => byId[i]).filter(f => f && f.verification !== "false_positive" && (!F.sev || f.severity === F.sev) && (!F.status || f.fix_status === F.status) && (!F.q || (f.title + f.url + f.asset + f.sources.join()).toLowerCase().includes(F.q)));
      if (!items.length) continue;
      const grp = el("div", {}, el("div", { class: "grp" }, el("b", {}, g.root_cause), " ", sevb(g.max_sev), el("span", { class: "mu" }, `  ${items.length} item(s)`)));
      if (g.bundle) { const snip = g.bundle.snippets[stack] || g.bundle.snippets.nginx; grp.append(el("details", { class: "card" }, el("summary", {}, `⚡ Fix them all at once: ${g.bundle.title}`), el("p", { class: "mu" }, g.bundle.note), el("div", { class: "sec" }, el("b", {}, STACKS.find(s => s[0] === stack)?.[1] || stack), copyBtn(snip), el("pre", {}, snip)))); }
      for (const f of items) grp.append(findingCard(f, id, stack));
      box.append(grp);
    }
    if (!box.children.length) box.append(el("div", { class: "card" }, "Nothing matches these filters. ", el("span", { class: "mu" }, "Absence of findings does not prove an area is secure: see ‘What was tested’.")));
  }
  draw();
}

function findingCard(f, sid, stack) {
  const g = f.guide, open = { v: false };
  const status = el("select", { onclick: e => e.stopPropagation(), onchange: async e => { e.stopPropagation(); await api(`/scans/${sid}/remediation/${f.id}`, { method: "PUT", body: JSON.stringify({ status: e.target.value, note: f.fix_note || "" }) }); f.fix_status = e.target.value; card.classList.toggle("done", ["fixed", "accepted_risk"].includes(f.fix_status)); } },
    ...Object.entries(STATUS).map(([v, l]) => el("option", { value: v, ...(v === f.fix_status ? { selected: "" } : {}) }, l)));
  const body = el("div", { class: "bd", style: "display:none" });
  const card = el("div", { class: "f" + (["fixed", "accepted_risk"].includes(f.fix_status) ? " done" : "") },
    el("div", { class: "hd", onclick: () => { open.v = !open.v; body.style.display = open.v ? "block" : "none"; if (open.v && !body.children.length) fill(); } }, sevb(f.severity), el("span", { class: "t" }, f.title), el("span", { class: "mu" }, f.verification.replace("_", " ")), status), body);
  function sec(title, ...c) { return el("div", { class: "sec" }, el("b", {}, title), ...c); }
  function fill() {
    body.append(sec("What this means", el("div", {}, g.what)), sec("Why it matters to the client", el("div", {}, g.why)),
      el("div", { class: "sec mu" }, `${f.deadline}  ·  Who: ${g.who}  ·  Effort: ${g.effort}`), sec("Where", el("div", {}, f.url || f.asset)));
    if (g.steps.length) body.append(sec("How to fix it", el("ol", {}, ...g.steps.map(s => el("li", {}, s)))));
    const keys = Object.keys(g.snippets);
    if (keys.length) { const pick = keys.includes(stack) ? stack : keys[0]; const holder = el("div", {}); const show = k => { holder.replaceChildren(el("div", { class: "chips" }, ...keys.map(x => el("button", { class: "ghost" + (x === k ? " on" : ""), onclick: () => show(x) }, (STACKS.find(s => s[0] === x) || [x, x])[1]))), copyBtn(g.snippets[k]), el("pre", {}, g.snippets[k])); }; show(pick); body.append(sec("Copy-paste fix", holder)); }
    if (g.verify.length) body.append(sec("How to confirm it is fixed", el("ul", {}, ...g.verify.map(v => el("li", {}, v)))));
    body.append(sec("Evidence (technical)", el("div", { class: "mu" }, `Found by ${f.sources.join(", ")} · confidence ${f.confidence}${f.cwe.length ? " · " + f.cwe.join(", ") : ""}${f.cve.length ? " · " + f.cve.join(", ") : ""}${f.kev ? " · ACTIVELY EXPLOITED (CISA KEV)" : ""}`), f.evidence ? el("pre", {}, f.evidence) : ""));
    const note = el("textarea", { rows: "2", placeholder: "Notes for yourself or the client (e.g. 'fixed in nginx.conf 20 Dec, awaiting retest')" }); note.value = f.fix_note || "";
    body.append(sec("Notes", note, el("button", { class: "ghost", onclick: async () => { await api(`/scans/${sid}/remediation/${f.id}`, { method: "PUT", body: JSON.stringify({ status: f.fix_status, note: note.value }) }); f.fix_note = note.value; } }, "Save note")));
  }
  return card;
}

// ---------- Coverage ----------------------------------------------------------------------
async function coverage() {
  const id = await pick(), m = $("#main"); if (!id) return; const d = await api("/scans/" + id);
  m.replaceChildren(el("h2", {}, "What was tested (and what was not)"), el("div", { class: "card" }, d.coverage.summary), el("div", { class: "card legend" }, el("span", { class: "tested" }, "tested = checks ran"), el("span", { class: "partial" }, "partial = extra tools were missing"), el("span", { class: "not_run" }, "not run = could not execute"), el("span", { class: "not_assessed" }, "not assessed = needs manual testing or access AEGIS does not have yet")),
    el("div", { class: "card" }, el("table", {}, el("tr", {}, ...["Area", "Status", "Covered by", "What would be needed / limitation"].map(h => el("th", {}, h))), ...d.coverage.rows.map(r => el("tr", {}, el("td", {}, r.name), el("td", { class: r.status }, r.status.replace("_", " ")), el("td", {}, r.covered_by.join(", ") || "–"), el("td", {}, `${r.needs} ${r.note}${r.detail && r.detail !== "ok" ? " [" + r.detail + "]" : ""}`))))),
    el("h3", {}, "Tool runs"), el("div", { class: "card" }, el("table", {}, el("tr", {}, ...["Tool", "Result", "Findings", "Detail"].map(h => el("th", {}, h))), ...d.tools.map(t => el("tr", {}, el("td", {}, t.tool), el("td", { class: t.status }, t.status), el("td", {}, t.findings), el("td", {}, t.detail))))));
}

// ---------- New threats (live intel) -------------------------------------------------------
async function intel() {
  const m = $("#main"); m.replaceChildren(el("h2", {}, "Newly exploited vulnerabilities"), el("p", { class: "mu" }, "From CISA's Known Exploited Vulnerabilities catalogue: weaknesses attackers are using right now. AEGIS compares these against the technology it detects on each client site."));
  const out = el("div", { class: "card" }, "Loading…"); m.append(el("button", { class: "act", onclick: async e => { e.target.textContent = "Updating…"; try { const r = await api("/intel/update", { method: "POST" }); alert(r.map(x => `${x.source}: ${x.status} – ${x.detail}`).join("\n")); } catch (x) { alert(x.message); } intel(); } }, "Update all knowledge sources now"), out);
  const q = el("input", { placeholder: "CVE-2017-0144   or   openssh 7.2", style: "width:320px" }), hits = el("div");
  const find = async () => { try { const r = await api("/exploits?q=" + encodeURIComponent(q.value.trim())); hits.replaceChildren(r.rows.length ? el("table", {}, el("tr", {}, ...["CVE", "What an attacker gets", "How it works", "Where the code is listed"].map(h => el("th", {}, h))), ...r.rows.map(x => el("tr", {}, el("td", {}, x.cve), el("td", {}, x.gain), el("td", {}, x.how), el("td", {}, ...x.msf.slice(0, 2).map(m => el("div", {}, "Metasploit: " + m.title)), ...x.edb.slice(0, 2).map(e => el("div", {}, el("a", { href: e.url, target: "_blank", rel: "noopener noreferrer" }, "Exploit-DB " + e.id), " " + e.title)))))) : el("p", {}, "No public attack code with a CVE number under these words. That does not mean the program is safe.")); } catch (e) { hits.replaceChildren(el("p", {}, String(e.message || e))); } };
  q.addEventListener("keydown", e => { if (e.key === "Enter") find(); });
  m.append(el("div", { class: "card" }, el("h3", { style: "margin-top:0" }, "Is attack code public?"), el("p", { class: "mu" }, "Type a CVE number, or a program and its version. AEGIS looks in the title lists of Exploit-DB and Metasploit. It never downloads or starts an attack."), q, " ", el("button", { class: "act", onclick: find }, "Look up"), hits));
  const d = await api("/intel?days=30");
  out.replaceChildren(el("div", { class: "mu" }, `Source: ${d.source} · ${d.total} entries total · showing last 30 days`), el("table", {}, el("tr", {}, ...["Added", "CVE", "Product", "What"].map(h => el("th", {}, h))), ...d.recent.map(k => el("tr", {}, el("td", {}, k.dateAdded), el("td", {}, k.cveID), el("td", {}, `${k.vendorProject} ${k.product}`), el("td", {}, k.vulnerabilityName)))));
}

// ---------- Tools ---------------------------------------------------------------------------
async function tools() {
  const t = await api("/tools"), m = $("#main");
  m.replaceChildren(el("h2", {}, "Tools"), el("p", { class: "mu" }, "Operational = the tool really executed. ‘Cost’ shows when a product is not fully free and which free alternative AEGIS uses instead."),
    el("div", { class: "card" }, el("table", {}, el("tr", {}, ...["Tool", "State", "Licence", "Cost", "Integrated", "Notes"].map(h => el("th", {}, h))), ...t.map(x => el("tr", {}, el("td", {}, x.name), el("td", { class: x.operational ? "ok" : x.installed ? "bad" : "partial" }, x.operational ? "operational (" + x.mode + ")" : x.installed ? "installed but failing" : "not installed"), el("td", {}, x.licence), el("td", { class: x.free ? "ok" : "partial" }, x.cost), el("td", {}, x.adapter ? "yes" : "not yet"), el("td", {}, (x.alternative ? "Use " + x.alternative + ". " : "") + x.notes))))));
}
render();
