"use strict";
const $ = id => document.getElementById(id);
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; };
const buttons = [...document.querySelectorAll(".choice")];
const STATE = {found: "Found", missed: "Missed", clean: "No alarm", false_alarm: "False alarm", not_tested: "Not tested"};
const STEP = {running: "checking", executed: "done", skipped: "skipped", error: "could not finish"};
let watching = null;

function busy(mode) {
  buttons.forEach(b => { b.disabled = !!mode; b.setAttribute("aria-pressed", String(b.dataset.mode === mode)); });
}

function showLive(v) {
  $("live").hidden = false;
  const site = v.mode === "vulnerable" ? "weak" : "repaired";
  $("live-title").textContent = v.status === "queued" ? "Waiting for another scan to finish" : v.status === "running" ? `Scanning the ${site} site` : v.status === "done" ? `Finished scanning the ${site} site` : "The scan did not finish";
  $("live-note").textContent = v.status === "failed" ? v.error + " Please try again."
    : v.status === "done" ? `Took ${Math.round(v.seconds)} seconds.`
    : v.status === "queued" ? "Your scan starts by itself."
    : `${Math.round(v.seconds)} seconds so far. It usually takes one to three minutes on this small free server.`;
  const done = v.steps.filter(s => s.status !== "running").length;
  $("bar").max = v.total_steps; $("bar").value = v.status === "done" ? v.total_steps : done;
  $("steps").replaceChildren(...v.steps.map(s => { const li = el("li", undefined, s.status); li.append(el("span", s.name), el("span", STEP[s.status] || s.status)); return li; }));
}

function showResult(v) {
  const r = v.result, count = s => r.key.filter(k => k.state === s).length;
  const tested = r.key.length - count("not_tested");
  $("score").textContent = v.mode === "vulnerable" ? `AEGIS found ${count("found")} of the ${tested} planted weaknesses it tested` : `${count("false_alarm") || "No"} false alarm${count("false_alarm") === 1 ? "" : "s"} on the ${tested} repaired weaknesses`;
  $("score-note").textContent = v.mode === "vulnerable"
    ? `It reported ${r.total} items in total. Some planted weaknesses show up in more than one place, and it also lists smaller improvements.`
    : `It still lists ${r.total} smaller items, such as recommended settings. They are not among the planted weaknesses.`;
  $("sev").replaceChildren(...Object.entries(r.sev).map(([k, n]) => { const s = el("span"); s.append(el("b", n), k); return s; }));
  $("r-client").href = `/report/${v.mode}/client`; $("r-tech").href = `/report/${v.mode}/technical`;
  $("key").replaceChildren(...r.key.map(k => { const li = el("li", undefined, k.state); li.append(el("b", STATE[k.state]), el("span", k.text)); return li; }));
  const card = f => {
    const d = el("details"), s = el("summary"); s.append(el("i", f.severity + ": "), f.title); d.append(s, el("p", f.what), el("p", f.why));
    if (f.steps.length) { const o = el("ol"); f.steps.forEach(t => o.append(el("li", t))); d.append(el("p", "How to fix it:"), o); }
    return d;
  };
  const small = f => f.severity === "low" || f.severity === "info", rest = r.findings.filter(small);
  $("findings").replaceChildren(...r.findings.filter(f => !small(f)).map(card));
  if (rest.length) { const d = el("details", undefined, "more"); d.append(el("summary", `Show ${rest.length} smaller items`), ...rest.map(card)); $("findings").append(d); }
  $("result").hidden = false;
}

async function ask(mode, method) {
  const r = await fetch(`/scan/${mode}`, {method});
  if (!r.ok) throw new Error(r.status);
  return r.json();
}

async function watch(mode) {
  if (watching) return;
  watching = mode; busy(mode); $("result").hidden = true;
  $("live").hidden = false; $("live-title").textContent = "Starting the scan"; $("live-note").textContent = ""; $("steps").replaceChildren(); $("bar").value = 0;
  $("live").scrollIntoView({behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth"});
  let misses = 0, v = null;
  for (let first = true; ; first = false) {
    try {
      v = await ask(mode, first || !v ? "POST" : "GET");
      misses = 0;
      if (v.status === "none") throw new Error("restarted");      // the server restarted and forgot this scan
      showLive(v);
      if (v.status === "done" || v.status === "failed") break;
    } catch (e) {
      if (e.message === "restarted" || ++misses > 20) { $("live-title").textContent = "Lost contact with the demo server"; $("live-note").textContent = "Please press the button again in a minute."; break; }
    }
    await new Promise(r => setTimeout(r, 1500));
  }
  if (v && v.status === "done") showResult(v);
  watching = null; busy(null);
}
buttons.forEach(b => b.addEventListener("click", () => watch(b.dataset.mode)));
