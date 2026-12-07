/* ModelX — browser UI. Plain JavaScript, no framework, no network calls.
 * Answers stay in this browser (localStorage, unless the user turns that off) and leave it only
 * when the user downloads them or creates a share link (optionally passphrase-encrypted). */
(function () {
  "use strict";
  const R = ATM.prepare(window.ATM_RULES);
  const EXAMPLES = window.ATM_EXAMPLES || [];
  const RP = window.ATMReport;
  const RULES_VERSION = (window.ATM_RULES.meta || {}).rules_version || "";
  const USE = ATM.questionUse(R);
  const { current: STORE, legacy: LEGACY, noStore: NOSTORE, snapshots: SNAPS } = RP.STORAGE;
  const SEVS = ATM.SEVERITIES;
  const { AREA, FW_SHORT, PERSONA, STATUS_TXT, FINDING_STATUS, CHAIN_STATUS } = RP;
  const E = RP.escapeHTML;
  const T = (v) => ATM.text(v, S.persona);
  const LABEL = (k) => String(k || "").replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()).replace(/\b(llm|api|ai|ml|rag|mcp)\b/gi, (w) => w.toUpperCase());

  // ── State ────────────────────────────────────────────────────────────────
  const fresh = () => ({ answers: {}, evidence: [], tests: {}, step: 0, persona: "ai", mode: "quick", project: "", tab: "overview",
    filters: { sev: "", area: "", status: "live", kind: "", lifecycle: "" }, showBlocked: true, graphChain: "", graphDerived: false, showAllPaths: false,
    compareWith: "", compareFile: null, openMs: null, modal: null });
  let S = fresh();
  let noStore = false;
  try {
    noStore = localStorage.getItem(NOSTORE) === "1";
    // In no-storage mode, nothing may remain, including data an older version wrote later in another tab.
    if (noStore) RP.purgeAssessmentData(localStorage);
  } catch (e) { /* storage unavailable */ }
  let migratedFrom = "";
  const restore = (saved) => ({ ...fresh(), persona: saved.persona === "sec" ? "sec" : "ai", mode: saved.mode === "thorough" ? "thorough" : "quick",
    project: RP.cleanText(saved.project || "", 120).replace(/[\r\n]/g, " "), answers: RP.sanitizeAnswers(R, saved.answers),
    evidence: RP.sanitizeEvidence(R, saved.evidence), tests: RP.sanitizeTests(R, saved.tests) });
  try {
    if (!noStore) {
      let saved = JSON.parse(localStorage.getItem(STORE) || "null");
      // Migrate older saved assessments. The old copy is left in place (never deleted) as a fallback.
      if (!saved) for (const k of LEGACY) { const old = JSON.parse(localStorage.getItem(k) || "null"); if (old && old.answers) { saved = old; migratedFrom = k; break; } }
      if (saved && saved.answers) S = restore(saved);
    }
  } catch (e) { /* storage unavailable or corrupt: start fresh */ }
  let snaps = [];
  try { snaps = noStore ? [] : RP.sanitizeSnapshots(R, JSON.parse(localStorage.getItem(SNAPS) || "[]")); } catch (e) { snaps = []; }
  const save = () => {
    try {
      if (noStore) { RP.purgeAssessmentData(localStorage); return; }
      localStorage.setItem(STORE, JSON.stringify({ answers: S.answers, evidence: S.evidence, tests: S.tests, persona: S.persona, mode: S.mode, project: S.project }));
      localStorage.setItem(SNAPS, JSON.stringify(snaps));
    } catch (e) { toast("Couldn't save in this browser (storage full or blocked). Download your answers to keep them."); }
  };
  const rid = (prefix) => prefix + "-" + Array.from(crypto.getRandomValues(new Uint8Array(6)), (b) => (b % 36).toString(36)).join("");
  const sanitize = (a) => RP.sanitizeAnswers(R, a);
  const loadPayload = (data) => {
    S = { ...fresh(), persona: S.persona, mode: S.mode, answers: sanitize(data && data.answers), project: RP.cleanText((data && data.project) || "", 120).replace(/[\r\n]/g, " "),
      evidence: RP.sanitizeEvidence(R, data && data.evidence), tests: RP.sanitizeTests(R, data && data.tests) };
  };

  // Shared links: #a= (plain, readable by anyone with the link) or #e= (passphrase-encrypted).
  let pendingEncrypted = null;
  try {
    const h = RP.readHash(location.hash);
    if (h.kind === "plain") { loadPayload(h.data); S.modal = { kind: "plain-loaded" }; }
    else if (h.kind === "encrypted") { pendingEncrypted = h.blob; S.modal = { kind: "unlock" }; }
    if (h.kind) history.replaceState(null, "", location.pathname);
  } catch (e) { history.replaceState(null, "", location.pathname); }

  // ── Derived ──────────────────────────────────────────────────────────────
  let res, appl, asked, steps;
  function compute() {
    res = ATM.evaluate(R, S.answers, { mode: S.mode, persona: S.persona });
    appl = ATM.applicable(R, S.answers);
    asked = new Set(res.asked);
    steps = ["setup"].concat(R.sections.filter((s) => appl.questions.some((q) => q.section === s.id && asked.has(q.id))).map((s) => s.id));
    steps.push("report");
    S.step = Math.max(0, Math.min(S.step, steps.length - 1));
  }
  const qsFor = (sid) => appl.questions.filter((q) => q.section === sid && asked.has(q.id));
  const progress = (sid) => { const qs = qsFor(sid); return [qs.filter((q) => q.id in res.answers).length, qs.length]; };

  // ── Small render helpers ─────────────────────────────────────────────────
  const sev = (s, label) => `<span class="sev ${E(s)}">${E(label || (s === "None" ? "None confirmed" : s))}</span>`;
  const fwTags = (maps) => Object.entries(maps || {}).map(([fw, ids]) => ids.map((id) =>
    `<span class="tag" title="${E((R.frameworks[fw].items || {})[id] || "")}"><b>${E(FW_SHORT[fw])}</b> ${E(id)} · ${E((R.frameworks[fw].items || {})[id] || "")}</span>`).join("")).join("");
  const ctlChip = (c) => c ? `<span class="cs ${E(c.status)}">${E(c.status === "in_place" ? "Blocked by" : STATUS_TXT[c.status])}: ${E(c.fix)}${c.answer && c.status !== "in_place" ? ` <i>(you answered: ${E(c.answer)})</i>` : ""}</span>` : "";
  const findTitle = (id) => { const f = res.findings.find((x) => x.id === id); return f ? f.title : id; };

  // ── Sidebar ──────────────────────────────────────────────────────────────
  function sidebar() {
    const ctxDone = !asked.has("exposure") || ["exposure", "data", "criticality"].every((k) => k in res.answers);
    const cells = SEVS.map((s) => `<div class="cell sev-${s}" style="background:var(--${s === "Critical" ? "crit" : s === "High" ? "high" : s === "Medium" ? "med" : "low"}-bg);color:var(--${s === "Critical" ? "crit" : s === "High" ? "high" : s === "Medium" ? "med" : "low"})"><b>${res.counts[s]}</b><span>${s}</span></div>`).join("");
    const active = res.chains.filter((c) => c.status === "confirmed").length;
    const potential = res.chains.filter((c) => c.status === "potential").length;
    const unv = res.findings.filter((f) => f.status === "unverified").length;
    const nav = steps.map((sid, i) => {
      const on = i === S.step ? " active" : "";
      if (sid === "report") return `<button class="${on}" data-act="go" data-i="${i}"><span class="dot report"></span>Threat model report</button>`;
      if (sid === "setup") return `<button class="setup-nav${on}" data-act="go" data-i="${i}"><span class="dot done"></span><span><span class="sn-t">${E(S.project || "Engagement setup")}</span><span class="sn-s">${E(S.persona === "ai" ? "AI engineer" : "Pen tester")} view · ${S.mode === "quick" ? "Quick" : "Thorough"}</span></span></button>`;
      const [d, t] = progress(sid);
      return `<button class="${on}" data-act="go" data-i="${i}"><span class="dot ${d === t ? "done" : ""}"></span>${E(T(R.sectionById[sid].title))}<span class="count">${d}/${t}</span></button>`;
    }).join("");
    const exOpts = EXAMPLES.map((x) => `<option value="${E(x.id)}">${E(x.name)}</option>`).join("");
    return `
      <div class="brand"><div class="logo" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none"><path d="M12 2l8 3v6c0 5-3.4 9.3-8 11-4.6-1.7-8-6-8-11V5l8-3z" fill="#fff"/><path d="M8.5 12l2.4 2.4 4.6-4.8" stroke="#4f46e5" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
        <div><div class="name">ModelX</div><div class="sub">Threat modelling for AI &amp; ML systems</div></div></div>
      <div class="summary"><div class="row"><span>Confirmed risk${ctxDone ? "" : " · preliminary"}</span>${(S.answers.caps || []).length ? sev(res.overall) : `<span class="sev Low">Not started</span>`}</div>
        ${(S.answers.caps || []).length && res.potentialOverall !== res.overall ? `<div class="meta" style="margin-top:4px">Up to <b>${E(res.potentialOverall)}</b> if unanswered controls turn out to be missing</div>` : ""}
        ${(S.answers.caps || []).length ? `<div class="grid">${cells}</div>` : `<div class="meta">Pick what you're building to start.</div>`}
        ${(S.answers.caps || []).length ? `<div class="meta">${unv ? `+ ${unv} unverified · ` : ""}${active} confirmed${potential ? ` + ${potential} potential` : ""} chain${active + potential === 1 ? "" : "s"}</div>
        <div class="meta">${res.completeness.percent}% complete · ${asked.size} questions apply</div>` : ""}</div>
      <div class="side-h">Assessment</div><nav class="nav" aria-label="Steps">${nav}</nav>
      <div class="side-h">Project</div>
      <div class="side-actions">
        <select class="select" id="exPick" data-act="example-pick" aria-label="Try an example project"><option value="">Try an example project…</option>${exOpts}</select>
        <button class="btn sm" data-act="project-menu">Save, open or share…</button>
        <button class="btn sm ghost" data-act="new">${S.confirmNew ? "Click again to clear all answers" : "Start over"}</button>
      </div>
      <div class="side-note">Runs only in your browser; nothing is sent anywhere. ${noStore ? "Answers are <b>not kept</b> after you close the tab." : "Answers are kept in this browser."} <button class="btn xs ghost" data-act="project-menu">Change</button></div>`;
  }

  // ── Question pages ───────────────────────────────────────────────────────
  const TONE = { yes: "good", partial: "mid", no: "bad", na: "neutral" };
  function field(q, n) {
    const help = T(q.help);
    const cur = S.answers[q.id];
    const answered = q.type === "multi" ? Array.isArray(cur) && cur.length > 0 : cur !== undefined && cur !== "";
    const deep = q.tier === "deep" ? `<span class="tag-deep">Thorough</span>` : "";
    const head = `<div class="qhead"><span class="qnum ${answered ? "done" : ""}" aria-hidden="true">${answered ? "✓" : n}</span>
      <div class="qtext"><div class="q" id="lbl-${E(q.id)}">${E(T(q.ask))}${deep}</div>${help ? `<div class="help">${E(help)}</div>` : ""}</div>${whyAsk(q)}</div>`;
    let ctl;
    if (q.type === "multi") {
      const sel = Array.isArray(cur) ? cur : [];
      if (q.options.length <= 12) {
        ctl = `<div class="choices" role="group" aria-labelledby="lbl-${E(q.id)}">${q.options.map((o) => {
          const on = sel.includes(o.value);
          return `<button type="button" class="choice multi ${on ? "on" : ""}" aria-pressed="${on}" data-act="chip" data-q="${E(q.id)}" data-v="${E(o.value)}"><span class="box">${on ? "✓" : ""}</span>${E(T(o.label))}</button>`;
        }).join("")}</div><div class="qhint">Select all that apply</div>`;
      } else {
        const chips = sel.map((v) => { const o = q.options.find((x) => x.value === v); return o ? `<span class="chip">${E(T(o.label))}<span class="x" data-act="ms-remove" data-q="${E(q.id)}" data-v="${E(v)}" aria-label="Remove">×</span></span>` : ""; }).join("");
        const open = S.openMs === q.id;
        const panel = open ? `<div class="ms-panel" role="listbox" aria-multiselectable="true">${q.options.map((o) => `<label class="ms-opt"><input type="checkbox" data-act="ms-opt" data-q="${E(q.id)}" data-v="${E(o.value)}" ${sel.includes(o.value) ? "checked" : ""}>${E(T(o.label))}</label>`).join("")}</div>` : "";
        ctl = `<div class="ctl ms"><button type="button" class="ms-btn" data-act="ms-toggle" data-q="${E(q.id)}" aria-haspopup="listbox" aria-expanded="${open}" aria-labelledby="lbl-${E(q.id)}">${chips || `<span class="ph">Select all that apply</span>`}</button>${panel}</div>`;
      }
    } else if (q.options.length <= 7) {
      ctl = `<div class="choices" role="radiogroup" aria-labelledby="lbl-${E(q.id)}">${q.options.map((o) => {
        const on = cur === o.value;
        const tone = q.type === "control" ? (o.value === "unsure" ? "unsure" : TONE[o.score] || "") : "";
        return `<button type="button" role="radio" aria-checked="${on}" class="choice ${tone} ${on ? "on" : ""}" data-act="pick" data-q="${E(q.id)}" data-v="${E(o.value)}">${E(T(o.label))}</button>`;
      }).join("")}</div>`;
    } else {
      const opts = q.options.map((o) => `<option value="${E(o.value)}" ${cur === o.value ? "selected" : ""}>${E(T(o.label))}</option>`).join("");
      ctl = `<div class="ctl"><select class="select ${cur ? "" : "is-empty"}" data-q="${E(q.id)}" aria-labelledby="lbl-${E(q.id)}"><option value="">Choose one…</option>${opts}</select></div>`;
    }
    return `<div class="qrow ${answered ? "answered" : ""}">${head}<div class="qanswer">${ctl}</div></div>`;
  }
  function whyAsk(q) {
    const u = USE[q.id]; if (!u) return "";
    const name = (id) => { const t = R.tById[id]; return t ? T(t.title) : id; };
    const risks = [...new Set([...u.control, ...u.trigger, ...u.adjust])];
    const facts = [];
    if (u.control.length) facts.push(`Can lower ${u.control.length} risk${u.control.length === 1 ? "" : "s"}`);
    if (u.trigger.length) facts.push(`Decides if ${u.trigger.length} risk${u.trigger.length === 1 ? "" : "s"} apply`);
    if (u.adjust.length) facts.push(`Adjusts ${u.adjust.length} rating${u.adjust.length === 1 ? "" : "s"}`);
    if (u.scoring) facts.push("Sets likelihood or impact");
    if (u.compliance.length) facts.push("Sets which regulations apply");
    if (!facts.length) return "";
    const ev = q.type === "control" && q.evidence && S.persona === "sec" ? `<div class="why-ev"><span>Evidence${q.control_type ? ` · ${E(q.control_type)}` : ""}</span>${E(q.evidence)}</div>` : "";
    return `<details class="why"><summary title="Why we ask this" aria-label="Why we ask this">?</summary><div class="why-pop">
      <div class="why-t">Why we ask</div><div class="why-facts">${facts.map((f) => `<span>${E(f)}</span>`).join("")}</div>
      ${risks.length ? `<div class="why-risks">${risks.slice(0, 5).map((id) => `<div>• ${E(name(id))}</div>`).join("")}${risks.length > 5 ? `<div class="sub" style="margin:2px 0 0">and ${risks.length - 5} more</div>` : ""}</div>` : ""}${ev}</div></details>`;
  }
  function capCards(q) {
    const sel = new Set(S.answers.caps || []);
    return `<div class="field full"><div class="caps">${q.options.map((o) => `
      <label class="capcard ${sel.has(o.value) ? "on" : ""}"><input type="checkbox" data-q="caps" data-v="${E(o.value)}" ${sel.has(o.value) ? "checked" : ""}>
        <div><div class="ct">${E(o.short || T(o.label))}</div><div class="cd">${E(o.desc || T(o.label))}</div></div></label>`).join("")}</div></div>`;
  }
  function setupPage() {
    const card = (act, cur, v, title, desc, icon) => `<button type="button" class="opt-card ${cur === v ? "on" : ""}" data-act="${act}" data-v="${v}" aria-pressed="${cur === v}">
      <span class="oc-i" aria-hidden="true">${icon}</span><span><span class="oc-t">${E(title)}</span><span class="oc-d">${E(desc)}</span></span><span class="oc-r" aria-hidden="true"></span></button>`;
    const started = (S.answers.caps || []).length > 0;
    return `<div class="setup">
      <div class="eyebrow">New threat model</div><h1 class="title">Set up the engagement</h1>
      <p class="intro">Three quick choices. You can change them later from the sidebar.</p>
      <div class="card setup-card">
        <div class="setup-sec"><div class="setup-l"><span class="qnum">1</span><div><div class="q">Name this assessment</div><div class="help">Shown on the report and exports. Optional.</div></div></div>
          <input class="input big" id="projName" placeholder="e.g. Customer support assistant v2" value="${E(S.project)}" maxlength="120"></div>
        <div class="setup-sec"><div class="setup-l"><span class="qnum">2</span><div><div class="q">Who is the report for?</div><div class="help">Changes the wording and what comes first. The findings are the same.</div></div></div>
          <div class="opt-grid">${card("persona", S.persona, "ai", "AI / ML engineer", "Plain language: what could go wrong, what to change, quick wins.", "⚙")}${card("persona", S.persona, "sec", "Pen tester / security engineer", "Attack paths, test plans, tools, evidence and framework IDs first.", "⛨")}</div></div>
        <div class="setup-sec"><div class="setup-l"><span class="qnum">3</span><div><div class="q">How deep?</div><div class="help">Unasked controls are reported as unverified, never as missing.</div></div></div>
          <div class="opt-grid">${card("mode", S.mode, "quick", "Quick · about 5–10 minutes", "Core questions only. Good for a first pass or early design.", "⚡")}${card("mode", S.mode, "thorough", "Thorough · about 20–30 minutes", "Every question that applies. Best before launch or a pen test.", "◎")}</div></div>
      </div>
      <div class="pager"><span></span><span></span><button class="btn primary lg" data-act="go" data-i="1">${started ? "Continue threat model →" : "Start threat model →"}</button></div></div>`;
  }
  function questionPage(sid, idx) {
    const sec = R.sectionById[sid];
    const qs = qsFor(sid);
    const [d, t] = progress(sid);
    const banner = sid === "build" ? `<div class="banner"><b>${asked.size}</b>&nbsp;of ${R.questions.length} questions apply to this project so far. Questions that don't fit what you pick are left out automatically.</div>` : "";
    let n = 0;
    const body = qs.map((q) => q.id === "caps" ? capCards(q) : field(q, ++n)).join("");
    const last = steps[idx + 1] === "report";
    return `<div class="eyebrow">Step ${idx} of ${steps.length - 2}</div><h1 class="title">${E(T(sec.title))}</h1><p class="intro">${E(T(sec.intro))}</p>${banner}
      <div class="card qcard"><div class="qlist">${body}</div></div>
      <div class="pager"><button class="btn" data-act="go" data-i="${idx - 1}">← Back</button>
        <span class="mid">${d} of ${t} answered on this page</span>
        <button class="btn primary" data-act="go" data-i="${idx + 1}">${last ? "View threat model →" : "Continue →"}</button></div>`;
  }

  // ── Report: pieces ───────────────────────────────────────────────────────
  function testPlan(t, title) {
    if (!t || !t.steps || !t.steps.length) return "";
    return `<div class="testplan"><b>${E(title || "Test plan")}</b>${t.tools ? `<div><b>Tools:</b> ${E(t.tools)}</div>` : ""}
      <ol>${t.steps.map((s) => `<li>${E(s)}</li>`).join("")}</ol><div class="pass">Pass when: ${E(t.pass)}</div></div>`;
  }
  const statusBadge = (f) => f.status === "mitigated" ? sev("ok", "Mitigated")
    : f.status === "unverified" ? `${sev(f.severity)}<span class="pill unv" title="A control is unknown; confirm it to settle this risk">Unverified</span>` : sev(f.severity);
  function findingCard(f, open) {
    const conf = `<span class="pill" title="How much of this rating rests on answered questions">${E(f.confidence)} confidence</span>`;
    const head = `<summary>${statusBadge(f)}<span class="ft">${E(f.title)}</span>
      <span class="meta"><span class="pill">${E(AREA[f.area])}</span>${S.persona === "sec" ? `<span class="pill">${E(LABEL(f.lifecycle))}</span><span class="pill">${E(f.goalLabel)}</span>` : ""}${conf}</span></summary>`;
    const path = `<h5>Attack path</h5><ol class="path">${f.path.map((p) => `<li>${E(p.step)}${p.control ? `<br>${ctlChip(p.control)}` : ""}</li>`).join("")}</ol>`;
    const conseq = `<h5>What the attacker gets</h5><div class="consequence">${E(f.consequence)}</div>`;
    const fix = `<h5>${S.persona === "ai" ? "How to fix" : "Mitigation"}</h5><p>${E(f.fix)}</p><div class="qw"><b>Quick win:</b> ${E(f.quickWin)}</div>`;
    const unv = f.status === "unverified" ? `<div class="banner warn" style="margin:12px 0 0">Unverified: this depends on control${f.unknown.length === 1 ? "" : "s"} you haven't confirmed — ${f.unknown.map((c) => E(c.fix)).join("; ")}. Confirm ${f.unknown.length === 1 ? "it" : "them"} to settle the rating.</div>` : "";
    const ev = f.status !== "mitigated" && f.evidence.length ? `<h5>Evidence to request</h5><ul class="evl">${f.controls.filter((c) => c.status !== "in_place" && c.evidence).map((c) => `<li>${E(c.evidence)} <span class="sub">(${E(c.controlType)})</span></li>`).join("")}</ul>` : "";
    const envEv = S.persona === "sec" && res.evidence.length ? `<details style="margin-top:8px"><summary class="toggle">Where to collect evidence in your platform</summary><ul>${res.evidence.map((e) => `<li>${E(e)}</li>`).join("")}</ul></details>` : "";
    const test = S.persona === "sec"
      ? `<h5>How to test</h5>${testPlan(f.test)}${ev}${envEv}`
      : `<details style="margin-top:12px"><summary class="toggle">How a pen tester will check this</summary>${testPlan(f.test)}</details>`;
    const related = f.related.length ? `<h5>Related risks</h5><div class="sub" style="margin:0">${f.related.slice(0, 6).map((x) => E(findTitle(x))).join(" · ")}</div>` : "";
    const left = S.persona === "sec"
      ? `${unv}<p style="margin-top:14px">${E(f.story)}</p>${path}${test}${conseq}${fix}${related}`
      : `${unv}<p style="margin-top:14px">${E(f.story)}</p>${conseq}${fix}${path}${test}${related}`;
    const cia = f.cia.map((c) => ({ C: "Confidentiality", I: "Integrity", A: "Availability" }[c])).join(", ");
    const right = `<div class="scorebox"><div class="sub" style="margin:0">Residual risk</div><div class="big">${f.score}<span class="sub" style="font-size:.85rem"> / 25</span></div>
      <div>Likelihood <b>${f.likelihood}</b> · Impact <b>${f.impact}</b></div>
      <div class="sub" style="margin:4px 0 0">Before controls: <b>${f.inherent.score}</b> (${E(f.inherent.severity)})</div>
      <div style="margin-top:6px">${E(cia)}</div><div class="sub" style="margin:4px 0 0">Attacker goal: ${E(f.goalLabel)}</div>
      ${S.persona === "sec" ? `<div class="sub" style="margin:4px 0 0">${E(LABEL(f.component))} · via ${E(LABEL(f.vector).toLowerCase())}</div>` : ""}
      <details><summary>Why this rating</summary><ul>${f.reasons.map((r) => `<li>${E(r)}</li>`).join("")}</ul></details></div>
      <div style="margin-top:12px">${fwTags(f.maps)}</div>`;
    return `<details class="finding ${f.status}" ${open ? "open" : ""}>${head}<div class="fbody"><div>${left}</div><div>${right}</div></div></details>`;
  }
  function chainCard(c) {
    const isBlk = c.status === "blocked";
    const walk = c.steps.map((s, i) => {
      const brk = !isBlk && i === c.breakAt, blk = isBlk && s.blocked;
      const k = `Step ${i + 1}${brk ? " · easiest place to break it" : ""}${blk ? " · already blocked" : ""}${s.unverified ? " · unverified" : ""}`;
      const detail = s.blocked
        ? `<div>${s.blockedBy.map((b) => `<span class="cs in_place">Blocked by: ${E(b)}</span>`).join(" ")}</div>`
        : `<div>${s.missing.slice(0, 4).map((m) => ctlChip(m)).join(" ")}</div><div class="sub" style="margin:4px 0 0">Findings: ${s.findings.map((x) => E(findTitle(x))).join("; ")}</div>`;
      return `<li class="${brk ? "break" : ""} ${blk ? "blk" : ""}"><div class="k">${E(k)}</div><div class="lbl">${E(s.label)}</div>${detail}</li>`;
    }).join("");
    const badge = isBlk ? sev("ok", "Blocked") : `${sev(c.priority, c.priority + " priority")}${c.status === "potential" ? `<span class="pill unv">Potential</span>` : ""}`;
    return `<div class="chain ${c.status}"><div class="ch"><div class="ct">${E(c.title)}</div><div>${badge}</div></div>
      <div class="sub" style="margin:4px 0 0">Outcome: ${E(c.outcome)}${isBlk ? "" : ` · priority score ${c.likelihood} × ${c.impact} = ${c.score} (a heuristic for ordering work, not a probability)`}</div>
      ${c.status === "potential" ? `<div class="sub" style="margin:4px 0 0">Possible only if the unknown controls on the unverified step${c.steps.filter((s) => s.unverified).length === 1 ? " are" : "s are"} missing.</div>` : ""}
      <div class="attacker" title="${E(c.attacker.detail)}">Attacker: <b>${E(c.attacker.label)}</b> — ${E(c.attacker.detail)}</div>
      <ol class="walk">${walk}</ol>
      ${S.persona === "sec" || !isBlk ? testPlan(c.test, "End-to-end test") : ""}
      ${isBlk ? "" : testSel(c.id)}
      <div style="margin-top:10px">${fwTags(c.maps)}</div></div>`;
  }

  // ── Attack graph (SVG) ───────────────────────────────────────────────────
  function wrap(t, n) { const words = String(t).split(" "); const lines = [""]; for (const w of words) { if ((lines[lines.length - 1] + " " + w).trim().length > n) lines.push(w); else lines[lines.length - 1] = (lines[lines.length - 1] + " " + w).trim(); } return lines.slice(0, 4); }
  function graphSVG(chains, showLabels) {
    const g = ATM.attackGraph(chains);
    if (!g.nodes.length) return "";
    const W = 200, GAP = showLabels ? 110 : 70, PADX = 16, PADY = 16, VGAP = 20;
    const cols = {};
    for (const n of g.nodes) (cols[n.col] = cols[n.col] || []).push(n);
    // Order each column by the average position of its parents (fewer crossing lines).
    const order = {};
    const colKeys = Object.keys(cols).map(Number).sort((a, b) => a - b);
    for (const c of colKeys) {
      const ns = cols[c];
      ns.forEach((n, i) => { order[n.id] = i; });
      if (c > 0) {
        const bary = (n) => { const ps = g.edges.filter((e) => e.to === n.id && order[e.from] !== undefined).map((e) => order[e.from]); return ps.length ? ps.reduce((a, b) => a + b, 0) / ps.length : 99; };
        ns.sort((a, b) => bary(a) - bary(b));
        ns.forEach((n, i) => { order[n.id] = i; });
      }
    }
    const pos = {};
    let H = 0;
    for (const [c, ns] of Object.entries(cols)) {
      let y = PADY;
      for (const n of ns) {
        const lines = wrap(n.label, 30), h = 22 + lines.length * 15;
        pos[n.id] = { x: PADX + Number(c) * (W + GAP), y, h, lines, n };
        y += h + VGAP;
      }
      H = Math.max(H, y);
    }
    const ncol = Math.max(...g.nodes.map((n) => n.col)) + 1;
    const WIDTH = PADX * 2 + ncol * W + (ncol - 1) * GAP;
    const style = {
      entry: ["#eef2ff", "#4f46e5", "#312e81"], step: ["#fef3f2", "#f04438", "#7a271a"], blocked: ["#f2f4f7", "#d0d5dd", "#667085"],
      outcome: ["#b42318", "#b42318", "#ffffff"], outcome_blocked: ["#f2f4f7", "#d0d5dd", "#667085"],
    };
    const edges = g.edges.map((e) => {
      const a = pos[e.from], b = pos[e.to]; if (!a || !b) return "";
      const x1 = a.x + W, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2, mx = (x1 + x2) / 2;
      const act = e.status === "active", pot = e.status === "potential";
      const label = showLabels && e.labels[0] ? (e.labels[0].length > 30 ? e.labels[0].slice(0, 28) + "…" : e.labels[0]) : "";
      const tip = e.labels.length ? `<title>${E((act ? "Missing: " : "") + e.labels.join("; "))}</title>` : "";
      const lw = label.length * 5.6 + 10;
      return `<path d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}" fill="none" stroke-linecap="round" stroke="${act ? "#d92d20" : pot ? "#f79009" : "#98a2b3"}" stroke-width="${act || pot ? 1.8 : 1.2}" ${act ? "" : pot ? 'stroke-dasharray="2 3"' : 'stroke-dasharray="5 4"'} marker-end="url(#${act ? "ah" : pot ? "ahp" : "ahg"})">${tip}</path>` +
        (label ? `<g><title>${E(e.labels.join("; "))}</title><rect x="${mx - lw / 2}" y="${(y1 + y2) / 2 - 9}" width="${lw}" height="16" rx="4" fill="#fff" stroke="${act ? "#fecdca" : "#e4e7ec"}"/><text x="${mx}" y="${(y1 + y2) / 2 + 3}" font-size="9.5" text-anchor="middle" fill="${act ? "#b42318" : "#667085"}">${E(label)}</text></g>` : "");
    }).join("");
    const nodes = Object.values(pos).map((p) => {
      const [fill, stroke, color] = style[p.n.kind] || style.step;
      const tag = { entry: "ENTRY POINT", step: "STEP", blocked: "BLOCKED", outcome: "OUTCOME", outcome_blocked: "OUTCOME (BLOCKED)" }[p.n.kind];
      return `<g><title>${E(p.n.label)} — ${p.n.chains.length} chain(s)</title><rect x="${p.x}" y="${p.y}" width="${W}" height="${p.h}" rx="10" fill="${fill}" stroke="${stroke}" stroke-width="1.3"/>
        <text x="${p.x + 12}" y="${p.y + 15}" font-size="8.5" font-weight="700" letter-spacing=".06em" fill="${color}" opacity=".75">${tag}</text>
        ${p.lines.map((l, i) => `<text x="${p.x + 12}" y="${p.y + 31 + i * 15}" font-size="12" fill="${color}">${E(l)}</text>`).join("")}</g>`;
    }).join("");
    return `<svg xmlns="http://www.w3.org/2000/svg" width="${WIDTH}" height="${H + PADY}" viewBox="0 0 ${WIDTH} ${H + PADY}" role="img" aria-label="Attack graph">
      <defs><marker id="ah" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#d92d20"/></marker>
      <marker id="ahp" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#f79009"/></marker>
      <marker id="ahg" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#98a2b3"/></marker></defs>${edges}${nodes}</svg>`;
  }

  // ── Report tabs ──────────────────────────────────────────────────────────
  const bar = (n, max, cls, title) => `<div class="${cls}" style="width:${max ? (100 * n) / max : 0}%" title="${E(title || n)}"></div>`;
  function riskBars(rows, label) {
    const max = Math.max(1, ...rows.map((b) => b.inherent));
    return `<div class="bars ir">${rows.map((b) => `<div class="row"><span>${E(label(b.key))}</span><div class="track stack">${bar(b.inherent, max, "seg-inh", `Before controls: ${b.inherent}`)}${bar(b.residual, max, "seg-res", `Residual: ${b.residual}`)}</div><b>${b.residual}</b></div>`).join("")}</div>
      <div class="legend"><span><i style="background:#fda29b"></i>before controls</span><span><i style="background:#b42318"></i>residual (confirmed + unverified)</span></div>`;
  }
  function overviewTab() {
    const open = res.findings.filter((f) => f.status === "open");
    const areas = [...new Set(open.map((f) => f.area))];
    const max = Math.max(1, ...areas.map((a) => open.filter((f) => f.area === a).length));
    const areaBars = areas.sort((a, b) => open.filter((f) => f.area === b).length - open.filter((f) => f.area === a).length).map((a) => {
      const segs = SEVS.map((s) => { const n = open.filter((f) => f.area === a && f.severity === s).length; return n ? `<div class="seg-${s}" style="width:${(100 * n) / max}%" title="${n} ${s}"></div>` : ""; }).join("");
      return `<div class="row"><span>${E(AREA[a])}</span><div class="track">${segs}</div><b>${open.filter((f) => f.area === a).length}</b></div>`;
    }).join("");
    const guide = res.guidance.map((g) => `<div class="guide"><div class="sub" style="margin:0 0 2px;color:#4338ca">For ${E(R.qById.caps.options.find((o) => o.value === g.cap).short)}</div><div class="gh">${E(g.headline)}</div><ul>${g.focus.map((x) => `<li>${E(x)}</li>`).join("")}</ul>${g.less ? `<div class="less">${E(g.less)}</div>` : ""}</div>`).join("");
    const fixes = res.fixFirst.map((g, i) => `<div class="fix"><div class="num">${i + 1}</div><div><div class="t">${E(g.label)}</div><div class="m">Reduces ${g.findings.length} risk${g.findings.length === 1 ? "" : "s"}${g.chains ? ` · breaks ${g.chains} attack chain${g.chains === 1 ? "" : "s"}` : ""}${g.controlType ? ` · ${E(g.controlType)}` : ""}</div></div></div>`).join("");
    const verify = res.toVerify.slice(0, 6).map((v) => `<div class="fix verify"><div class="num">?</div><div><div class="t">${E(v.label)}</div><div class="m">Settles ${v.findings.length} unverified risk${v.findings.length === 1 ? "" : "s"}${v.notAsked ? " · asked in Thorough mode" : ""}${S.persona === "sec" && v.evidence ? ` · evidence: ${E(v.evidence)}` : ""}</div></div></div>`).join("");
    const evidence = S.persona === "sec" && res.evidence.length ? `<div class="h4">Where to collect evidence</div><ul>${res.evidence.map((e) => `<li>${E(e)}</li>`).join("")}</ul>` : "";
    return `<div class="h4" style="margin-top:0">Executive summary</div><div class="execsum">${E(res.summary)}</div>
      <div class="two" style="margin-top:16px"><div class="card"><div style="font-weight:600;margin-bottom:6px">Confirmed open risks by area</div><div class="bars">${areaBars || '<div class="sub">No confirmed open risks.</div>'}</div>
        <div class="legend">${SEVS.map((s) => `<span><i class="seg-${s}" style="background:${{ Critical: "#d92d20", High: "#ef6820", Medium: "#fdb022", Low: "#98a2b3" }[s]}"></i>${s}</span>`).join("")}</div></div>
        <div class="card"><div style="font-weight:600;margin-bottom:6px">Risk before and after your controls, by lifecycle stage</div>${riskBars(res.breakdown.lifecycle, LABEL)}</div></div>
      ${guide ? `<div class="h4">Priorities for this kind of system</div><div class="two">${guide}</div>` : ""}
      <div class="h4">Fix these first</div><div class="sub">Root causes ranked by how much confirmed risk each fix removes, plus the attack chains it breaks.</div>${fixes || '<div class="empty">No confirmed gaps with your current answers.</div>'}
      ${verify ? `<div class="h4">Confirm these next</div><div class="sub">Unknown controls. Each answer turns unverified risks into confirmed or mitigated ones.</div>${verify}` : ""}
      ${evidence}
      ${open.length ? `<div class="h4">Highest confirmed risks</div>${open.slice(0, 5).map((f) => findingCard(f)).join("")}` : ""}`;
  }
  function risksTab() {
    const F = S.filters;
    const opt = (v, l, cur) => `<option value="${E(v)}" ${cur === v ? "selected" : ""}>${E(l)}</option>`;
    const areas = [...new Set(res.findings.map((f) => f.area))];
    const lcs = [...new Set(res.findings.map((f) => f.lifecycle))];
    const st = (f) => F.status === "all" || (F.status === "live" ? f.status !== "mitigated" : f.status === F.status);
    const shown = res.findings.filter((f) => (!F.sev || f.severity === F.sev) && (!F.area || f.area === F.area) && (!F.kind || f.kind === F.kind) && (!F.lifecycle || f.lifecycle === F.lifecycle) && st(f));
    return `<div class="filters">
      <div><label class="label-sm">Status</label><select class="select" data-filter="status">${opt("live", "Confirmed and unverified", F.status)}${opt("open", "Confirmed open only", F.status)}${opt("unverified", "Unverified only", F.status)}${opt("mitigated", "Mitigated by your controls", F.status)}${opt("all", "Everything", F.status)}</select></div>
      <div><label class="label-sm">Severity</label><select class="select" data-filter="sev">${opt("", "All severities", F.sev)}${SEVS.map((s) => opt(s, s, F.sev)).join("")}</select></div>
      <div><label class="label-sm">Area</label><select class="select" data-filter="area">${opt("", "All areas", F.area)}${areas.map((a) => opt(a, AREA[a], F.area)).join("")}</select></div>
      <div><label class="label-sm">Lifecycle</label><select class="select" data-filter="lifecycle">${opt("", "All stages", F.lifecycle)}${lcs.map((a) => opt(a, LABEL(a), F.lifecycle)).join("")}</select></div>
      <div><label class="label-sm">Type</label><select class="select" data-filter="kind">${opt("", "Threats and gaps", F.kind)}${opt("threat", "Attack threats", F.kind)}${opt("gap", "Governance gaps", F.kind)}</select></div></div>
      <div class="sub">${shown.length} finding${shown.length === 1 ? "" : "s"}</div>${shown.map((f) => findingCard(f)).join("") || '<div class="empty">Nothing matches these filters.</div>'}`;
  }
  const testSel = (id) => {
    const t = S.tests[id] || {};
    return `<div class="testrow"><label class="label-sm">Tested?</label><select class="select sm" data-test="${E(id)}">${RP.TEST_STATUS.map((v) => `<option value="${v}" ${(t.status || "untested") === v ? "selected" : ""}>${E(RP.TEST_STATUS_TXT[v])}</option>`).join("")}</select>${t.date ? `<span class="sub" style="margin:0">recorded ${E(t.date)}</span>` : ""}</div>`;
  };
  function pathCard(p) {
    const steps = p.nodes.map((id, i) => {
      const f = res.findings.find((x) => x.id === id);
      const e = i ? p.edges[i - 1] : null;
      return `<li class="${i === p.cutAt ? "break" : ""}">${e ? `<div class="k">${E(LABEL(e.kind))} · ${E(e.why)}</div>` : `<div class="k">Entry · ${E(LABEL(f.entry))}</div>`}
        <div class="lbl">${statusBadge(f)} ${E(f.title)}${i === p.cutAt ? ` <span class="pill">cheapest place to cut</span>` : ""}</div>
        <div>${f.controls.filter((c) => c.score < 1).slice(0, 3).map((m) => ctlChip(m)).join(" ")}</div></li>`;
    }).join("");
    return `<div class="chain ${p.status}"><div class="ch"><div class="ct">${E(findTitle(p.start))} → ${E(findTitle(p.end))}</div><div>${sev(p.priority, p.priority + " priority")}${p.status === "potential" ? `<span class="pill unv">Potential</span>` : ""}<span class="pill">Derived</span></div></div>
      <div class="sub" style="margin:4px 0 0">${p.nodes.length} steps · priority ${p.likelihood} × ${p.impact} = ${p.score} (heuristic)${p.variants ? ` · ${p.variants} other route${p.variants === 1 ? "" : "s"} between the same two points` : ""}</div>
      <ol class="walk">${steps}</ol>${testSel(p.id)}</div>`;
  }
  function chainsTab() {
    const by = (st) => res.chains.filter((c) => c.status === st);
    const conf = by("confirmed"), pot = by("potential"), blk = by("blocked");
    const P = res.paths;
    const shownPaths = S.showAllPaths ? P.paths : P.paths.slice(0, 8);
    const ends = Object.entries(P.byEnd).filter(([, ids]) => ids.length > 1).sort((a, b) => b[1].length - a[1].length);
    const tested = Object.values(S.tests).filter((t) => t.status !== "untested").length;
    return `<div class="sub">Attack paths built from the findings that apply to you. <b>Chains</b> are curated scenarios; <b>derived paths</b> come from typed relations between your findings. Priority orders work; it is not a probability and is not added to the overall rating. "Confirmed" and "potential" describe your answers; whether a path was actually <b>tested</b> is recorded separately (${tested} recorded).</div>
      <div class="h4">Attack chains</div>
      ${conf.map((c) => chainCard(c) + "").join("") || '<div class="empty">No confirmed attack chains with your current answers.</div>'}
      ${pot.length ? `<div class="h4">Potential chains (${pot.length})</div><div class="sub">Every step applies, but at least one rests on controls you haven't confirmed.</div>${pot.map(chainCard).join("")}` : ""}
      <div class="h4">Alternative paths (${P.distinct})</div>
      <div class="sub">${P.distinct ? `Distinct entry → outcome routes not already covered by a chain (${P.covered} route${P.covered === 1 ? " is" : "s are"} covered by chains above). Each step names the relation and why it enables the next.` : "No other routes link your findings."}</div>
      ${ends.length ? `<div class="card" style="margin-bottom:12px"><b>Outcomes with several routes:</b> ${ends.slice(0, 6).map(([end, ids]) => `${E(findTitle(end))} (${ids.length})`).join(" · ")}${P.shared.length ? `<div style="margin-top:6px"><b>Shared prerequisites:</b> ${P.shared.slice(0, 6).map((x) => `${E(findTitle(x.id))} (on ${x.paths} paths)`).join(" · ")}</div>` : ""}</div>` : ""}
      ${shownPaths.map(pathCard).join("")}
      ${P.paths.length > 8 ? `<button class="btn sm" data-act="toggle-paths">${S.showAllPaths ? "Show fewer" : `Show all ${P.paths.length}${P.truncated ? ` (of ${P.distinct})` : ""}`}</button>` : ""}
      ${blk.length || P.blocked.length ? `<div class="h4">Blocked by your controls</div><div class="sub">${blk.length} chain${blk.length === 1 ? "" : "s"} and ${P.blocked.length} relation${P.blocked.length === 1 ? "" : "s"} stop at a mitigated finding. Keep those controls tested.</div>${blk.map(chainCard).join("")}` : ""}`;
  }
  function graphTab() {
    const derived = S.graphDerived ? res.paths.paths.slice(0, 15).map((p) => ATM.pathAsChain(p, res.findings, res.answers)) : [];
    const all = res.chains.filter((c) => c.status !== "blocked" || S.showBlocked).concat(derived);
    const pick = all.find((c) => c.id === S.graphChain);
    const list = pick ? [pick] : all;
    const svg = graphSVG(list, !!pick || list.length <= 2);
    const opts = all.map((c) => `<option value="${E(c.id)}" ${S.graphChain === c.id ? "selected" : ""}>${E((c.status === "blocked" ? "Blocked" : CHAIN_STATUS[c.status] + " · " + c.priority) + " — " + c.title)}</option>`).join("");
    return `<div class="graph-toolbar"><div style="min-width:320px;flex:1;max-width:520px"><label class="label-sm">Show</label><select class="select" data-graph="chain"><option value="">All attack paths (${all.length})</option>${opts}</select></div>
      <label class="sub" style="margin:0;display:flex;gap:6px;align-items:center;cursor:pointer"><input type="checkbox" data-act="toggle-blocked" ${S.showBlocked ? "checked" : ""}> Show paths your controls block</label>
      <label class="sub" style="margin:0;display:flex;gap:6px;align-items:center;cursor:pointer"><input type="checkbox" data-act="toggle-derived" ${S.graphDerived ? "checked" : ""}> Include derived paths (top 15)</label></div>
      <div class="sub">Entry points on the left, outcomes on the right. <span style="color:#d92d20">Red</span> = confirmed path; <span style="color:#dc6803">orange dotted</span> = depends on unknown controls; <span style="color:#667085">grey dashed</span> = blocked by a control you have. ${pick ? "Each edge is labelled with the control that would stop it." : "Pick a single path to see the missing control on each step, or hover an edge."}</div>
      ${svg ? `<div class="graph-wrap">${svg}</div>` : '<div class="empty">No attack paths with your current answers.</div>'}
      ${pick ? chainCard(pick) : ""}`;
  }
  function quickWinsTab() {
    const live = res.findings.filter((f) => f.status !== "mitigated");
    if (!live.length) return '<div class="empty">No open or unverified risks.</div>';
    return `<div class="sub">Low-effort first steps for each risk, highest first. They reduce exposure quickly; the full mitigation is in each finding.</div>
      <table class="tbl"><thead><tr><th>Severity</th><th>Quick win</th><th>For</th></tr></thead><tbody>${live.map((f) => `<tr><td>${statusBadge(f)}</td><td>${E(f.quickWin)}</td><td>${E(f.title)}</td></tr>`).join("")}</tbody></table>`;
  }
  const COV_TXT = { open: "Open", unverified: "Unverified", mitigated: "Mitigated", not_applicable: "Not applicable here", not_mapped: "Not covered by these rules" };
  function frameworksTab() {
    return `<div class="sub">Each item is open, unverified, mitigated, not applicable to this system, or not covered by the current rule set (shown so gaps in the tool are visible). Only frameworks that apply to this system are shown; ATLAS shows only techniques relevant to it.</div>` +
      Object.entries(res.coverage).map(([fw, d]) => {
        const items = Object.entries(d.items);
        const n = (st) => items.filter(([, it]) => it.status === st).length;
        return `<div style="display:flex;justify-content:space-between;align-items:baseline;margin-top:10px;gap:12px;flex-wrap:wrap"><div style="font-weight:650">${E(d.label)} <span class="sub">(${E(d.version)}${d.status ? " · " + E(d.status) : ""}${d.mappedOn ? " · mapped " + E(d.mappedOn) : ""})</span></div><div class="sub" style="margin:0">${n("open")} open · ${n("unverified")} unverified · ${n("mitigated")} mitigated · ${n("not_applicable")} n/a${n("not_mapped") ? ` · ${n("not_mapped")} not covered` : ""}</div></div>
          <div class="cov">${items.map(([id, it]) => `<div class="${it.status}"><b>${E(id)}</b> ${id !== it.name ? E(it.name) : ""}${it.previous ? ` <span class="sub">· was ${E(it.previous)}</span>` : ""}<div class="m">${E(COV_TXT[it.status])}${it.findings.length ? ` · ${it.findings.length} finding(s)` : ""}${it.chains.length ? ` · ${it.chains.length} chain(s)` : ""}</div></div>`).join("")}</div>`;
      }).join("") + `<div class="legend"><span><i style="background:#d92d20"></i>open</span><span><i style="background:#f79009"></i>unverified</span><span><i style="background:#079455"></i>mitigated</span><span><i style="background:#d0d5dd"></i>not applicable</span><span><i style="background:#7a5af8"></i>not covered by these rules</span></div>`;
  }
  const listFew = (ids, n) => ids.slice(0, n || 4).map((x) => E(findTitle(x))).join("; ") + (ids.length > (n || 4) ? ` <span class="sub">and ${ids.length - (n || 4)} more</span>` : "");
  const STATE_CLS = { gaps: "dotr", not_assessed: "dotw", no_gaps_found: "doto-ok", not_mapped: "dotm", not_applicable: "doto" };
  function complianceTab() {
    if (!res.compliance.length) return `<div class="empty">No regulations triggered by your data, sector and jurisdictions. In Thorough mode you can target SOC 2, ISO 27001, ISO 42001, ISO/IEC 23894 or NIST AI RMF.</div>`;
    return `<div class="sub">Every clause gets one of five states. <b>No gaps found</b> only means each related control this tool asks about was answered "yes" — it is not a compliance attestation. A mapping aid, not legal advice.</div>` +
      res.compliance.map((r) => `<div class="card" style="margin-bottom:14px"><div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap"><div style="font-weight:650">${E(r.name)}</div><span class="pill">${E(r.status)}</span></div>
        ${r.note ? `<div class="sub" style="margin-top:6px">${E(r.note)}</div>` : ""}
        <div class="tally">${Object.entries(ATM.FIVE_STATES).map(([k, l]) => `<span class="${STATE_CLS[k]}">● ${r.tally[k]} ${E(l.toLowerCase())}</span>`).join("")}</div>
        <table class="tbl" style="margin-top:8px"><thead><tr><th>Clause</th><th>Requirement</th><th>State</th><th>Why · traceability</th></tr></thead><tbody>
        ${r.clauses.map((c) => `<tr class="st-${c.state}"><td>${E(c.ref)}</td><td>${E(c.title)}</td><td style="min-width:150px"><span class="${STATE_CLS[c.state]}">●</span> ${E(c.stateLabel)}</td><td>${E(c.why)}${c.findings.length ? `<div>Gaps: ${listFew(c.findings)}</div>` : ""}${c.unverified.length ? `<div>Unverified: ${listFew(c.unverified, 3)}</div>` : ""}${S.persona === "sec" && c.controls.length ? `<details><summary class="toggle">Controls and evidence (${c.controls.length})</summary><ul>${c.controls.map((x) => `<li>${E(STATUS_TXT[x.status])}: ${E(x.fix)}${x.evidence ? ` — <i>${E(x.evidence)}</i>` : ""}</li>`).join("")}</ul></details>` : ""}</td></tr>`).join("")}
        </tbody></table></div>`).join("");
  }
  function coverageTab() {
    const c = res.completeness;
    const secRows = c.sections.map((s) => `<div class="row"><span>${E(s.title)}</span><div class="track"><div class="seg-c" style="width:${s.percent}%"></div></div><b>${s.known}/${s.total}</b></div>`).join("");
    const tbl = (rows, label) => `<table class="tbl"><thead><tr><th>${E(label)}</th><th>Confirmed</th><th>Unverified</th><th>Mitigated</th><th>Before controls</th><th>Residual</th></tr></thead><tbody>${rows.map((b) => `<tr><td>${E(LABEL(b.key))}</td><td>${b.open}</td><td>${b.unverified}</td><td>${b.mitigated}</td><td>${b.inherent}</td><td>${b.residual}</td></tr>`).join("")}</tbody></table>`;
    const types = ["preventive", "detective", "corrective"].map((t) => {
      const qs = res.asked.map((id) => R.qById[id]).filter((q) => q.type === "control" && q.control_type === t);
      const cnt = { in_place: 0, partial: 0, missing: 0, unknown: 0 };
      for (const q of qs) { const a = res.answers[q.id]; const o = q.options.find((x) => x.value === a); if (!o || a === "unsure") cnt.unknown++; else if (o.score === "yes") cnt.in_place++; else if (o.score === "partial") cnt.partial++; else if (o.score === "no") cnt.missing++; }
      const n = Object.values(cnt).reduce((a, b) => a + b, 0) || 1;
      return `<div class="row"><span>${E(LABEL(t))}</span><div class="track">${bar(cnt.in_place, n, "seg-ok", cnt.in_place + " in place")}${bar(cnt.partial, n, "seg-Medium", cnt.partial + " partial")}${bar(cnt.missing, n, "seg-Critical", cnt.missing + " missing")}${bar(cnt.unknown, n, "seg-Low", cnt.unknown + " unknown")}</div><b>${cnt.in_place}/${qs.length}</b></div>`;
    }).join("");
    const t = res.riskTotals;
    return `<div class="sub">How complete this assessment is, and where the risk sits across the AI lifecycle, system components and attack vectors.</div>
      <div class="two"><div class="card"><div style="font-weight:600">Assessment completeness: ${c.percent}% · ${E(c.level)}</div><div class="sub">${c.known} of ${c.total} applicable questions answered. ${c.unknownControls} control${c.unknownControls === 1 ? " is" : "s are"} unknown${c.notAskedControls ? ` (${c.notAskedControls} only asked in Thorough mode)` : ""}.</div><div class="bars">${secRows}</div></div>
        <div class="card"><div style="font-weight:600">Control effectiveness by type</div><div class="sub">Applicable controls in place, partial, missing or unknown.</div><div class="bars">${types}</div>
        <div class="legend"><span><i style="background:#079455"></i>in place</span><span><i style="background:#fdb022"></i>partial</span><span><i style="background:#d92d20"></i>missing</span><span><i style="background:#98a2b3"></i>unknown</span></div>
        <div style="margin-top:12px;font-weight:600">Total risk score</div><div class="sub" style="margin:2px 0 0">Before controls ${t.inherent} · after controls ${t.residual} · confirmed only ${t.confirmed}</div></div></div>
      <div class="h4">By lifecycle stage</div>${tbl(res.breakdown.lifecycle, "Lifecycle")}
      <div class="h4">By component</div>${riskBars(res.breakdown.component, LABEL)}
      <div class="h4">By attack vector</div>${tbl(res.breakdown.vector, "Vector")}`;
  }
  const STATUS_CLS = { in_place: "ok", partial: "Medium", missing: "Critical", unknown: "Low" };
  function controlsTab() {
    const list = res.controls;
    const act = list.filter((c) => c.exposes.length), ok = list.filter((c) => !c.exposes.length);
    const rows = act.map((c) => `<tr><td><span class="pill">${E(c.priority)}</span></td><td><b>${E(c.fix)}</b><div class="sub" style="margin:2px 0 0">${E(c.controlType)}${S.persona === "sec" && c.evidence ? ` · evidence: ${E(c.evidence)}` : ""}</div></td>
      <td>${sev(STATUS_CLS[c.status], STATUS_TXT[c.status])}</td><td>${c.exposes.length}<div class="sub" style="margin:0">risk ${c.residual}</div></td><td>${c.protects.length}</td><td>${E(c.components.map(LABEL).join(", "))}</td><td>${c.chains.length}</td><td>${c.pathsCut}/${c.pathsOn}</td><td>${E(c.leverage)}</td></tr>`).join("");
    // Columns: controls that recur across the most live risks. Rows: live risks touched by them.
    const liveF = res.findings.filter((f) => f.status !== "mitigated");
    const freq = {};
    for (const f of liveF) for (const c of f.controls) if (c.score < 1) freq[c.q] = (freq[c.q] || 0) + 1;
    const topC = act.filter((c) => freq[c.q] >= 2).sort((a, b) => freq[b.q] - freq[a.q] || b.rank - a.rank).slice(0, 8);
    const hits = (f) => topC.filter((c) => f.controls.some((x) => x.q === c.q && x.score < 1)).length;
    const topF = liveF.filter((f) => hits(f) > 0).sort((a, b) => hits(b) - hits(a) || b.score - a.score).slice(0, 15);
    const cell = (f, c) => { const x = f.controls.find((y) => y.q === c.q); return x ? `<td class="mx ${x.status}" title="${E(STATUS_TXT[x.status])}">${{ in_place: "✓", partial: "½", missing: "✗", unknown: "?" }[x.status]}</td>` : `<td class="mx"></td>`; };
    const matrix = topF.length && topC.length ? `<div class="h4">Threat-to-control matrix</div><div class="sub">The controls that recur across the most live risks (columns), and the risks they touch (rows). ✗ missing · ½ partial · ? unknown · ✓ in place.</div>
      <div class="mxwrap"><table class="tbl matrix"><thead><tr><th>Risk</th>${topC.map((c, i) => `<th title="${E(c.fix)}">C${i + 1}</th>`).join("")}</tr></thead><tbody>${topF.map((f) => `<tr><td>${statusBadge(f)} ${E(f.title)}</td>${topC.map((c) => cell(f, c)).join("")}</tr>`).join("")}</tbody></table></div>
      <div class="sub">${topC.map((c, i) => `C${i + 1} = ${E(c.fix)}`).join(" · ")}</div>` : "";
    return `<div class="sub">Each control, what it protects and what is still exposed without it. <b>Leverage</b> is high when a control addresses 3+ live risks across 2+ components. "Paths cut" counts derived paths where this control is the only gap at some step. Priority: Now / Next / Later. Control answers are self-reported; see Evidence.</div>
      ${act.length ? `<div class="mxwrap"><table class="tbl"><thead><tr><th>When</th><th>Control</th><th>Status</th><th>Risks exposed</th><th>Protects</th><th>Components</th><th>Chains</th><th>Paths cut / on</th><th>Leverage</th></tr></thead><tbody>${rows}</tbody></table></div>` : '<div class="empty">No control gaps with your current answers.</div>'}
      ${matrix}
      ${ok.length ? `<div class="h4">Controls in place (${ok.filter((c) => c.status === "in_place").length})</div><div class="sub">${ok.filter((c) => c.status === "in_place").map((c) => `${E(c.fix)}${c.chainsBlocked.length ? ` (blocks ${c.chainsBlocked.length} chain${c.chainsBlocked.length === 1 ? "" : "s"})` : ""}`).join(" · ")}</div>` : ""}`;
  }
  function evidenceTab() {
    const ctl = res.controls;
    const ev = S.evidence;
    const o = (v, l, cur) => `<option value="${E(v)}" ${cur === v ? "selected" : ""}>${E(l)}</option>`;
    const list = ev.map((e) => {
      const st = RP.evidenceStatus(e); const c = R.qById[e.control];
      return `<tr><td>${E(c ? T(c.fix_label || c.ask) : e.control)}${e.finding ? `<div class="sub" style="margin:0">${E(findTitle(e.finding))}</div>` : ""}</td><td>${E(LABEL(e.type))}</td><td>${E(e.ref)}${e.description ? `<div class="sub" style="margin:0">${E(e.description)}</div>` : ""}</td>
        <td><select class="select sm" data-ev-status="${E(e.id)}">${RP.EV_STATUS.map((v) => o(v, RP.EV_STATUS_TXT[v], e.status)).join("")}</select>${st === "expired" ? ' <span class="pill unv">expired</span>' : ""}</td>
        <td>${E(e.added || "")}${e.expires ? `<div class="sub" style="margin:0">expires ${E(e.expires)}</div>` : ""}</td><td><button class="btn sm ghost" data-act="ev-del" data-id="${E(e.id)}">Remove</button></td></tr>`;
    }).join("");
    const counts = RP.EV_STATUS.concat("expired").map((k) => `${ev.filter((e) => RP.evidenceStatus(e) === k).length} ${RP.EV_STATUS_TXT[k].toLowerCase()}`).join(" · ");
    const missing = ctl.filter((c) => c.status === "in_place" && !ev.some((e) => e.control === c.q && ["reviewed", "validated"].includes(RP.evidenceStatus(e))));
    return `<div class="banner">Evidence is recorded as references and notes, kept in this browser and exported only when you export. Adding evidence never changes a control's answer or a risk rating, and "validated" means a person reviewed it, not that this tool verified it.</div>
      <div class="card" style="margin-top:12px"><div style="font-weight:600">Add evidence</div><div class="evgrid">
        <div><label class="label-sm">Control</label><select class="select" id="evControl">${ctl.map((c) => o(c.q, c.fix, "")).join("")}</select></div>
        <div><label class="label-sm">Finding (optional)</label><select class="select" id="evFinding">${o("", "—", "")}${res.findings.map((f) => o(f.id, f.title, "")).join("")}</select></div>
        <div><label class="label-sm">Type</label><select class="select" id="evType">${RP.EV_TYPES.map((v) => o(v, LABEL(v), "document")).join("")}</select></div>
        <div><label class="label-sm">Status</label><select class="select" id="evStatus">${RP.EV_STATUS.map((v) => o(v, RP.EV_STATUS_TXT[v], "supplied")).join("")}</select></div>
        <div class="half"><label class="label-sm">Reference (link, file name, ticket)</label><input class="input" id="evRef" maxlength="500"></div>
        <div><label class="label-sm">Expires</label><input class="input" type="date" id="evExpires"></div>
        <div class="full"><label class="label-sm">Description / reviewer notes</label><input class="input" id="evDesc" maxlength="1000"></div>
      </div><div style="margin-top:10px"><button class="btn primary sm" data-act="ev-add">Add evidence</button></div></div>
      <div class="sub" style="margin-top:12px">${ev.length} record${ev.length === 1 ? "" : "s"}: ${E(counts)}</div>
      ${list ? `<div class="mxwrap"><table class="tbl"><thead><tr><th>Control / finding</th><th>Type</th><th>Reference</th><th>Status</th><th>Dates</th><th></th></tr></thead><tbody>${list}</tbody></table></div>` : ""}
      ${missing.length ? `<div class="h4">Controls answered "yes" without reviewed evidence (${missing.length})</div><div class="sub">${missing.map((c) => E(c.fix)).join(" · ")}</div>` : ""}`;
  }
  function compareTab() {
    const o = (v, l, cur) => `<option value="${E(v)}" ${cur === v ? "selected" : ""}>${E(l)}</option>`;
    const base = S.compareFile ? { label: S.compareFile.label, answers: S.compareFile.answers, mode: S.mode, rulesVersion: S.compareFile.rulesVersion, history: [] }
      : snaps.find((x) => x.id === S.compareWith);
    let body = '<div class="empty">Save a snapshot now, update your answers as you fix things, then compare. Or load an earlier exported file as the baseline.</div>';
    if (base) {
      const prev = ATM.evaluate(R, base.answers, { mode: S.mode, persona: S.persona });
      const idx = snaps.findIndex((x) => x.id === base.id);
      const d = RP.compare(prev, res, idx > 0 ? snaps.slice(0, idx) : []);
      const t = d.totals;
      const li = (xs, f) => xs.length ? `<ul>${xs.map((x) => `<li>${f(x)}</li>`).join("")}</ul>` : '<div class="sub">None.</div>';
      const rulesNote = base.rulesVersion && base.rulesVersion !== RULES_VERSION ? `Baseline was recorded with rules v${E(base.rulesVersion)}; both sides are re-evaluated with the current rules v${E(RULES_VERSION)}, so differences come from your answers, not from rule changes.` : `Both sides evaluated with rules v${E(RULES_VERSION)}.`;
      body = `<div class="sub">${rulesNote}${base.recorded ? ` When saved, it was rated ${E(base.recorded.overall)} with ${base.recorded.open} confirmed risks.` : ""}</div>
        <div class="kpis"><div class="kpi"><div class="n">${E(t.overall.from)} → ${E(t.overall.to)}</div><div class="l">Overall (confirmed)</div></div>
          <div class="kpi"><div class="n">${t.residual.change > 0 ? "+" : ""}${t.residual.change}</div><div class="l">Residual risk score (${t.residual.from} → ${t.residual.to})</div></div>
          <div class="kpi"><div class="n">${t.completeness.from}% → ${t.completeness.to}%</div><div class="l">Completeness</div></div>
          <div class="kpi"><div class="n">${d.resolved.length} / ${d.newFindings.length} / ${d.reopened.length}</div><div class="l">Resolved / new / reopened</div></div>
          <div class="kpi"><div class="n">${t.paths.from} → ${t.paths.to}</div><div class="l">Derived attack paths</div></div></div>
        <div class="two"><div class="card"><b>New findings</b>${li(d.newFindings, (x) => `${sev(x.severity)} ${E(x.title)}${x.status === "unverified" ? " (unverified)" : ""}`)}<b>Reopened</b>${li(d.reopened, (x) => `${sev(x.severity)} ${E(x.title)} <span class="sub">was ${E(x.was)}</span>`)}<b>Severity changes</b>${li(d.severityChanged, (x) => `${E(x.title)}: ${E(x.from)} → ${E(x.to)}`)}<b>Confirmed ↔ unverified</b>${li(d.statusChanged, (x) => `${E(x.title)}: ${E(x.from)} → ${E(x.to)}`)}</div>
          <div class="card"><b>Resolved</b>${li(d.resolved, (x) => `${E(x.title)} <span class="sub">${E(x.how)}</span>`)}<b>Attack chains</b>${li(d.chainsNew.map((x) => ({ ...x, k: "new" })).concat(d.chainsClosed.map((x) => ({ ...x, k: "closed" }))), (x) => `${x.k === "new" ? "New" : "Closed"}: ${E(x.title)}`)}<b>Control changes</b>${li(d.controlsChanged, (x) => `${E(x.label)}: ${E(STATUS_TXT[x.from] || x.from)} → ${E(STATUS_TXT[x.to] || x.to)}`)}</div></div>
        <div style="margin-top:12px"><button class="btn sm" data-act="export-compare">Download comparison (Markdown)</button></div>`;
    }
    return `<div class="sub">Snapshots are saved in this browser only (up to 30). They can be lost if browser data is cleared, aren't shared between devices or browsers, and aren't kept when "Don't keep answers on this device" is on. Download important versions.</div>
      <div class="card"><div class="cmpbar"><div style="flex:1;min-width:200px"><label class="label-sm">Snapshot label</label><input class="input" id="snapLabel" maxlength="80" placeholder="e.g. Before security fixes"></div><button class="btn primary sm" data-act="snap-save">Save snapshot of current assessment</button></div>
      <div class="cmpbar" style="margin-top:10px"><div style="flex:1;min-width:240px"><label class="label-sm">Compare current assessment with</label><select class="select" data-act="compare-with">${o("", "Choose a snapshot…", S.compareWith)}${snaps.slice().reverse().map((x) => o(x.id, `${x.label || "Snapshot"} · ${x.date.slice(0, 16).replace("T", " ")} · ${x.recorded.overall}`, S.compareWith)).join("")}</select></div>
        <label class="btn sm">Or load a file as baseline<input type="file" accept="application/json" class="visually-hidden" data-act="compare-import"></label>
        ${S.compareWith ? `<button class="btn sm ghost" data-act="snap-del" data-id="${E(S.compareWith)}">Delete this snapshot</button>` : ""}</div>
      ${S.compareFile ? `<div class="sub">Baseline file: ${E(S.compareFile.label)} <button class="btn sm ghost" data-act="compare-clear">Clear</button></div>` : ""}</div>
      ${body}`;
  }
  function exportTab() {
    return `<div class="two"><div class="card"><div style="font-weight:650">Report</div><div class="sub" style="margin-top:4px">Summary, ratings before and after controls, attack chains with test plans, every finding with attack path, evidence, test plan, framework mapping and fix, compliance states and coverage.</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn primary" data-act="print" data-mode="technical">Technical report (PDF)</button><button class="btn" data-act="export-md">Technical (Markdown)</button></div>
        <div class="sub" style="margin-top:10px">Executive report: architecture, scope, inherent vs residual risk, top risks, critical paths, lifecycle distribution and a fix roadmap.</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" data-act="print" data-mode="executive">Executive report (PDF)</button><button class="btn" data-act="export-md-exec">Executive (Markdown)</button></div></div>
      <div class="card"><div style="font-weight:650">Data</div><div class="sub" style="margin-top:4px">For pen-test planning, ticketing or your own tooling. CSV has one row per finding; JSON follows schema version ${E(RP.RESULT_SCHEMA_VERSION)}.</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" data-act="export-csv">Findings (CSV)</button><button class="btn" data-act="export-json">Full result (JSON)</button><button class="btn" data-act="export-answers">Answers (JSON)</button><button class="btn" data-act="export-evidence">Evidence (CSV)</button></div></div></div>
      <div class="banner" style="margin-top:16px">Exports are generated in your browser. Nothing is uploaded anywhere. Exported files contain your answers — store and share them as you would any security assessment.</div>`;
  }
  function reportPage(idx) {
    if (!(S.answers.caps || []).length) return `<div class="empty">Start with <b>What are you building?</b> — the report fills in as you answer.<div style="margin-top:12px"><button class="btn primary" data-act="go" data-i="0">Go to the first step</button></div></div>`;
    const open = res.findings.filter((f) => f.status === "open"), unv = res.findings.filter((f) => f.status === "unverified");
    const conf = res.chains.filter((c) => c.status === "confirmed").length, pot = res.chains.filter((c) => c.status === "potential").length, blk = res.chains.filter((c) => c.status === "blocked").length;
    const mit = res.findings.length - open.length - unv.length;
    const groups = [
      ["Findings", [["overview", "Overview", ""], ["risks", "Risks", open.length + unv.length], ["chains", "Attack paths", conf + pot + res.paths.distinct], ["graph", "Attack graph", ""]]],
      ["Fix", [["controls", "Controls", ""], ["quick", "Quick wins", ""]]],
      ["Assurance", [["coverage", "Coverage", ""], ["frameworks", "Frameworks", ""], ["compliance", "Compliance", res.compliance.length || ""], ["evidence", "Evidence", S.evidence.length || ""]]],
      ["Share", [["compare", "Compare", snaps.length || ""], ["export", "Export", ""]]],
    ];
    const body = { overview: overviewTab, risks: risksTab, chains: chainsTab, graph: graphTab, controls: controlsTab, quick: quickWinsTab, coverage: coverageTab,
      frameworks: frameworksTab, compliance: complianceTab, evidence: evidenceTab, compare: compareTab, export: exportTab }[S.tab] || overviewTab;
    const c = res.completeness;
    const firstGap = steps.findIndex((sid) => sid !== "report" && sid !== "setup" && (() => { const [d, t] = progress(sid); return d < t; })());
    const SEVC = { Critical: "crit", High: "high", Medium: "med", Low: "low", None: "none" };
    const stat = (n, l, sub) => `<div class="cv-stat"><div class="n">${n}</div><div class="l">${E(l)}</div>${sub ? `<div class="s">${sub}</div>` : ""}</div>`;
    const status = c.percent < 70
      ? `<div class="cv-status"><span class="dot warn"></span><div><b>Preliminary.</b> ${c.percent}% of applicable questions answered; ${c.unknownControls} control${c.unknownControls === 1 ? " is" : "s are"} still unknown, so ${unv.length} risk${unv.length === 1 ? " is" : "s are"} unverified.${res.potentialOverall !== res.overall ? ` The rating could rise to <b>${E(res.potentialOverall)}</b>.` : ""}</div>${firstGap >= 0 ? `<button class="btn sm" data-act="go" data-i="${firstGap}">Continue answering →</button>` : ""}</div>`
      : c.unknownControls ? `<div class="cv-status"><span class="dot info"></span><div>${c.unknownControls} control${c.unknownControls === 1 ? " is" : "s are"} unknown; ${unv.length} risk${unv.length === 1 ? " is" : "s are"} unverified${res.potentialOverall !== res.overall ? ` (could rise to <b>${E(res.potentialOverall)}</b>)` : ""}.</div>${firstGap >= 0 ? `<button class="btn sm" data-act="go" data-i="${firstGap}">Answer them →</button>` : ""}</div>` : "";
    return `<section class="cover">
        <div class="cv-top">
          <div class="cv-id"><div class="eyebrow">Threat model report</div>
            <input class="title-input" id="projName" placeholder="Untitled assessment" value="${E(S.project)}" maxlength="120" aria-label="Assessment name" title="Click to rename">
            <div class="cv-meta">${new Date().toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" })}<span>·</span>${S.mode === "quick" ? "Quick" : "Thorough"} assessment<span>·</span>${E(PERSONA[S.persona])} view<span>·</span>rules v${E(RULES_VERSION)}</div></div>
          <div class="cv-rating r-${SEVC[res.overall]}"><div class="k">Overall risk</div><div class="v">${E(res.overall === "None" ? "No confirmed risks" : res.overall)}</div><div class="s">From confirmed findings.<br>Before your controls: ${E(res.inherentOverall)}</div></div>
        </div>
        <div class="cv-stats">
          ${stat(open.length, "Confirmed risks")}${stat(unv.length, "Unverified")}${stat(mit, "Mitigated")}
          ${stat(conf, "Attack chains", pot ? `+${pot} potential` : blk ? `${blk} blocked` : "")}
          <div class="cv-stat"><div class="n">${c.percent}%</div><div class="l">Complete</div><div class="bar"><i style="width:${c.percent}%"></i></div></div>
        </div>
        ${status}
      </section>
      <nav class="tabbar" role="tablist" aria-label="Report sections">${groups.map(([g, ts]) => `<div class="tg"><div class="tg-l">${E(g)}</div><div class="tg-b">${ts.map(([k, l, n]) =>
        `<button role="tab" class="tab ${S.tab === k ? "on" : ""}" aria-selected="${S.tab === k}" data-act="tab" data-t="${k}">${E(l)}${n !== "" ? `<span class="cnt">${E(n)}</span>` : ""}</button>`).join("")}</div></div>`).join("")}</nav>
      ${body()}
      <div style="margin-top:22px"><button class="btn" data-act="go" data-i="${idx - 1}">← Back to questions</button></div>`;
  }

  // ── Modals (share link, unlock link) ─────────────────────────────────────
  function modal() {
    const m = S.modal; if (!m) return "";
    let body = "";
    if (m.kind === "share") {
      body = `<h2>Share this assessment</h2>
        <div class="banner warn" style="margin:10px 0">A share link contains your answers (data types, controls, weaknesses). Treat it like the assessment itself. <b>Without a passphrase the link is only Base64-encoded — that is not encryption;</b> anyone who sees the link can read it.</div>
        <label class="side-check"><input type="checkbox" id="shProj" ${m.includeProject !== false ? "checked" : ""}> Include the assessment name</label>
        <label class="label-sm" for="shPass" style="margin-top:10px">Passphrase (recommended, 8+ characters)</label>
        <input class="input" id="shPass" type="password" autocomplete="new-password" placeholder="Leave empty for an unprotected link">
        <div class="sub">Encrypted in your browser with AES-GCM (key from PBKDF2-SHA256, ${RP.PBKDF2_ITERATIONS.toLocaleString()} iterations). Send the passphrase through a different channel.</div>
        ${m.link ? `<label class="label-sm" style="margin-top:12px">Link (${m.encrypted ? "encrypted" : "NOT encrypted"})</label><textarea class="input" rows="3" readonly id="shLink">${E(m.link)}</textarea>` : ""}
        ${m.error ? `<div class="banner warn" style="margin-top:10px">${E(m.error)}</div>` : ""}
        <div class="mrow"><button class="btn" data-act="modal-close">Close</button><button class="btn primary" data-act="share-make">${m.link ? "Create again" : "Create link"}</button>${m.link ? `<button class="btn" data-act="share-copy">Copy</button>` : ""}</div>`;
    } else if (m.kind === "unlock") {
      body = `<h2>Open a protected assessment</h2><div class="sub">This link is encrypted. Enter the passphrase you were given.</div>
        <input class="input" id="unPass" type="password" autocomplete="off" style="margin-top:10px">
        ${m.error ? `<div class="banner warn" style="margin-top:10px">${E(m.error)}</div>` : ""}
        <div class="mrow"><button class="btn" data-act="modal-close">Cancel</button><button class="btn primary" data-act="unlock">Open</button></div>`;
    } else if (m.kind === "project") {
      body = `<h2>Save, open or share</h2>
        <div class="pm">
          <div class="pm-row"><div><b>Download a copy</b><div class="sub" style="margin:2px 0 0">Save your answers and evidence notes to a file, to keep or to continue later.</div></div><button class="btn sm" data-act="export-answers">Download</button></div>
          <div class="pm-row"><div><b>Open a saved file</b><div class="sub" style="margin:2px 0 0">Continue from a file you downloaded earlier. It replaces your current answers.</div></div><label class="btn sm">Choose file<input type="file" accept="application/json" class="visually-hidden" data-act="import"></label></div>
          <div class="pm-row"><div><b>Share a link</b><div class="sub" style="margin:2px 0 0">Send this assessment to someone. You can protect the link with a passphrase.</div></div><button class="btn sm" data-act="share">Create link…</button></div>
        </div>
        <label class="side-check pm-keep"><input type="checkbox" data-act="keep-local" ${noStore ? "" : "checked"}> Keep my answers in this browser
          <span class="sub" style="margin:0">Untick on a shared computer: everything saved here is deleted, including snapshots and older versions.</span></label>
        <div class="mrow"><button class="btn primary" data-act="modal-close">Done</button></div>`;
    } else if (m.kind === "example") {
      const x = EXAMPLES.find((e) => e.id === m.id);
      body = `<h2>Load the example “${E(x ? x.name : "")}”?</h2><div class="sub">This replaces your current answers. Download them first if you want to keep them.</div>
        <div class="mrow"><button class="btn" data-act="modal-close">Cancel</button><button class="btn" data-act="export-answers">Download mine first</button><button class="btn primary" data-act="example-confirm" data-id="${E(m.id)}">Replace with example</button></div>`;
    } else if (m.kind === "plain-loaded") {
      body = `<h2>Assessment loaded from a link</h2><div class="sub">This link was not encrypted, so anyone who saw it could read these answers. Use a passphrase-protected link next time.</div>
        <div class="mrow"><button class="btn primary" data-act="modal-close">OK</button></div>`;
    }
    return `<div class="modal-bg"><div class="modal" role="dialog" aria-modal="true">${body}</div></div>`;
  }

  // ── Exports ──────────────────────────────────────────────────────────────
  function download(name, mime, data) {
    if (window.self !== window.top) toast("If nothing downloads, this viewer blocks downloads — open the app from GitHub Pages or a local copy");
    const url = URL.createObjectURL(new Blob([data], { type: mime }));
    const a = Object.assign(document.createElement("a"), { href: url, download: name });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }
  const meta = (mode) => ({ project: S.project, evidence: S.evidence, tests: S.tests, persona: S.persona, rulesVersion: RULES_VERSION, mode });
  const toMarkdown = (mode) => RP.toMarkdown(R, res, meta(mode));
  const toCSV = () => RP.toCSV(R, res, meta());
  function printView(mode) {
    const md = toMarkdown(mode);
    let inTable = false;
    const html = md.split("\n").map((l) => {
      if (/^\|/.test(l)) {
        if (/^\|[-| ]+\|$/.test(l)) return "";
        const cells = l.slice(1, -1).split("|").map((c) => c.trim());
        const row = `<tr>${cells.map((c) => `<td>${E(c)}</td>`).join("")}</tr>`;
        if (!inTable) { inTable = true; return `<table class="ptbl">${row}`; }
        return row;
      }
      const close = inTable ? "</table>" : ""; inTable = false;
      return close + (() => {
      if (l.startsWith("### ")) return `<h3>${E(l.slice(4))}</h3>`;
      if (l.startsWith("## ")) return `<h2>${E(l.slice(3))}</h2>`;
      if (l.startsWith("# ")) return `<h1>${E(l.slice(2))}</h1>`;
      if (/^\s*(- |\d+\. )/.test(l)) return `<div style="margin-left:${l.startsWith("   ") ? 30 : 12}px">${E(l.trim()).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>")}</div>`;
      if (l.startsWith("> ")) return `<p><i>${E(l.slice(2))}</i></p>`;
      if (!l.trim()) return "";
      return `<p>${E(l).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>").replace(/_(.+)_/g, "<i>$1</i>")}</p>`;
      })();
    }).join("\n") + (inTable ? "</table>" : "");
    document.getElementById("print").innerHTML = html + `<p style="color:#667085;font-size:9pt;margin-top:20pt">Generated by ModelX. Deterministic, rule-based assessment; not a substitute for a penetration test or legal advice.</p>`;
  }
  function toast(msg) {
    const t = Object.assign(document.createElement("div"), { className: "toast", textContent: msg });
    document.body.appendChild(t); setTimeout(() => t.remove(), 2600);
  }
  const slug = () => (S.project || "ai-threat-model").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "ai-threat-model";

  // ── Render + events ──────────────────────────────────────────────────────
  function render() {
    compute();
    const idx = S.step;
    const page = steps[idx] === "report" ? reportPage(idx) : steps[idx] === "setup" ? setupPage() : questionPage(steps[idx], idx);
    document.getElementById("side").innerHTML = sidebar();
    document.body.dataset.persona = S.persona;
    document.getElementById("main").innerHTML = page;
    document.getElementById("modal").innerHTML = modal();
    document.title = (S.project ? S.project + " · " : "") + "ModelX";
    save();
  }
  function setAnswer(qid, v) {
    if (v === "" || v === null || (Array.isArray(v) && !v.length)) delete S.answers[qid]; else S.answers[qid] = v;
  }
  document.addEventListener("change", (ev) => {
    const el = ev.target;
    if (el.matches("select[data-q]")) { setAnswer(el.dataset.q, el.value); render(); }
    else if (el.matches('input[type=checkbox][data-q="caps"]')) {
      const cur = new Set(S.answers.caps || []); el.checked ? cur.add(el.dataset.v) : cur.delete(el.dataset.v);
      setAnswer("caps", R.qById.caps.options.map((o) => o.value).filter((v) => cur.has(v))); render();
    } else if (el.matches('input[data-act="ms-opt"]')) {
      const q = R.qById[el.dataset.q], cur = new Set(S.answers[q.id] || []);
      el.checked ? cur.add(el.dataset.v) : cur.delete(el.dataset.v);
      setAnswer(q.id, q.options.map((o) => o.value).filter((v) => cur.has(v))); render();
    } else if (el.matches("select[data-filter]")) { S.filters[el.dataset.filter] = el.value; render(); }
    else if (el.matches('input[data-act="toggle-blocked"]')) { S.showBlocked = el.checked; render(); }
    else if (el.matches('select[data-act="example-pick"]')) {
      const id = el.value; if (!EXAMPLES.some((e) => e.id === id)) return;
      if (Object.keys(S.answers).length) { S.modal = { kind: "example", id }; render(); }
      else loadExample(id);
    } else if (el.matches('input[data-act="keep-local"]')) {
      noStore = !el.checked;
      try { RP.setNoStore(localStorage, noStore); } catch (e) { /* ignore */ }
      toast(noStore ? "Answers removed from this device and won't be saved" : "Answers will be saved in this browser"); render();
    }
    else if (el.matches('select[data-graph="chain"]')) { S.graphChain = el.value; render(); }
    else if (el.matches('input[data-act="toggle-derived"]')) { S.graphDerived = el.checked; S.graphChain = ""; render(); }
    else if (el.matches("select[data-test]")) {
      const id = el.dataset.test;
      if (el.value === "untested") delete S.tests[id]; else S.tests[id] = { status: el.value, date: new Date().toISOString().slice(0, 10) };
      S.tests = RP.sanitizeTests(R, S.tests); save(); render();
    } else if (el.matches("select[data-ev-status]")) {
      const e = S.evidence.find((x) => x.id === el.dataset.evStatus);
      if (e) { e.status = el.value; if (el.value !== "supplied") e.reviewed_on = new Date().toISOString().slice(0, 10); S.evidence = RP.sanitizeEvidence(R, S.evidence); save(); render(); }
    } else if (el.matches('select[data-act="compare-with"]')) { S.compareWith = el.value; S.compareFile = null; render(); }
    else if (el.matches('input[data-act="compare-import"]') && el.files[0]) {
      const name = el.files[0].name;
      el.files[0].text().then((txt) => {
        try { const d = RP.parseSaved(R, txt); S.compareFile = { label: RP.cleanText(name, 80), answers: d.answers, rulesVersion: d.rulesVersion }; S.compareWith = ""; render(); toast("Baseline loaded"); }
        catch (e) { toast("That file isn't a saved answers or result file"); }
      });
    }
    else if (el.matches('input[data-act="import"]') && el.files[0]) {
      el.files[0].text().then((txt) => {
        try { const d = RP.parseSaved(R, txt); loadPayload(d); render(); toast("Answers loaded"); }
        catch (e) { toast("That file isn't a saved answers file"); }
      });
    }
  });
  function loadExample(id) {
    const x = EXAMPLES.find((e) => e.id === id); if (!x) return;
    loadPayload({ answers: x.answers, project: x.name }); S.step = 1; render(); toast("Example loaded: " + x.name);
  }
  document.addEventListener("input", (ev) => {
    if (ev.target.id === "projName") { S.project = RP.cleanText(ev.target.value, 120); save(); }
  });
  document.addEventListener("click", (ev) => {
    const el = ev.target.closest("[data-act]");
    if (S.openMs && !ev.target.closest(".ms")) { S.openMs = null; if (!el) { render(); return; } }
    if (!el) return;
    const act = el.dataset.act;
    if (act === "go") { S.step = Number(el.dataset.i); S.openMs = null; render(); window.scrollTo(0, 0); }
    else if (act === "persona") { S.persona = el.dataset.v; render(); }
    else if (act === "mode") { S.mode = el.dataset.v; render(); }
    else if (act === "tab") { S.tab = el.dataset.t; render(); }
    else if (act === "ms-toggle") { S.openMs = S.openMs === el.dataset.q ? null : el.dataset.q; render(); }
    else if (act === "ms-remove") { ev.stopPropagation(); const q = el.dataset.q; setAnswer(q, (S.answers[q] || []).filter((v) => v !== el.dataset.v)); render(); }
    else if (act === "pick") { const q = el.dataset.q; setAnswer(q, S.answers[q] === el.dataset.v ? "" : el.dataset.v); render(); }
    else if (act === "chip") {
      const q = R.qById[el.dataset.q], cur = new Set(S.answers[q.id] || []);
      cur.has(el.dataset.v) ? cur.delete(el.dataset.v) : cur.add(el.dataset.v);
      // "None"-style options are exclusive
      const none = q.options.find((o) => o.value === "none");
      if (none && el.dataset.v === "none" && cur.has("none")) { cur.clear(); cur.add("none"); } else if (none && el.dataset.v !== "none") cur.delete("none");
      setAnswer(q.id, q.options.map((o) => o.value).filter((v) => cur.has(v))); render();
    }
    else if (act === "example-confirm") loadExample(el.dataset.id);
    else if (act === "project-menu") { ev.preventDefault(); S.modal = { kind: "project" }; render(); }
    else if (act === "new") {
      if (Object.keys(S.answers).length && !S.confirmNew) { S.confirmNew = true; render(); setTimeout(() => { if (S.confirmNew) { S.confirmNew = false; render(); } }, 4000); return; }
      S = { ...fresh(), persona: S.persona };
      try { for (const k of LEGACY) localStorage.removeItem(k); } catch (e) { /* ignore */ } // cleared answers must not come back via migration
      render();
    } else if (act === "export-answers") download(slug() + "-answers.json", "application/json", JSON.stringify({ project: S.project, rulesVersion: RULES_VERSION, answers: S.answers, evidence: S.evidence, tests: S.tests }, null, 2));
    else if (act === "export-md") download(slug() + ".md", "text/markdown", toMarkdown("technical"));
    else if (act === "export-md-exec") download(slug() + "-executive.md", "text/markdown", toMarkdown("executive"));
    else if (act === "export-evidence") download(slug() + "-evidence.csv", "text/csv", RP.evidenceCSV(R, S.evidence));
    else if (act === "toggle-paths") { S.showAllPaths = !S.showAllPaths; render(); }
    else if (act === "ev-add") {
      const g = (id) => document.getElementById(id).value;
      const rec = { id: rid("ev"), control: g("evControl"), finding: g("evFinding"), type: g("evType"), status: g("evStatus"), ref: g("evRef"), description: g("evDesc"),
        expires: g("evExpires"), added: new Date().toISOString().slice(0, 10), snapshot: snaps.length ? snaps[snaps.length - 1].id : undefined };
      const clean = RP.sanitizeEvidence(R, S.evidence.concat(rec));
      if (clean.length === S.evidence.length) { toast("Add a reference or a description"); return; }
      S.evidence = clean; save(); render(); toast("Evidence recorded — it doesn't change any rating");
    } else if (act === "ev-del") { S.evidence = S.evidence.filter((x) => x.id !== el.dataset.id); save(); render(); }
    else if (act === "snap-save") {
      const label = RP.cleanText(document.getElementById("snapLabel").value || "", 80);
      snaps = RP.sanitizeSnapshots(R, snaps.concat(RP.makeSnapshot(res, { label, project: S.project }, rid("snap"))));
      save(); render(); toast(noStore ? "Snapshot kept for this session only (storage is off)" : "Snapshot saved in this browser");
    } else if (act === "snap-del") { snaps = snaps.filter((x) => x.id !== el.dataset.id); S.compareWith = ""; save(); render(); }
    else if (act === "compare-clear") { S.compareFile = null; render(); }
    else if (act === "export-compare") {
      const base = S.compareFile || snaps.find((x) => x.id === S.compareWith); if (!base) return;
      const prev = ATM.evaluate(R, base.answers, { mode: S.mode, persona: S.persona });
      download(slug() + "-comparison.md", "text/markdown", RP.comparisonMarkdown(RP.compare(prev, res, []), { project: S.project, baseline: base.label || base.date, current: new Date().toISOString().slice(0, 10), rulesNote: `rules v${RULES_VERSION}` }));
    }
    else if (act === "export-csv") download(slug() + "-findings.csv", "text/csv", toCSV());
    else if (act === "export-json") download(slug() + "-result.json", "application/json", JSON.stringify(RP.toJSON(R, res, meta("technical")), null, 2));
    else if (act === "print") { printMode = el.dataset.mode || "technical"; printView(printMode); window.print(); }
    else if (act === "share") { S.modal = { kind: "share", includeProject: true }; render(); }
    else if (act === "modal-close") { S.modal = null; pendingEncrypted = null; render(); }
    else if (act === "share-make") {
      const pass = document.getElementById("shPass").value;
      const incP = document.getElementById("shProj").checked;
      const payload = { v: 1, project: incP ? S.project : "", answers: S.answers };
      const base = location.origin + location.pathname + "#";
      const done = (frag, enc) => { S.modal = { kind: "share", includeProject: incP, link: base + frag, encrypted: enc }; render(); };
      if (pass) RP.encodeEncrypted(payload, pass).then((f) => done(f, true), (e) => { S.modal = { ...S.modal, error: e.message }; render(); });
      else done(RP.encodePlain(payload), false);
    } else if (act === "share-copy") {
      const link = S.modal && S.modal.link;
      (navigator.clipboard ? navigator.clipboard.writeText(link) : Promise.reject()).then(() => toast(S.modal.encrypted ? "Encrypted link copied — send the passphrase separately" : "Link copied — anyone with it can read these answers"), () => toast("Couldn't copy here — select the link and copy it"));
    } else if (act === "unlock") {
      const pass = document.getElementById("unPass").value;
      RP.decrypt(pendingEncrypted, pass).then((d) => { pendingEncrypted = null; loadPayload(d); render(); toast("Assessment opened"); },
        (e) => { S.modal = { kind: "unlock", error: e.message }; render(); });
    }
  });
  let printMode = "technical";
  window.addEventListener("beforeprint", () => printView(printMode));
  if (migratedFrom) setTimeout(() => toast("Your saved assessment from the previous version was carried over."), 300);
  window.addEventListener("afterprint", () => { printMode = "technical"; });
  render();
})();
