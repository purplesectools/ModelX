/* ModelX — report exports, input sanitising and share-link encoding.
 * Pure functions (no DOM), so they are unit-tested in Node. Browser: window.ATMReport. */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.ATMReport = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const RESULT_SCHEMA = "https://aimlthreats.com/schema/modelx-result-1.json";
  const RESULT_SCHEMA_VERSION = "1.1";
  const FW_SHORT = { owasp_llm: "OWASP LLM", owasp_ml: "OWASP ML", owasp_asi: "OWASP Agentic", owasp_mcp: "OWASP MCP", atlas: "MITRE ATLAS", nist_ai_rmf: "NIST AI RMF", nist_genai: "NIST AI 600-1" };
  const AREA = { llm: "LLM", rag: "RAG", agent: "Agent", mcp: "MCP", harness: "Harness", training: "Model & training", media: "Media", edge: "Edge", platform: "Platform" };
  const PERSONA = { ai: "AI engineer", sec: "Pen tester / security" };
  const STATUS_TXT = { missing: "Not in place", partial: "Partly in place", unknown: "Unknown", in_place: "In place" };
  const FINDING_STATUS = { open: "Confirmed open", unverified: "Unverified", mitigated: "Mitigated" };
  const CHAIN_STATUS = { confirmed: "Confirmed", potential: "Potential", blocked: "Blocked" };
  const REM_PRIORITY = ["P1", "P2", "P3", "P4"];
  const REM_STATUS = ["not_started", "in_progress", "fixed", "risk_accepted", "false_positive"];
  const REM_STATUS_TXT = { not_started: "Not started", in_progress: "In progress", fixed: "Fixed (verify)", risk_accepted: "Risk accepted", false_positive: "Not applicable / false positive" };
  const LIMITS = { project: 120, owner: 80, notes: 1000, short: 500 };
  const DATE = /^\d{4}-\d{2}-\d{2}$/;
  const EV_TYPES = ["document", "screenshot", "test_output", "configuration", "ticket", "other"];
  const EV_STATUS = ["supplied", "reviewed", "validated", "rejected"];
  const EV_STATUS_TXT = { supplied: "Supplied (not reviewed)", reviewed: "Reviewed", validated: "Validated by reviewer", rejected: "Rejected", expired: "Expired" };
  const TEST_STATUS = ["untested", "exploited", "partially_exploited", "not_exploitable"];
  const TEST_STATUS_TXT = { untested: "Untested", exploited: "Exploited in test", partially_exploited: "Partly exploited", not_exploitable: "Not exploitable in test" };
  const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const oneLine = (v, n) => cleanText(v, n).replace(/[\r\n]+/g, " ");
  const today = () => new Date().toISOString().slice(0, 10);

  // ── Escaping and sanitising ──────────────────────────────────────────────
  const escapeHTML = (s) => String(s === undefined || s === null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  // Strip control characters (keep tab/newline) from free text.
  const cleanText = (v, n) => String(v === undefined || v === null ? "" : v).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").slice(0, n);

  /** Keep only known question ids and option values. Anything else is dropped. */
  function sanitizeAnswers(R, a) {
    const out = {};
    if (!a || typeof a !== "object" || Array.isArray(a)) return out;
    for (const [k, v] of Object.entries(a)) {
      if (!Object.prototype.hasOwnProperty.call(R.qById, k)) continue;
      const q = R.qById[k];
      const ok = new Set(q.options.map((o) => o.value));
      if (Array.isArray(v)) { if (q.type !== "multi") continue; const f = [...new Set(v.map(String).filter((x) => ok.has(x)))]; if (f.length) out[k] = f; }
      else if (q.type !== "multi" && ok.has(String(v))) out[k] = String(v);
    }
    return out;
  }

  /** Remediation tracking: owner, priority, target date, status, notes per threat id. */
  function sanitizeRemediation(R, rem) {
    const out = {};
    if (!rem || typeof rem !== "object" || Array.isArray(rem)) return out;
    for (const [id, r] of Object.entries(rem)) {
      if (!Object.prototype.hasOwnProperty.call(R.tById, id) || !r || typeof r !== "object") continue;
      const x = {};
      if (r.owner) x.owner = cleanText(r.owner, LIMITS.owner).replace(/[\r\n]/g, " ");
      if (REM_PRIORITY.includes(r.priority)) x.priority = r.priority;
      if (typeof r.target === "string" && /^\d{4}-\d{2}-\d{2}$/.test(r.target)) x.target = r.target;
      if (REM_STATUS.includes(r.status)) x.status = r.status;
      if (r.notes) x.notes = cleanText(r.notes, LIMITS.notes);
      if (r.description) x.description = cleanText(r.description, LIMITS.notes);
      if (r.compensating) x.compensating = cleanText(r.compensating, LIMITS.short);
      if (r.accepted_by) x.accepted_by = oneLine(r.accepted_by, LIMITS.owner);
      if (typeof r.accepted_until === "string" && DATE.test(r.accepted_until)) x.accepted_until = r.accepted_until;
      if (r.approval_notes) x.approval_notes = cleanText(r.approval_notes, LIMITS.notes);
      if (r.closure_evidence) x.closure_evidence = cleanText(r.closure_evidence, LIMITS.short);
      if (Object.keys(x).length) out[id] = x;
    }
    return out;
  }

  // ── Browser storage ──────────────────────────────────────────────────────
  /** Every key this app uses. LEGACY lists earlier versions' assessment keys, read once for migration. */
  const STORAGE = { current: "atm.state.v3", snapshots: "atm.snapshots.v1", noStore: "atm.nostore", legacy: ["atm.state.v2"] };
  // Any assessment-data key, including versions this build doesn't know about.
  const ASSESSMENT_KEY = /^atm\.(state|snapshots)(\.|$)/;
  /** Remove all assessment data (current, snapshots, every legacy version). Keeps only the no-storage flag.
   *  Returns the keys removed. Works with any Storage-like object (localStorage, or a test double). */
  function purgeAssessmentData(storage) {
    const keys = new Set([STORAGE.current, STORAGE.snapshots, ...STORAGE.legacy]);
    for (let i = 0; i < storage.length; i++) { const k = storage.key(i); if (k && ASSESSMENT_KEY.test(k)) keys.add(k); }
    const removed = [];
    for (const k of keys) if (storage.getItem(k) !== null) { storage.removeItem(k); removed.push(k); }
    return removed;
  }
  /** Turn no-storage mode on (purges everything) or off. */
  function setNoStore(storage, on) {
    if (on) { storage.setItem(STORAGE.noStore, "1"); return purgeAssessmentData(storage); }
    storage.removeItem(STORAGE.noStore); return [];
  }

  /** Remediation helpers for filters and dashboards. */
  function remState(r, now) {
    const d = now || today();
    const x = r || {};
    return {
      owner: !!x.owner, open: !x.status || ["not_started", "in_progress"].includes(x.status),
      overdue: !!x.target && x.target < d && !["fixed", "risk_accepted", "false_positive"].includes(x.status || ""),
      accepted: x.status === "risk_accepted", acceptanceExpired: x.status === "risk_accepted" && !!x.accepted_until && x.accepted_until < d,
    };
  }

  /** Evidence records: references and notes only. Evidence never changes a control's answer. */
  function sanitizeEvidence(R, list) {
    if (!Array.isArray(list)) return [];
    const out = [], ids = new Set();
    for (const e of list.slice(0, 500)) {
      if (!e || typeof e !== "object") continue;
      const id = /^ev-[a-z0-9]{4,24}$/.test(e.id) ? e.id : null;
      if (!id || ids.has(id)) continue;
      const q = R.qById[e.control];
      if (!q || q.type !== "control") continue;
      const x = { id, control: e.control, type: EV_TYPES.includes(e.type) ? e.type : "other", status: EV_STATUS.includes(e.status) ? e.status : "supplied" };
      if (e.finding && has(R.tById, e.finding)) x.finding = e.finding;
      x.ref = oneLine(e.ref || "", LIMITS.short);
      if (e.description) x.description = cleanText(e.description, LIMITS.notes);
      if (e.reviewer_notes) x.reviewer_notes = cleanText(e.reviewer_notes, LIMITS.notes);
      for (const k of ["added", "expires", "reviewed_on"]) if (typeof e[k] === "string" && DATE.test(e[k])) x[k] = e[k];
      if (e.snapshot && /^snap-[a-z0-9]{4,24}$/.test(e.snapshot)) x.snapshot = e.snapshot;
      if (!x.ref && !x.description) continue;
      ids.add(id); out.push(x);
    }
    return out;
  }
  const evidenceStatus = (e, now) => (e.expires && e.expires < (now || today()) ? "expired" : e.status);

  /** Test results recorded against attack chains and derived paths. */
  function sanitizeTests(R, t) {
    const out = {};
    if (!t || typeof t !== "object" || Array.isArray(t)) return out;
    const chainIds = new Set(R.chains.map((c) => c.id));
    for (const [id, v] of Object.entries(t)) {
      const ok = chainIds.has(id) || (/^p:[a-z0-9_>]+$/.test(id) && id.slice(2).split(">").every((x) => has(R.tById, x)));
      if (!ok || !v || typeof v !== "object" || !TEST_STATUS.includes(v.status)) continue;
      const x = { status: v.status };
      if (typeof v.date === "string" && DATE.test(v.date)) x.date = v.date;
      if (v.notes) x.notes = cleanText(v.notes, LIMITS.notes);
      out[id] = x;
    }
    return out;
  }

  /** Saved assessment versions, kept in this browser only. */
  function sanitizeSnapshots(R, list) {
    if (!Array.isArray(list)) return [];
    const out = [];
    for (const s of list.slice(-30)) {
      if (!s || typeof s !== "object" || !/^snap-[a-z0-9]{4,24}$/.test(s.id)) continue;
      const answers = sanitizeAnswers(R, s.answers);
      if (!Object.keys(answers).length) continue;
      const rec = s.recorded && typeof s.recorded === "object" ? s.recorded : {};
      out.push({
        id: s.id, label: oneLine(s.label || "", 80), date: typeof s.date === "string" ? s.date.slice(0, 25) : "",
        rulesVersion: oneLine(s.rulesVersion || "", 20), mode: s.mode === "thorough" ? "thorough" : "quick",
        project: oneLine(s.project || "", LIMITS.project), answers, remediation: sanitizeRemediation(R, s.remediation),
        recorded: { overall: oneLine(rec.overall || "", 12), open: Number(rec.open) || 0, unverified: Number(rec.unverified) || 0, residual: Number(rec.residual) || 0, completeness: Number(rec.completeness) || 0,
          statuses: rec.statuses && typeof rec.statuses === "object" ? Object.fromEntries(Object.entries(rec.statuses).filter(([k, v]) => has(R.tById, k) && ["open", "unverified", "mitigated"].includes(v))) : {} },
      });
    }
    return out;
  }
  function makeSnapshot(res, meta, id) {
    return {
      id, label: meta.label || "", date: meta.date || new Date().toISOString(), rulesVersion: res.rulesVersion, mode: res.mode, project: meta.project || "",
      answers: res.answers, remediation: meta.remediation || {},
      recorded: { overall: res.overall, open: res.findings.filter((f) => f.status === "open").length, unverified: res.findings.filter((f) => f.status === "unverified").length,
        residual: res.riskTotals.residual, completeness: res.completeness.percent, statuses: Object.fromEntries(res.findings.map((f) => [f.id, f.status])) },
    };
  }

  /** Compare two evaluated assessments (both evaluated with the same rules), plus optional history
   *  of earlier snapshots' recorded statuses, to find reopened findings. */
  function compare(prev, cur, history) {
    const P = Object.fromEntries(prev.findings.map((f) => [f.id, f]));
    const C = Object.fromEntries(cur.findings.map((f) => [f.id, f]));
    const isLive = (f) => f && f.status !== "mitigated";
    const everOpen = (id) => (history || []).some((h) => h.recorded && h.recorded.statuses && h.recorded.statuses[id] === "open");
    const out = { newFindings: [], resolved: [], reopened: [], severityChanged: [], statusChanged: [], controlsChanged: [], chainsNew: [], chainsClosed: [], chainsChanged: [] };
    for (const f of cur.findings) {
      const p = P[f.id];
      if (isLive(f) && !isLive(p)) {
        if (everOpen(f.id) || (p && p.status === "mitigated")) out.reopened.push({ id: f.id, title: f.title, severity: f.severity, status: f.status, was: p ? p.status : "absent" });
        else out.newFindings.push({ id: f.id, title: f.title, severity: f.severity, status: f.status });
      } else if (p && isLive(f) && isLive(p)) {
        if (p.severity !== f.severity) out.severityChanged.push({ id: f.id, title: f.title, from: p.severity, to: f.severity, fromScore: p.score, toScore: f.score });
        if (p.status !== f.status) out.statusChanged.push({ id: f.id, title: f.title, from: p.status, to: f.status });
      }
    }
    for (const p of prev.findings) if (isLive(p) && !isLive(C[p.id])) out.resolved.push({ id: p.id, title: p.title, severity: p.severity, how: C[p.id] ? "mitigated" : "no longer applies" });
    const pc = Object.fromEntries((prev.controls || []).map((c) => [c.q, c])), cc = Object.fromEntries((cur.controls || []).map((c) => [c.q, c]));
    for (const q of new Set([...Object.keys(pc), ...Object.keys(cc)])) {
      const a = pc[q] ? pc[q].status : "not applicable", b = cc[q] ? cc[q].status : "not applicable";
      if (a !== b) out.controlsChanged.push({ q, label: (cc[q] || pc[q]).fix, from: a, to: b });
    }
    const pch = Object.fromEntries(prev.chains.map((c) => [c.id, c])), cch = Object.fromEntries(cur.chains.map((c) => [c.id, c]));
    const live = (c) => c && c.status !== "blocked";
    for (const c of cur.chains) { const p = pch[c.id]; if (live(c) && !live(p)) out.chainsNew.push({ id: c.id, title: c.title, status: c.status }); else if (p && live(c) && p.status !== c.status) out.chainsChanged.push({ id: c.id, title: c.title, from: p.status, to: c.status }); }
    for (const p of prev.chains) if (live(p) && !live(cch[p.id])) out.chainsClosed.push({ id: p.id, title: p.title, now: cch[p.id] ? "blocked" : "no longer applies" });
    out.totals = {
      overall: { from: prev.overall, to: cur.overall },
      residual: { from: prev.riskTotals.residual, to: cur.riskTotals.residual, change: cur.riskTotals.residual - prev.riskTotals.residual },
      confirmed: { from: prev.riskTotals.confirmed, to: cur.riskTotals.confirmed, change: cur.riskTotals.confirmed - prev.riskTotals.confirmed },
      completeness: { from: prev.completeness.percent, to: cur.completeness.percent },
      paths: { from: prev.paths ? prev.paths.distinct : 0, to: cur.paths ? cur.paths.distinct : 0 },
    };
    out.controlsChanged.sort((a, b) => a.q.localeCompare(b.q));
    return out;
  }

  function comparisonMarkdown(d, meta) {
    const m = meta || {};
    const L = [`# Assessment comparison${m.project ? " — " + m.project : ""}`, "", `Baseline: ${m.baseline || "previous"} · current: ${m.current || "now"}${m.rulesNote ? " · " + m.rulesNote : ""}`, ""];
    const t = d.totals;
    L.push(`- Overall (confirmed): ${t.overall.from} → ${t.overall.to}`, `- Residual risk score: ${t.residual.from} → ${t.residual.to} (${t.residual.change >= 0 ? "+" : ""}${t.residual.change})`,
      `- Confirmed risk score: ${t.confirmed.from} → ${t.confirmed.to}`, `- Completeness: ${t.completeness.from}% → ${t.completeness.to}%`, `- Distinct derived attack paths: ${t.paths.from} → ${t.paths.to}`, "");
    const sec = (h, xs, f) => { if (xs.length) { L.push(`## ${h} (${xs.length})`, "", ...xs.map((x) => "- " + f(x)), ""); } };
    sec("New findings", d.newFindings, (x) => `${x.title} — ${x.severity}${x.status === "unverified" ? " (unverified)" : ""}`);
    sec("Reopened findings", d.reopened, (x) => `${x.title} — ${x.severity} (was ${x.was})`);
    sec("Resolved findings", d.resolved, (x) => `${x.title} — ${x.how}`);
    sec("Severity changes", d.severityChanged, (x) => `${x.title}: ${x.from} → ${x.to}`);
    sec("Confirmed / unverified changes", d.statusChanged, (x) => `${x.title}: ${x.from} → ${x.to}`);
    sec("Control status changes", d.controlsChanged, (x) => `${x.label}: ${x.from} → ${x.to}`);
    sec("New attack chains", d.chainsNew, (x) => `${x.title} (${x.status})`);
    sec("Closed attack chains", d.chainsClosed, (x) => `${x.title} — ${x.now}`);
    return L.join("\n");
  }

  const EV_COLUMNS = ["evidence_id", "control", "control_question", "finding", "type", "reference", "description", "status", "added", "reviewed_on", "expires", "reviewer_notes", "snapshot"];
  function evidenceCSV(R, list) {
    const rows = list.map((e) => [e.id, e.control, R.qById[e.control] ? ATMtext(R.qById[e.control].ask) : "", e.finding || "", e.type, e.ref, e.description, evidenceStatus(e), e.added, e.reviewed_on, e.expires, e.reviewer_notes, e.snapshot]);
    return [EV_COLUMNS, ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n");
  }
  const ATMtext = (v) => (v && typeof v === "object" ? v.sec || v.ai : String(v || ""));

  /** Parse a saved answers / result file. Returns { project, answers, remediation } or throws. */
  function parseSaved(R, txt) {
    if (typeof txt !== "string" || txt.length > 2000000) throw new Error("File too large");
    const d = JSON.parse(txt);
    if (!d || typeof d !== "object") throw new Error("Not an answers file");
    const answers = sanitizeAnswers(R, d.answers);
    if (!Object.keys(answers).length) throw new Error("No recognised answers");
    return { project: cleanText(d.project || "", LIMITS.project).replace(/[\r\n]/g, " "), answers, remediation: sanitizeRemediation(R, d.remediation),
      evidence: sanitizeEvidence(R, d.evidence), tests: sanitizeTests(R, d.tests), rulesVersion: oneLine((d.tool && d.tool.rules) || d.rulesVersion || "", 20) };
  }

  // ── Share links ──────────────────────────────────────────────────────────
  // Plain links (#a=) are base64url-encoded JSON. Base64 is NOT encryption: anyone with the link can read it.
  // Protected links (#e=) are AES-GCM encrypted with a key derived from a passphrase (PBKDF2-SHA256).
  const PBKDF2_ITERATIONS = 310000;
  const utf8 = (s) => new TextEncoder().encode(s);
  const fromUtf8 = (b) => new TextDecoder().decode(b);
  function b64urlEncode(bytes) {
    let bin = ""; for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function b64urlDecode(s) {
    if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("Bad link");
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }
  const subtle = () => { const c = (typeof crypto !== "undefined" && crypto) || (typeof globalThis !== "undefined" && globalThis.crypto); if (!c || !c.subtle) throw new Error("This browser has no Web Crypto"); return c; };
  async function deriveKey(pass, salt) {
    const c = subtle();
    const base = await c.subtle.importKey("raw", utf8(pass), "PBKDF2", false, ["deriveKey"]);
    return c.subtle.deriveKey({ name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  function encodePlain(payload) { return "a=" + b64urlEncode(utf8(JSON.stringify(payload))); }
  async function encodeEncrypted(payload, pass) {
    if (!pass || pass.length < 8) throw new Error("Use a passphrase of at least 8 characters");
    const c = subtle();
    const salt = c.getRandomValues(new Uint8Array(16)), iv = c.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(pass, salt);
    const ct = new Uint8Array(await c.subtle.encrypt({ name: "AES-GCM", iv }, key, utf8(JSON.stringify(payload))));
    const out = new Uint8Array(1 + 16 + 12 + ct.length); out[0] = 1; out.set(salt, 1); out.set(iv, 17); out.set(ct, 29);
    return "e=" + b64urlEncode(out);
  }
  /** Returns { kind: "plain"|"encrypted"|null, data? } for a location hash (without '#'). */
  function readHash(hash) {
    const h = String(hash || "").replace(/^#/, "");
    if (h.length > 200000) throw new Error("Link too long");
    if (h.startsWith("a=")) return { kind: "plain", data: JSON.parse(fromUtf8(b64urlDecode(h.slice(2)))) };
    if (h.startsWith("e=")) return { kind: "encrypted", blob: h.slice(2) };
    return { kind: null };
  }
  async function decrypt(blob, pass) {
    const raw = b64urlDecode(blob);
    if (raw[0] !== 1 || raw.length < 30) throw new Error("Unsupported link version");
    const key = await deriveKey(pass, raw.slice(1, 17));
    try {
      const pt = await subtle().subtle.decrypt({ name: "AES-GCM", iv: raw.slice(17, 29) }, key, raw.slice(29));
      return JSON.parse(fromUtf8(new Uint8Array(pt)));
    } catch (e) { throw new Error("Wrong passphrase or damaged link"); }
  }

  // ── Exports ──────────────────────────────────────────────────────────────
  const fwLines = (R, maps) => Object.entries(maps || {}).map(([fw, ids]) => `${FW_SHORT[fw] || fw}: ${ids.map((i) => `${i}${(R.frameworks[fw] && R.frameworks[fw].items && R.frameworks[fw].items[i] && R.frameworks[fw].items[i] !== i) ? " " + R.frameworks[fw].items[i] : ""}`).join(", ")}`);
  const titleOf = (res, id) => { const f = res.findings.find((x) => x.id === id); return f ? f.title : id; };
  const remLine = (r) => r ? [r.status && REM_STATUS_TXT[r.status], r.priority, r.owner && "owner " + r.owner, r.target && "due " + r.target].filter(Boolean).join(" · ") : "";

  const ansText = (R, qid, v) => {
    const q = R.qById[qid]; if (!q || v === undefined) return "";
    return [].concat(v).map((x) => { const o = q.options.find((y) => y.value === x); return o ? (o.short || ATMtext(o.label)) : x; }).join(", ");
  };
  function architectureLines(R, res) {
    const a = res.answers;
    const rows = [["Building", "caps"], ["ML task", "ml_task"], ["Model source", "model_origin"], ["Hosting", "hosting"], ["Who can reach it", "exposure"], ["Multi-tenant", "multi_tenant"],
      ["Data", "data"], ["Decisions about people", "decisions"], ["Sector", "sector"], ["Jurisdictions", "jurisdictions"], ["Stage", "stage"], ["Business criticality", "criticality"],
      ["Agent tools", "tools"], ["Training setup", "training_setup"]];
    return rows.filter(([, q]) => a[q] !== undefined).map(([l, q]) => `| ${l} | ${ansText(R, q, a[q])} |`);
  }

  function executiveMarkdown(R, res, meta) {
    const m = meta || {}, rem = m.remediation || {};
    const L = [];
    const date = m.date || new Date().toISOString().slice(0, 10);
    const open = res.findings.filter((f) => f.status === "open"), unv = res.findings.filter((f) => f.status === "unverified");
    L.push(`# Threat model — executive report${m.project ? ": " + m.project : ""}`, "", `_ModelX · ${date} · ${res.mode} assessment · rules ${res.rulesVersion || m.rulesVersion || ""}_`, "");
    L.push("## Summary", "", res.summary, "");
    L.push("| Measure | Value |", "|---|---|",
      `| Overall rating, confirmed risks (residual) | ${res.overall} |`, `| If unknown controls are missing | ${res.potentialOverall} |`, `| Before any controls (inherent) | ${res.inherentOverall} |`,
      `| Confirmed open / unverified / mitigated | ${open.length} / ${unv.length} / ${res.findings.length - open.length - unv.length} |`,
      `| Total risk score before → after controls | ${res.riskTotals.inherent} → ${res.riskTotals.residual} |`,
      `| Assessment completeness | ${res.completeness.percent}% (${res.completeness.level}) |`, "");
    L.push("## Architecture and scope", "", "| | |", "|---|---|", ...architectureLines(R, res), "");
    L.push(`Scope: ${res.asked.length} applicable questions asked in ${res.mode} mode; ${res.completeness.unknownControls} controls unknown. Answers are self-reported and not independently verified.`, "");
    if (open.length) {
      L.push("## Top risks and business impact", "");
      for (const f of open.slice(0, 5)) L.push(`- **${f.severity} — ${f.title}.** ${f.consequence} _(${f.lifecycle.replace(/_/g, " ")}, ${f.component.replace(/_/g, " ")})_`);
      L.push("");
    }
    const crit = res.chains.filter((c) => c.status === "confirmed").slice(0, 4);
    const alt = ((res.paths && res.paths.paths) || []).filter((p) => p.status === "confirmed").slice(0, 3);
    if (crit.length || alt.length) {
      L.push("## Critical attack paths", "", "_Priority is a heuristic for ordering work, not a probability._", "");
      for (const c of crit) L.push(`- **${c.title}** (${c.priority} priority) — ${c.outcome}. Easiest place to break it: ${c.steps[c.breakAt].label}.`);
      for (const p of alt) L.push(`- ${p.nodes.map((id) => titleOf(res, id)).join(" → ")} (${p.priority} priority, derived)`);
      L.push("");
    }
    L.push("## Risk by lifecycle stage", "", "| Stage | Confirmed | Unverified | Before controls | Residual |", "|---|---|---|---|---|",
      ...res.breakdown.lifecycle.map((b) => `| ${b.key.replace(/_/g, " ")} | ${b.open} | ${b.unverified} | ${b.inherent} | ${b.residual} |`), "");
    const road = (res.controls || []).filter((c) => c.exposes.length);
    if (road.length) {
      L.push("## Remediation roadmap", "", "| When | Control | Risks it addresses | Owner | Target |", "|---|---|---|---|---|");
      for (const c of road.slice(0, 12)) {
        const rs = c.exposes.map((id) => rem[id]).filter(Boolean);
        const owner = [...new Set(rs.map((r) => r.owner).filter(Boolean))].join(", ") || "unassigned";
        const target = rs.map((r) => r.target).filter(Boolean).sort()[0] || "—";
        L.push(`| ${c.priority} | ${c.fix} | ${c.exposes.length} | ${owner} | ${target} |`);
      }
      L.push("");
    }
    if (res.compliance.length) {
      L.push("## Compliance position", "", "_Mapping aid only. Not legal advice or a compliance attestation._", "");
      for (const r of res.compliance) L.push(`- **${r.name}** (${r.status}): ${r.tally.gaps} clause(s) with gaps, ${r.tally.not_assessed} not assessed, ${r.tally.not_mapped} outside this tool.`);
      L.push("");
    }
    L.push("> Deterministic, rule-based threat model. Not a penetration test, audit or legal advice.");
    return L.join("\n");
  }

  function toMarkdown(R, res, meta) {
    if (meta && meta.mode === "executive") return executiveMarkdown(R, res, meta);
    const m = meta || {}, rem = m.remediation || {};
    const L = [];
    const date = m.date || new Date().toISOString().slice(0, 10);
    L.push(`# Threat model${m.project ? " — " + m.project : ""}`, "");
    L.push(`_ModelX · ${date} · ${res.mode} assessment · written for ${PERSONA[res.persona]} · engine ${res.engine}${m.rulesVersion ? " · rules " + m.rulesVersion : ""}_`, "");
    L.push(`**Overall rating (confirmed risks): ${res.overall}** · if unknown controls are missing: ${res.potentialOverall} · before any controls: ${res.inherentOverall}`, "");
    L.push(`Assessment completeness: ${res.completeness.percent}% (${res.completeness.level}) · control coverage: ${res.controlCoverage.percent}% (${res.controlCoverage.level})`, "");
    L.push("## Executive summary", "", res.summary, "");
    L.push("## Architecture", "", "| | |", "|---|---|", ...architectureLines(R, res), "");
    L.push("> Ratings are deterministic and rule-based. \"Unverified\" means a control is unknown, not that it is missing. Attack-chain priority is a heuristic for ordering work, not a probability.", "");
    if (res.fixFirst.length) { L.push("## Fix first", ""); res.fixFirst.forEach((g, i) => L.push(`${i + 1}. ${g.label} — reduces ${g.findings.length} risk(s)${g.chains ? `, breaks ${g.chains} chain(s)` : ""}${g.controlType ? ` (${g.controlType})` : ""}`)); L.push(""); }
    if (res.toVerify.length) {
      L.push("## Controls to verify", "", "Unknown answers that decide whether these risks are real:", "");
      res.toVerify.slice(0, 12).forEach((v) => L.push(`- ${v.label} — affects ${v.findings.length} risk(s)${v.notAsked ? " (not asked in Quick mode)" : ""}${v.evidence ? `. Evidence: ${v.evidence}` : ""}`));
      L.push("");
    }
    if (m.persona === "sec" && res.evidence.length) L.push("## Where to collect evidence", "", ...res.evidence.map((e) => "- " + e), "");
    const chainMd = (c) => {
      L.push(`### [${c.status === "blocked" ? "Blocked" : CHAIN_STATUS[c.status] + " · priority " + c.priority}] ${c.title}`, "", `Attacker: ${c.attacker.label} (${c.attacker.detail}). Outcome: ${c.outcome}.`, "");
      c.steps.forEach((s, i) => {
        const mark = c.status !== "blocked" && i === c.breakAt ? " **← easiest place to break**" : s.blocked ? " **(blocked)**" : s.unverified ? " _(unverified)_" : "";
        L.push(`${i + 1}. ${s.label}${mark}`);
        for (const x of s.missing) L.push(`   - ${STATUS_TXT[x.status]}: ${x.fix}${x.answer ? ` (answered: ${x.answer})` : ""}`);
        for (const b of s.blockedBy) L.push(`   - Blocked by: ${b}`);
      });
      L.push("", "**End-to-end test**", "", ...c.test.steps.map((s, i) => `${i + 1}. ${s}`), "", `Pass when: ${c.test.pass}`, "", ...fwLines(R, c.maps).map((x) => "- " + x), "");
    };
    for (const [st, h] of [["confirmed", "Attack chains (confirmed)"], ["potential", "Potential attack chains (depend on unknown controls)"], ["blocked", "Attack paths already blocked by your controls"]]) {
      const cs = res.chains.filter((c) => c.status === st);
      if (cs.length) { L.push("## " + h, ""); cs.forEach(chainMd); }
    }
    const P = res.paths || { paths: [] };
    if (P.paths.length) {
      L.push("## Alternative attack paths (derived from relations between your findings)", "", `${P.distinct} distinct entry→outcome paths${P.truncated ? `, top ${P.paths.length} shown` : ""}; ${P.covered} route(s) already covered by the chains above. Each step names the relation and why it enables the next.`, "");
      const tests = m.tests || {};
      for (const p of P.paths) {
        const ts = tests[p.id] ? TEST_STATUS_TXT[tests[p.id].status] : "Untested";
        L.push(`### [${CHAIN_STATUS[p.status]} · priority ${p.priority} · ${ts}] ${p.nodes.map((id) => titleOf(res, id)).join(" → ")}`, "");
        p.edges.forEach((e) => L.push(`- ${titleOf(res, e.from)} → ${titleOf(res, e.to)} (${e.kind.replace(/_/g, " ")}): ${e.why}`));
        L.push(`- Cheapest place to cut: ${titleOf(res, p.nodes[p.cutAt])}${p.variants ? ` · ${p.variants} other route(s) between the same entry and outcome` : ""}`, "");
      }
      if (P.shared.length) L.push("**Shared prerequisites** (findings on several paths): " + P.shared.map((x) => `${titleOf(res, x.id)} (${x.paths})`).join("; "), "");
    }
    const ctl = (res.controls || []).filter((c) => c.exposes.length);
    if (ctl.length) {
      L.push("## Controls by leverage", "", "| Priority | Control | Type | Status | Risks exposed | Components | Chains | Paths it alone cuts | Leverage |", "|---|---|---|---|---|---|---|---|---|");
      for (const c of ctl.slice(0, 20)) L.push(`| ${c.priority} | ${c.fix} | ${c.controlType} | ${STATUS_TXT[c.status]} | ${c.exposes.length} | ${c.components.length} | ${c.chains.length} | ${c.pathsCut} | ${c.leverage} |`);
      L.push("");
    }
    L.push("## Findings", "");
    for (const f of res.findings) {
      const tag = f.status === "mitigated" ? "Mitigated" : f.status === "unverified" ? `Unverified · ${f.severity}` : f.severity;
      L.push(`### [${tag}] ${f.title}`, "");
      L.push(`Residual ${f.score}/25 (likelihood ${f.likelihood} × impact ${f.impact}) · inherent ${f.inherent.score}/25 · ${f.confidence} confidence · ${AREA[f.area]} · lifecycle: ${f.lifecycle} · component: ${f.component} · vector: ${f.vector} · goal: ${f.goalLabel}`, "");
      if (rem[f.id]) {
        const r = rem[f.id];
        L.push(`Remediation: ${remLine(r)}${r.notes ? ` — ${r.notes}` : ""}`);
        if (r.description) L.push(`- Plan: ${r.description}`);
        if (r.compensating) L.push(`- Compensating controls: ${r.compensating}`);
        if (r.status === "risk_accepted") L.push(`- Residual risk accepted by ${r.accepted_by || "(not recorded)"}${r.accepted_until ? ` until ${r.accepted_until}` : ""}${r.approval_notes ? `: ${r.approval_notes}` : ""}`);
        if (r.closure_evidence) L.push(`- Closure evidence: ${r.closure_evidence}`);
        L.push("");
      }
      const ev = (m.evidence || []).filter((e) => e.finding === f.id || f.controls.some((c) => c.q === e.control));
      if (ev.length) L.push("**Evidence on record** (references only; not independently verified)", "", ...ev.map((e) => `- ${EV_STATUS_TXT[evidenceStatus(e)]}: ${e.ref || e.description} (${e.type}, control: ${e.control})`), "");
      L.push(f.story, "");
      L.push("**Attack path**", "", ...f.path.map((p, i) => `${i + 1}. ${p.step}${p.control ? ` — ${p.control.status === "in_place" ? "blocked by" : STATUS_TXT[p.control.status].toLowerCase()}: ${p.control.fix}` : ""}`), "");
      L.push(`**What the attacker gets:** ${f.consequence}`, "", `**Fix:** ${f.fix}`, "", `**Quick win:** ${f.quickWin}`, "");
      if (f.controls.length) L.push("**Controls**", "", ...f.controls.map((c) => `- ${STATUS_TXT[c.status]}: ${c.fix}${c.controlType ? ` (${c.controlType})` : ""}${c.status !== "in_place" && c.evidence ? ` — evidence: ${c.evidence}` : ""}`), "");
      L.push(`**How to test** (tools: ${f.test.tools})`, "", ...f.test.steps.map((s, i) => `${i + 1}. ${s}`), "", `Pass when: ${f.test.pass}`, "");
      if (f.related.length) L.push(`**Related:** ${f.related.map((x) => titleOf(res, x)).join("; ")}`, "");
      L.push("**Why this rating**", "", ...f.reasons.map((r) => "- " + r), "", ...fwLines(R, f.maps).map((x) => "- " + x), "");
    }
    if (res.compliance.length) {
      L.push("## Compliance", "", "_Mapping aid, not legal advice. \"No gaps found\" covers only the controls this tool asks about; it is not a compliance attestation._", "");
      for (const r of res.compliance) {
        L.push(`### ${r.name} — ${r.status}`, "");
        if (r.note) L.push(`_${r.note}_`, "");
        L.push(`Gaps ${r.tally.gaps} · no gaps found ${r.tally.no_gaps_found} · not assessed ${r.tally.not_assessed} · outside this tool ${r.tally.not_mapped} · not applicable ${r.tally.not_applicable}`, "");
        for (const c of r.clauses) {
          const who = c.findings.length ? ": " + c.findings.map((x) => titleOf(res, x)).join("; ") : c.unverified.length ? ": " + c.unverified.map((x) => titleOf(res, x)).join("; ") + " (unverified)" : "";
          L.push(`- **${c.ref}** ${c.title} — ${c.stateLabel}${who}`);
        }
        L.push("");
      }
    }
    L.push("## Framework coverage", "");
    for (const d of Object.values(res.coverage)) {
      const it = Object.entries(d.items);
      const n = (st) => it.filter(([, v]) => v.status === st).map(([k]) => k);
      L.push(`- **${d.label} (${d.version}${d.status ? ", " + d.status : ""})**: open ${n("open").join(", ") || "none"}; unverified ${n("unverified").join(", ") || "none"}; mitigated ${n("mitigated").length}; not applicable ${n("not_applicable").length}; not covered by these rules ${n("not_mapped").join(", ") || "none"}`);
    }
    L.push("", "## Coverage of this assessment", "");
    L.push("| Lifecycle stage | Confirmed | Unverified | Mitigated | Inherent risk | Residual risk |", "|---|---|---|---|---|---|");
    for (const b of res.breakdown.lifecycle) L.push(`| ${b.key} | ${b.open} | ${b.unverified} | ${b.mitigated} | ${b.inherent} | ${b.residual} |`);
    L.push("", "| Section | Answered | Applicable |", "|---|---|---|", ...res.completeness.sections.map((s) => `| ${s.title} | ${s.known} | ${s.total} |`), "");
    return L.join("\n");
  }

  const csvCell = (v) => {
    let s = String(v === undefined || v === null ? "" : v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // neutralise spreadsheet formula injection
    return `"${s.replace(/"/g, '""')}"`;
  };
  const CSV_COLUMNS = ["finding_id", "title", "status", "severity", "residual_score", "likelihood", "impact", "inherent_score", "inherent_severity", "confidence",
    "area", "lifecycle", "component", "vector", "attacker_goal", "missing_controls", "unknown_controls", "controls_in_place", "evidence_to_request",
    "quick_win", "fix", "test_tools", "test_steps", "pass_criteria", "related_findings", "chains",
    "owasp_llm", "owasp_ml", "owasp_agentic", "owasp_mcp", "mitre_atlas", "nist_ai_rmf", "nist_ai_600_1",
    "remediation_owner", "remediation_priority", "remediation_target_date", "remediation_status", "remediation_notes",
    "remediation_description", "compensating_controls", "risk_accepted_by", "risk_accepted_until", "approval_notes", "closure_evidence", "evidence_on_record"];
  function toCSV(R, res, meta) {
    const rem = (meta && meta.remediation) || {};
    const chainsOf = (id) => res.chains.filter((c) => c.steps.some((s) => s.findings.includes(id))).map((c) => `${c.id} (${c.status})`).join("; ");
    const rows = res.findings.map((f) => {
      const r = rem[f.id] || {};
      return [f.id, f.title, f.status, f.severity, f.score, f.likelihood, f.impact, f.inherent.score, f.inherent.severity, f.confidence,
        AREA[f.area], f.lifecycle, f.component, f.vector, f.goalLabel,
        f.controls.filter((c) => c.status === "missing" || c.status === "partial").map((c) => c.fix).join("; "),
        f.controls.filter((c) => c.status === "unknown").map((c) => c.fix).join("; "),
        f.controls.filter((c) => c.status === "in_place").map((c) => c.fix).join("; "),
        f.evidence.join(" | "),
        f.quickWin, f.fix, f.test.tools, f.test.steps.join(" | "), f.test.pass, f.related.join(" "), chainsOf(f.id),
        (f.maps.owasp_llm || []).join(" "), (f.maps.owasp_ml || []).join(" "), (f.maps.owasp_asi || []).join(" "), (f.maps.owasp_mcp || []).join(" "),
        (f.maps.atlas || []).join(" "), (f.maps.nist_ai_rmf || []).join("; "), (f.maps.nist_genai || []).join("; "),
        r.owner, r.priority, r.target, r.status && REM_STATUS_TXT[r.status], r.notes,
        r.description, r.compensating, r.accepted_by, r.accepted_until, r.approval_notes, r.closure_evidence,
        ((meta && meta.evidence) || []).filter((e) => e.finding === f.id || f.controls.some((c) => c.q === e.control)).map((e) => `${e.id}:${evidenceStatus(e)}`).join(" ")];
    });
    return [CSV_COLUMNS, ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n");
  }

  function toJSON(R, res, meta) {
    const m = meta || {};
    return {
      $schema: RESULT_SCHEMA, schema_version: RESULT_SCHEMA_VERSION,
      generated: m.date || new Date().toISOString(),
      tool: { name: "ModelX", engine: res.engine, rules: m.rulesVersion || "" },
      frameworks: Object.fromEntries(Object.entries(R.frameworks).map(([k, v]) => [k, { label: v.label, version: v.version, status: v.status || "", mapped_on: v.mapped_on || "" }])),
      project: m.project || "", mode: res.mode, persona: res.persona,
      answers: res.answers, remediation: m.remediation || {}, evidence: m.evidence || [], tests: m.tests || {},
      result: {
        overall: res.overall, potential_overall: res.potentialOverall, inherent_overall: res.inherentOverall,
        counts: res.counts, unverified_counts: res.unverifiedCounts, risk_totals: res.riskTotals,
        completeness: res.completeness, control_coverage: res.controlCoverage, summary: res.summary,
        findings: res.findings, chains: res.chains, fix_first: res.fixFirst, to_verify: res.toVerify,
        compliance: res.compliance, framework_coverage: res.coverage, breakdown: res.breakdown, attack_graph: res.graph,
        derived_paths: res.paths, controls: res.controls,
      },
      disclaimer: "Deterministic, rule-based threat model. Not a penetration test, audit or legal advice. Chain priority is a heuristic, not a probability.",
    };
  }

  return {
    escapeHTML, cleanText, sanitizeAnswers, sanitizeRemediation, parseSaved,
    encodePlain, encodeEncrypted, readHash, decrypt, b64urlEncode, b64urlDecode,
    toMarkdown, toCSV, toJSON, CSV_COLUMNS, RESULT_SCHEMA_VERSION,
    STORAGE, purgeAssessmentData, setNoStore,
    remState, sanitizeEvidence, evidenceStatus, sanitizeTests, sanitizeSnapshots, makeSnapshot, compare, comparisonMarkdown, evidenceCSV, EV_COLUMNS,
    EV_TYPES, EV_STATUS, EV_STATUS_TXT, TEST_STATUS, TEST_STATUS_TXT,
    FW_SHORT, AREA, PERSONA, STATUS_TXT, FINDING_STATUS, CHAIN_STATUS, REM_PRIORITY, REM_STATUS, REM_STATUS_TXT, PBKDF2_ITERATIONS,
  };
});
