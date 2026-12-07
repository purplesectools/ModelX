/* Scenario expectations and per-rule / per-chain positive and negative tests.
 * Expectations are written by rule authors: passing shows the engine does what the authors intended.
 * It is not a measure of real-world accuracy. */
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const ATM = require("../site/engine.js");
const { loadRaw, loadCases } = require("../scripts/build.js");

const R = ATM.prepare(loadRaw());
const CASES = loadCases();
const byId = Object.fromEntries(CASES.map((c) => [c.id, c]));
const evalCase = (c, opts) => ATM.evaluate(R, c.answers, opts);

// Best answer for a control question (score "yes"), or null if none.
const bestOption = (qid) => { const o = R.qById[qid].options.find((x) => x.score === "yes"); return o ? o.value : null; };
// Applicability negatives for threats that have no control questions.
const NO_CONTROL_NEGATIVE = {
  weak_endpoint_auth: { auth: "per_user_rbac" },
  secrets_exposure: { secrets: "vault" },
  cross_tenant_leak: { rag_tenants: "separate" },
};

test("suite has at least 25 representative scenarios", () => {
  assert.ok(CASES.length >= 25, `only ${CASES.length}`);
  const caps = new Set(CASES.flatMap((c) => [].concat(c.answers.caps || [])));
  for (const cap of ["train", "llm", "rag", "agent", "mcp", "harness", "genmedia", "media_in", "edge"]) assert.ok(caps.has(cap), cap);
});

test("author-labelled scenario expectations hold", () => {
  const fails = [];
  for (const c of CASES) {
    const x = c.expect; if (!x) continue;
    const r = evalCase(c);
    const st = Object.fromEntries(r.findings.map((f) => [f.id, f.status]));
    const ch = Object.fromEntries(r.chains.map((k) => [k.id, k.status]));
    const want = (ids, status) => { for (const id of ids || []) if (st[id] !== status) fails.push(`${c.id}: ${id} expected ${status}, got ${st[id] || "absent"}`); };
    want(x.open, "open"); want(x.unverified, "unverified"); want(x.mitigated, "mitigated");
    for (const id of x.absent || []) if (st[id]) fails.push(`${c.id}: ${id} should not apply, got ${st[id]}`);
    for (const id of x.chains || []) if (ch[id] !== "confirmed") fails.push(`${c.id}: chain ${id} expected confirmed, got ${ch[id] || "absent"}`);
    for (const id of x.potential || []) if (ch[id] !== "potential") fails.push(`${c.id}: chain ${id} expected potential, got ${ch[id] || "absent"}`);
    for (const id of x.blocked || []) if (ch[id] !== "blocked") fails.push(`${c.id}: chain ${id} expected blocked, got ${ch[id] || "absent"}`);
    for (const id of x.no_chains || []) if (ch[id] && ch[id] !== "blocked") fails.push(`${c.id}: chain ${id} should not be live, got ${ch[id]}`);
    if (x.overall && r.overall !== x.overall) fails.push(`${c.id}: overall expected ${x.overall}, got ${r.overall}`);
    if (x.hidden_sections) {
      const secs = new Set(r.asked.map((id) => R.qById[id].section));
      for (const s of x.hidden_sections) if (secs.has(s)) fails.push(`${c.id}: section ${s} should be hidden`);
    }
  }
  assert.deepEqual(fails, []);
});

test("every threat: positive (fires open) and negative (controls in place → mitigated, or trigger removed → absent)", () => {
  const fails = [];
  for (const t of R.threats) {
    const pos = CASES.find((c) => evalCase(c).findings.some((f) => f.id === t.id && f.status === "open"));
    if (!pos) { fails.push(`${t.id}: no positive scenario`); continue; }
    const r = evalCase(pos);
    const f = r.findings.find((x) => x.id === t.id);
    if (f.controls.length) {
      const a = { ...pos.answers };
      for (const c of f.controls) { const v = bestOption(c.q); if (v) a[c.q] = v; }
      const g = ATM.evaluate(R, a).findings.find((x) => x.id === t.id);
      if (g && g.status !== "mitigated") fails.push(`${t.id}: with all controls in place still ${g.status} (in ${pos.id})`);
      if (g && g.score > f.score) fails.push(`${t.id}: controls increased residual risk`);
    } else {
      const neg = NO_CONTROL_NEGATIVE[t.id];
      if (!neg) { fails.push(`${t.id}: has no controls and no applicability negative in NO_CONTROL_NEGATIVE`); continue; }
      const g = ATM.evaluate(R, { ...pos.answers, ...neg }).findings.find((x) => x.id === t.id);
      if (g) fails.push(`${t.id}: still applies after ${JSON.stringify(neg)}`);
    }
  }
  assert.deepEqual(fails, []);
});

test("unknown controls make a risk unverified, never confirmed", () => {
  const fails = [];
  for (const t of R.threats) {
    if (!(t.controls || []).length) continue;
    const pos = CASES.find((c) => evalCase(c).findings.some((f) => f.id === t.id && f.status === "open"));
    const f = evalCase(pos).findings.find((x) => x.id === t.id);
    if (!f.controls.length) { fails.push(`${t.id}: fires in ${pos.id} with none of its controls applicable`); continue; }
    const a = { ...pos.answers };
    for (const c of f.controls) { const v = bestOption(c.q); if (v) a[c.q] = v; }
    a[f.controls[0].q] = "unsure";
    const g = ATM.evaluate(R, a).findings.find((x) => x.id === t.id);
    if (!g || g.status !== "unverified") fails.push(`${t.id}: one unknown control gave ${g ? g.status : "absent"}`);
  }
  assert.deepEqual(fails, []);
});

test("every chain: positive (confirmed), potential (an unknown at one step) and negative (break step fixed → blocked)", () => {
  const fails = [];
  for (const chain of R.chains) {
    const pos = CASES.find((c) => evalCase(c).chains.some((k) => k.id === chain.id && k.status === "confirmed"));
    if (!pos) { fails.push(`${chain.id}: no positive scenario`); continue; }
    const r = evalCase(pos);
    const k = r.chains.find((x) => x.id === chain.id);
    // Negative: put every control of every finding at one step in place (prefer the break step).
    const order = [k.breakAt, ...k.steps.map((_, i) => i).filter((i) => i !== k.breakAt)];
    let blocked = false;
    for (const i of order) {
      const fs = k.steps[i].findings.map((id) => r.findings.find((f) => f.id === id));
      if (fs.some((f) => !f.controls.length)) continue;
      const a = { ...pos.answers };
      for (const f of fs) for (const c of f.controls) { const v = bestOption(c.q); if (v) a[c.q] = v; }
      const k2 = ATM.evaluate(R, a).chains.find((x) => x.id === chain.id);
      if (!k2 || k2.status === "blocked") { blocked = true; break; }
      fails.push(`${chain.id}: fixing step ${i + 1} left it ${k2.status}`); blocked = true; break;
    }
    if (!blocked) fails.push(`${chain.id}: no step can be fixed with controls (only applicability)`);
    // Potential: make one step's gaps unknown (everything else at that step in place).
    let potential = false;
    for (const i of order) {
      const fs = k.steps[i].findings.map((id) => r.findings.find((f) => f.id === id));
      if (fs.some((f) => !f.controls.length)) continue;
      const a = { ...pos.answers };
      for (const f of fs) for (const c of f.controls) { const v = bestOption(c.q); if (v) a[c.q] = v; }
      for (const f of fs) a[f.controls[0].q] = "unsure";
      const k3 = ATM.evaluate(R, a).chains.find((x) => x.id === chain.id);
      if (k3 && k3.status === "potential") { potential = true; break; }
    }
    if (!potential) fails.push(`${chain.id}: could not produce a potential state`);
  }
  assert.deepEqual(fails, []);
});

test("overall rating ignores chains and unverified findings (no double counting)", () => {
  for (const c of CASES) {
    const r = evalCase(c);
    const open = r.findings.filter((f) => f.status === "open").map((f) => f.severity);
    const rank = { Critical: 0, High: 1, Medium: 2, Low: 3 };
    const worst = open.length ? open.sort((a, b) => rank[a] - rank[b])[0] : "None";
    assert.equal(r.overall, worst, c.id);
  }
});

test("inherent risk is never below residual risk", () => {
  for (const c of CASES) for (const f of evalCase(c).findings) assert.ok(f.inherent.score >= f.score, `${c.id}/${f.id}`);
});

test("compliance: five states, and a regime is never reported compliant without evaluated controls", () => {
  const states = new Set(Object.keys(ATM.FIVE_STATES));
  for (const c of CASES) for (const reg of evalCase(c).compliance) for (const cl of reg.clauses) {
    assert.ok(states.has(cl.state), `${c.id} ${reg.id} ${cl.ref}: ${cl.state}`);
    if (cl.state === "no_gaps_found") assert.ok(cl.mitigated.length > 0 && !cl.findings.length && !cl.unverified.length, `${c.id} ${reg.id} ${cl.ref}`);
    if (cl.state === "gaps") assert.ok(cl.findings.length > 0);
  }
  // Removing a threat's trigger must not turn "gaps" into "no gaps found".
  const r = evalCase(byId.unknown_controls_chatbot);
  for (const reg of r.compliance) for (const cl of reg.clauses) assert.notEqual(cl.state, "no_gaps_found", `${reg.id} ${cl.ref} claimed with unknown controls`);
});

test("quick and thorough modes agree on what they both answered", () => {
  for (const c of CASES) {
    const q = evalCase(c, { mode: "quick" }), t = evalCase(c, { mode: "thorough" });
    const tq = Object.fromEntries(t.findings.map((f) => [f.id, f]));
    for (const f of q.findings) {
      if (f.status === "open") {
        // A confirmed gap in Quick is from a core answer, so it stays confirmed in Thorough.
        assert.ok(tq[f.id] && tq[f.id].status === "open", `${c.id}/${f.id} open in quick but ${tq[f.id] ? tq[f.id].status : "absent"} in thorough`);
      }
    }
    assert.ok(q.completeness.known <= t.completeness.known, c.id);
  }
});

test("golden scoring snapshot (set UPDATE_GOLDEN=1 to regenerate after an intended change)", () => {
  const file = path.join(__dirname, "golden.json");
  const snap = Object.fromEntries(CASES.map((c) => {
    const r = evalCase(c);
    return [c.id, {
      overall: r.overall, potential: r.potentialOverall,
      findings: r.findings.map((f) => `${f.id}:${f.status}:${f.score}:${f.inherent.score}`),
      chains: r.chains.map((k) => `${k.id}:${k.status}:${k.score || 0}`),
      paths: `${r.paths.total}/${r.paths.distinct}/${r.paths.covered}`,
      controls: r.controls.slice(0, 5).map((g) => `${g.q}:${g.priority}:${g.residual}`),
    }];
  }));
  if (process.env.UPDATE_GOLDEN || !fs.existsSync(file)) fs.writeFileSync(file, JSON.stringify(snap, null, 1) + "\n");
  assert.deepEqual(snap, JSON.parse(fs.readFileSync(file, "utf8")));
});
