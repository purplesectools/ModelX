/* Quality gate for the rule set. Run: npm test
 * 1. Rules are well-formed; every framework ID exists in the pinned lists.
 * 2. Every threat and every chain fires in at least one example project.
 * 3. Every question changes the report in at least one example project.
 * 4. Sanity checks on scoring, adaptivity and the report.
 * Scenario expectations, per-rule and per-chain positive/negative tests: tests/scenarios.test.js.
 * Exports, sanitising and share links: tests/report.test.js. */
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const ATM = require("../site/engine.js");
const { loadRaw, loadCases } = require("../scripts/build.js");

const R = ATM.prepare(loadRaw());
const EXAMPLES = loadCases(); // app examples + test-only cases
const ex = (id) => EXAMPLES.find((s) => s.id === id).answers;

function signature(r) {
  return JSON.stringify([
    r.overall,
    r.findings.map((f) => [f.id, f.status, f.severity, f.score]),
    r.chains.map((c) => [c.id, c.status, c.severity || "", c.breakAt ?? c.blockedAt]),
    r.compliance.map((x) => [x.id, x.status, x.clauses.map((c) => [c.ref, c.state, c.findings])]),
    Object.entries(r.coverage).map(([fw, d]) => [fw, Object.entries(d.items).map(([k, v]) => [k, v.status])]),
  ]);
}
function variants(q, current) {
  const vals = q.options.map((o) => o.value);
  const out = [null];
  if (q.type === "multi") {
    const cur = current || [];
    for (const v of vals) out.push(cur.includes(v) ? cur.filter((x) => x !== v) : cur.concat([v]));
  } else for (const v of vals) if (v !== current) out.push(v);
  return out;
}

test("rules are valid", () => {
  const problems = ATM.validate(R);
  assert.deepEqual(problems, [], "Rule problems:\n  " + problems.join("\n  "));
});

test("every threat fires as open in some example project", () => {
  const fired = new Set();
  for (const s of EXAMPLES) for (const f of ATM.evaluate(R, s.answers).findings) if (f.status === "open") fired.add(f.id);
  const missing = R.threats.map((t) => t.id).filter((id) => !fired.has(id));
  assert.deepEqual(missing, [], "Never fire — add or extend an example in tests/scenarios.yaml");
});

test("every chain is confirmed in some example project", () => {
  const fired = new Set();
  for (const s of EXAMPLES) for (const c of ATM.evaluate(R, s.answers).chains) if (c.status === "confirmed") fired.add(c.id);
  const missing = R.chains.map((c) => c.id).filter((id) => !fired.has(id));
  assert.deepEqual(missing, [], "Chains never fire in tests/scenarios.yaml");
});

test("every question changes the report somewhere", () => {
  const dead = [];
  for (const q of R.questions) {
    let shown = false, mattered = false;
    for (const s of EXAMPLES) {
      const vis = ATM.applicable(R, s.answers).questions.map((x) => x.id);
      if (!vis.includes(q.id)) continue;
      shown = true;
      const base = signature(ATM.evaluate(R, s.answers));
      for (const alt of variants(q, s.answers[q.id])) {
        const a = { ...s.answers };
        if (alt === null) delete a[q.id]; else a[q.id] = alt;
        if (signature(ATM.evaluate(R, a)) !== base) { mattered = true; break; }
      }
      if (mattered) break;
    }
    if (!shown) dead.push(`${q.id} (never shown in any example project)`);
    else if (!mattered) dead.push(`${q.id} (shown, but no answer changes the report)`);
  }
  assert.deepEqual(dead, [], "Questions that don't contribute to the threat model");
});

test("example answers use real question ids and options", () => {
  for (const s of EXAMPLES) for (const [k, v] of Object.entries(s.answers)) {
    assert.ok(R.qById[k], `${s.id}: unknown question ${k}`);
    const allowed = R.qById[k].options.map((o) => o.value);
    for (const x of [].concat(v)) assert.ok(allowed.includes(String(x)), `${s.id}: ${k}=${x} is not an option`);
  }
});

test("a well-controlled project has no open risks", () => {
  const r = ATM.evaluate(R, ex("hardened_chatbot"));
  assert.equal(r.overall, "None", r.findings.filter((f) => f.status === "open").map((f) => f.id).join(", "));
});

test("adding controls lowers total open risk", () => {
  const a = ex("support_chatbot");
  const total = (r) => r.findings.filter((f) => f.status === "open").reduce((s, f) => s + f.score, 0);
  const weak = ATM.evaluate(R, a);
  const strong = ATM.evaluate(R, { ...a, injection_guard: "yes", output_encoding: "yes", output_dlp: "yes", rate_limits: "yes", auth: "per_user_rbac" });
  assert.ok(total(strong) < total(weak));
});

test("a classical ML project never sees LLM, agent, MCP or harness questions", () => {
  const sections = new Set(ATM.applicable(R, ex("recsys")).questions.map((q) => q.section));
  for (const s of ["llm", "rag", "agent", "mcp", "harness"]) assert.ok(!sections.has(s), s);
});

test("quick mode asks fewer questions and reports unasked controls as unverified, not missing", () => {
  const quick = ATM.evaluate(R, ex("saas_agent"), { mode: "quick" });
  const full = ATM.evaluate(R, ex("saas_agent"), { mode: "thorough" });
  assert.ok(quick.asked.length < full.asked.length);
  assert.ok(quick.findings.some((f) => f.assumed));
  for (const f of quick.findings) {
    const notAsked = f.controls.filter((c) => c.notAsked);
    for (const c of notAsked) assert.equal(c.status, "unknown", `${f.id}/${c.q}`);
  }
  assert.ok(quick.completeness.notAskedControls > 0);
});

test("controls in place show up as blocked chains, not silence", () => {
  const r = ATM.evaluate(R, { ...ex("coding_agent"), sandbox: "isolated" });
  assert.ok(r.chains.some((c) => c.status === "blocked"));
});

test("findings and chains carry attack paths and test plans", () => {
  const r = ATM.evaluate(R, ex("saas_agent"));
  for (const f of r.findings) {
    assert.ok(f.path.length >= 2 && f.test.steps.length && f.test.pass && f.quickWin && f.consequence, f.id);
  }
  for (const c of r.chains) assert.ok(c.attacker.label && c.test.steps.length, c.id);
  for (const f of r.findings) assert.ok(f.lifecycle && f.component && f.vector, f.id);
  assert.ok(r.graph.nodes.length && r.graph.edges.length);
});

test("results are deterministic", () => {
  const a = signature(ATM.evaluate(R, ex("fraud_model")));
  const b = signature(ATM.evaluate(R, JSON.parse(JSON.stringify(ex("fraud_model")))));
  assert.equal(a, b);
});
