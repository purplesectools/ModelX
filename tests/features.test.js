/* v3.1 features: conditional questions, relations and derived paths, control view, comparison,
 * evidence workflow, export consistency and storage/link tampering. */
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const ATM = require("../site/engine.js");
const RP = require("../site/report.js");
const { loadRaw, loadCases } = require("../scripts/build.js");

const R = ATM.prepare(loadRaw());
const CASES = loadCases();
const byId = Object.fromEntries(CASES.map((c) => [c.id, c]));
const ev = (a, o) => ATM.evaluate(R, a, o);
const best = (qid) => R.qById[qid].options.find((x) => x.score === "yes").value;

test("every conditional question is shown in some scenario and hidden in another", () => {
  const fails = [];
  const app = CASES.map((c) => new Set(ATM.applicable(R, c.answers).questions.map((q) => q.id)));
  for (const q of R.questions) {
    const sec = R.sectionById[q.section];
    if (!q.show_when && !(sec && sec.show_when)) continue;
    const shown = app.filter((s) => s.has(q.id)).length;
    if (!shown) fails.push(`${q.id}: never shown`);
    if (shown === app.length) fails.push(`${q.id}: never hidden`);
  }
  assert.deepEqual(fails, []);
});

test("answers to hidden questions are ignored", () => {
  const a = { ...byId.hardened_ml_pipeline.answers, injection_guard: "no", untrusted_content: ["web"] };
  const r = ev(a);
  assert.ok(!("injection_guard" in r.answers));
  assert.ok(!r.findings.some((f) => f.id === "indirect_prompt_injection"));
});

test("relations: every relation links two live findings in some scenario", () => {
  const used = new Set();
  for (const c of CASES) for (const id of ev(c.answers).paths.relationsUsed) used.add(id);
  assert.deepEqual(R.relations.map((x) => x.id).filter((id) => !used.has(id)), []);
});

test("derived paths use only live findings, and mitigating a step removes it", () => {
  for (const c of CASES) {
    const r = ev(c.answers);
    const st = Object.fromEntries(r.findings.map((f) => [f.id, f.status]));
    for (const p of r.paths.paths) {
      for (const n of p.nodes) assert.notEqual(st[n], "mitigated", `${c.id}: ${p.id}`);
      assert.equal(p.status, p.nodes.every((n) => st[n] === "open") ? "confirmed" : "potential");
      assert.equal(p.edges.length, p.nodes.length - 1);
      for (const e of p.edges) assert.ok(e.why && ATM.RELATION_KINDS.includes(e.kind));
    }
  }
  // Negative: take a confirmed path and put every control of its last step in place.
  const c = byId.saas_agent, r = ev(c.answers);
  const p = r.paths.paths.find((x) => r.findings.find((f) => f.id === x.end).controls.length);
  const last = r.findings.find((f) => f.id === p.end);
  const a = { ...c.answers }; for (const k of last.controls) a[k.q] = best(k.q);
  const r2 = ev(a);
  assert.ok(!r2.paths.paths.some((x) => x.id === p.id), "path should disappear");
  assert.ok(r2.paths.blocked.some((b) => b.to === p.end), "a blocked relation should be reported");
});

test("a well-controlled system has no derived paths", () => {
  assert.equal(ev(byId.hardened_chatbot.answers).paths.distinct, 0);
  assert.equal(ev(byId.hardened_ml_pipeline.answers).paths.distinct, 0);
});

test("control view: exposure and residual follow the findings exactly", () => {
  for (const c of CASES) {
    const r = ev(c.answers);
    for (const g of r.controls) {
      const exp = r.findings.filter((f) => f.status !== "mitigated" && f.controls.some((x) => x.q === g.q && x.status !== "in_place"));
      assert.deepEqual(g.exposes.slice().sort(), exp.map((f) => f.id).sort(), `${c.id}/${g.q}`);
      assert.equal(g.residual, exp.reduce((s, f) => s + f.score, 0));
      if (g.status === "in_place") assert.equal(g.exposes.length, 0);
      if (g.leverage === "high") assert.ok(g.exposes.length >= 3 && g.components.length >= 2);
    }
  }
});

test("control view: fixing the top 'Now' control lowers residual risk", () => {
  for (const id of ["saas_agent", "fraud_model", "coding_agent"]) {
    const r = ev(byId[id].answers), top = r.controls[0];
    const r2 = ev({ ...byId[id].answers, [top.q]: best(top.q) });
    assert.ok(r2.riskTotals.residual < r.riskTotals.residual, id);
  }
});

test("comparison: resolved, new, reopened, severity and control changes", () => {
  const base = byId.saas_agent.answers;
  const r0 = ev(base);
  const fixed = { ...base, injection_guard: "yes", output_dlp: "yes" };
  const r1 = ev(fixed);
  const d = RP.compare(r0, r1, []);
  assert.ok(d.controlsChanged.some((x) => x.q === "injection_guard" && x.to === "in_place"));
  assert.ok(d.totals.residual.change < 0);
  assert.equal(d.newFindings.length, 0);
  // Regress: back to the baseline answers, with history showing the finding was open before.
  const snap = RP.makeSnapshot(r0, { label: "v1" }, "snap-aaaa");
  const d2 = RP.compare(r1, r0, [snap]);
  for (const x of d.resolved) assert.ok(d2.reopened.some((y) => y.id === x.id), `${x.id} should be reopened`);
  // New: add a capability.
  const d3 = RP.compare(r0, ev({ ...base, caps: [...base.caps, "media_in"], media_sanitize: "no" }), []);
  assert.ok(d3.newFindings.some((x) => x.id === "multimodal_injection"));
  const md = RP.comparisonMarkdown(d, { project: "x" });
  assert.ok(md.includes("Control status changes"));
});

test("evidence never changes evaluation, and expires", () => {
  const a = byId.saas_agent.answers;
  const list = RP.sanitizeEvidence(R, [
    { id: "ev-abcd1", control: "logging", type: "document", ref: "SIEM link", status: "validated", added: "2026-01-01", expires: "2026-02-01" },
    { id: "ev-abcd2", control: "not_a_control", ref: "x" },
    { id: "bad id", control: "logging", ref: "x" },
    { id: "ev-abcd3", control: "logging", type: "weird", status: "approved!", ref: "<img onerror=x>" },
    { id: "ev-abcd4", control: "logging" },
  ]);
  assert.deepEqual(list.map((e) => e.id), ["ev-abcd1", "ev-abcd3"]);
  assert.equal(list[1].type, "other"); assert.equal(list[1].status, "supplied");
  assert.equal(RP.evidenceStatus(list[0], "2026-12-07"), "expired");
  assert.equal(RP.evidenceStatus(list[0], "2026-01-15"), "validated");
  // evaluate() has no evidence input: the same answers give the same result.
  assert.deepEqual(JSON.stringify(ev(a)), JSON.stringify(ev(a)));
  const csv = RP.evidenceCSV(R, list);
  assert.equal(csv.split("\r\n").length, 3);
  assert.ok(csv.includes('"<img onerror=x>"'), "CSV is data, escaped by the consumer");
});

test("test results on paths are validated", () => {
  const t = RP.sanitizeTests(R, { hijack_to_exfiltration: { status: "exploited", date: "2026-12-01" }, "p:direct_prompt_injection>unbounded_consumption": { status: "not_exploitable" },
    "p:nope>x": { status: "exploited" }, unknown_chain: { status: "exploited" }, persistent_hijack: { status: "pwned" } });
  assert.deepEqual(Object.keys(t).sort(), ["hijack_to_exfiltration", "p:direct_prompt_injection>unbounded_consumption"]);
});

test("snapshots: tampered local storage is sanitised", () => {
  const junk = [null, 5, { id: "snap-zzzz", answers: { caps: ["llm"], __proto__: { x: 1 } }, recorded: { statuses: { direct_prompt_injection: "open", evil: "open", sensitive_info_disclosure: "<b>" } }, label: "<script>" },
    { id: "../../x", answers: { caps: ["llm"] } }, { id: "snap-empty", answers: { nope: 1 } }];
  const s = RP.sanitizeSnapshots(R, junk);
  assert.equal(s.length, 1);
  assert.deepEqual(s[0].recorded.statuses, { direct_prompt_injection: "open" });
  assert.equal(s[0].label, "<script>"); // stored as text; the UI escapes on output
});

test("exports agree with each other", () => {
  for (const c of CASES.slice(0, 15)) {
    const r = ev(c.answers);
    const csvRows = RP.toCSV(R, r, {}).split("\r\n").length - 1;
    const j = RP.toJSON(R, r, {});
    assert.equal(csvRows, j.result.findings.length, c.id);
    assert.equal(j.result.derived_paths.distinct, r.paths.distinct);
    const ex = RP.toMarkdown(R, r, { mode: "executive", project: c.name });
    for (const h of ["## Summary", "## Architecture and scope", "## Risk by lifecycle stage"]) assert.ok(ex.includes(h), `${c.id}: ${h}`);
    assert.ok(ex.includes(r.overall) && ex.includes(String(r.completeness.percent) + "%"));
  }
});

test("share-link tampering is rejected", async () => {
  const frag = await RP.encodeEncrypted({ answers: { caps: ["llm"] } }, "correct horse battery");
  const raw = RP.b64urlDecode(frag.slice(2));
  raw[raw.length - 1] ^= 1;
  await assert.rejects(RP.decrypt(RP.b64urlEncode(raw), "correct horse battery"), /Wrong passphrase or damaged/);
  raw[0] = 9;
  await assert.rejects(RP.decrypt(RP.b64urlEncode(raw), "correct horse battery"), /Unsupported/);
  // A plain link with junk answers loads nothing harmful
  const h = RP.readHash("#" + RP.encodePlain({ answers: { caps: ["llm", "<svg onload=x>"], __proto__: {} } }));
  assert.deepEqual(RP.sanitizeAnswers(R, h.data.answers), { caps: ["llm"] });
});

test("every risk that has controls can be confirmed: some control is asked wherever it fires (regression)", () => {
  const caps = R.qById.caps.options.map((o) => o.value);
  const probes = [];
  for (const a of caps) { probes.push({ caps: [a] }); for (const b of caps) if (a < b) probes.push({ caps: [a, b] }); }
  for (const c of CASES) probes.push(c.answers);
  const fails = new Set();
  for (const a of probes) for (const mode of ["quick", "thorough"]) for (const f of ev(a, { mode }).findings) {
    if ((R.tById[f.id].controls || []).length && !f.controls.length) fails.add(`${f.id} (caps: ${[].concat(a.caps).join("+")}, ${mode})`);
  }
  assert.deepEqual([...fails].slice(0, 10), []);
});

test("choosing only a capability never produces a confirmed risk (regression: harness showed 1 High)", () => {
  for (const o of R.qById.caps.options) for (const mode of ["quick", "thorough"]) {
    const r = ev({ caps: [o.value] }, { mode });
    const open = r.findings.filter((f) => f.status === "open");
    // Only design-level threats (no control questions at all) may be confirmed from the capability alone.
    for (const f of open) assert.ok(!(R.tById[f.id].controls || []).length, `${o.value}/${mode}: ${f.id} confirmed with nothing answered`);
  }
  const h = ev({ caps: ["harness"] });
  assert.equal(h.overall, "None");
  assert.ok(h.findings.find((f) => f.id === "unsafe_code_execution").controls.some((c) => c.q === "sandbox"));
});
