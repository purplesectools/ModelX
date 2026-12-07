#!/usr/bin/env node
/* Honest metrics for the rule set. Usage: node scripts/metrics.js [--json]
 *
 * What these numbers are: counts of what the rule set covers, and how often the engine agrees with
 * the expectations that rule authors wrote for the scenarios in tests/.
 * What they are NOT: precision or recall against real incidents or real systems. There is no
 * labelled ground-truth dataset of AI systems and their actual threats behind these figures. */
"use strict";
const ATM = require("../site/engine.js");
const { loadRaw, loadCases } = require("./build.js");

const raw = loadRaw();
const R = ATM.prepare(raw);
const cases = loadCases();

const count = (xs, key) => xs.reduce((m, x) => { const k = x[key] || "(none)"; m[k] = (m[k] || 0) + 1; return m; }, {});
const fwCoverage = {};
for (const [fw, meta] of Object.entries(R.frameworks)) {
  const items = Object.keys(meta.items || {});
  const mapped = items.filter((id) => R.threats.some((t) => ((t.maps || {})[fw] || []).includes(id)) || R.chains.some((c) => ((c.maps || {})[fw] || []).includes(id)));
  fwCoverage[fw] = { label: meta.label, version: meta.version, items: items.length, mapped: mapped.length, notMapped: items.filter((i) => !mapped.includes(i)) };
}

let checks = 0, agree = 0;
const disagreements = [];
for (const c of cases) {
  const x = c.expect; if (!x) continue;
  const r = ATM.evaluate(R, c.answers);
  const st = Object.fromEntries(r.findings.map((f) => [f.id, f.status]));
  const ch = Object.fromEntries(r.chains.map((k) => [k.id, k.status]));
  const chk = (ok, what) => { checks++; if (ok) agree++; else disagreements.push(`${c.id}: ${what}`); };
  for (const [k, s] of [["open", "open"], ["unverified", "unverified"], ["mitigated", "mitigated"]]) for (const id of x[k] || []) chk(st[id] === s, `${id} ${s}`);
  for (const id of x.absent || []) chk(!st[id], `${id} absent`);
  for (const id of x.chains || []) chk(ch[id] === "confirmed", `chain ${id}`);
  for (const id of x.potential || []) chk(ch[id] === "potential", `chain ${id} potential`);
  for (const id of x.blocked || []) chk(ch[id] === "blocked", `chain ${id} blocked`);
  if (x.overall) chk(r.overall === x.overall, `overall ${x.overall}`);
  for (const s of x.hidden_sections || []) chk(!r.asked.some((id) => R.qById[id].section === s), `hidden ${s}`);
}

// Detection against author labels (labelled subset only).
// Positive label: a threat the author expects to be open / unverified / mitigated (i.e. to apply).
// Negative label: a threat the author lists under `absent`.
// Unlabelled findings are counted but not judged; precision here cannot see false positives the
// authors didn't think to label.
let tp = 0, fn = 0, fp = 0, tn = 0, unlabelled = 0, chainOk = 0, chainN = 0, compl = [];
for (const c of cases) {
  const r = ATM.evaluate(R, c.answers);
  compl.push(r.completeness.percent);
  const x = c.expect; if (!x) continue;
  const fired = new Set(r.findings.map((f) => f.id));
  const pos = new Set([...(x.open || []), ...(x.unverified || []), ...(x.mitigated || [])]);
  const neg = new Set(x.absent || []);
  for (const id of pos) fired.has(id) ? tp++ : fn++;
  for (const id of neg) fired.has(id) ? fp++ : tn++;
  for (const id of fired) if (!pos.has(id) && !neg.has(id)) unlabelled++;
  const ch = Object.fromEntries(r.chains.map((k) => [k.id, k.status]));
  for (const [k, st] of [["chains", "confirmed"], ["potential", "potential"], ["blocked", "blocked"]]) for (const id of x[k] || []) { chainN++; if (ch[id] === st) chainOk++; }
}
const pct = (a, b) => (b ? Math.round((1000 * a) / b) / 10 : null);

const firedOpen = new Set(), confirmedChains = new Set();
for (const c of cases) { const r = ATM.evaluate(R, c.answers); r.findings.forEach((f) => f.status === "open" && firedOpen.add(f.id)); r.chains.forEach((k) => k.status === "confirmed" && confirmedChains.add(k.id)); }

const out = {
  rules_version: (raw.meta || {}).rules_version,
  questions: { total: R.questions.length, core: R.questions.filter((q) => q.tier === "core").length, deep: R.questions.filter((q) => q.tier === "deep").length, controls: R.questions.filter((q) => q.type === "control").length },
  control_types: count(R.questions.filter((q) => q.type === "control"), "control_type"),
  threats: R.threats.length, chains: R.chains.length, regimes: R.regimes.length,
  threats_by_lifecycle: count(R.threats, "lifecycle"), threats_by_component: count(R.threats, "component"), threats_by_vector: count(R.threats, "vector"), threats_by_area: count(R.threats, "area"),
  framework_coverage: fwCoverage,
  scenarios: { total: cases.length, app_examples: cases.filter((c) => c.source === "example").length, with_expectations: cases.filter((c) => c.expect).length },
  rules_exercised: { threats_confirmed_somewhere: `${firedOpen.size}/${R.threats.length}`, chains_confirmed_somewhere: `${confirmedChains.size}/${R.chains.length}` },
  detection_vs_author_labels: {
    true_positives: tp, false_negatives: fn, false_positives: fp, true_negatives: tn, unlabelled_findings: unlabelled,
    precision_on_labelled: pct(tp, tp + fp), recall_on_labelled: pct(tp, tp + fn), false_positive_rate: pct(fp, fp + tn), false_negative_rate: pct(fn, fn + tp),
    caveat: "Computed only over threats the rule authors labelled. Not real-world precision or recall.",
  },
  attack_correlation_vs_author_labels: { checks: chainN, agree: chainOk, percent: pct(chainOk, chainN) },
  relations: R.relations.length,
  mean_assessment_completeness: Math.round(compl.reduce((a, b) => a + b, 0) / compl.length),
  author_expectation_agreement: { checks, agree, percent: checks ? Math.round((1000 * agree) / checks) / 10 : null, disagreements,
    caveat: "Agreement with expectations written by the rule authors. Not real-world accuracy." },
};

if (process.argv.includes("--json")) { console.log(JSON.stringify(out, null, 2)); process.exit(0); }
const p = (k, v) => console.log(k.padEnd(34), v);
p("Rules version", out.rules_version);
p("Questions (core / deep / controls)", `${out.questions.total} (${out.questions.core} / ${out.questions.deep} / ${out.questions.controls})`);
p("Control types", JSON.stringify(out.control_types));
p("Threats / chains / regimes", `${out.threats} / ${out.chains} / ${out.regimes}`);
p("Threats by lifecycle", JSON.stringify(out.threats_by_lifecycle));
p("Threats by vector", JSON.stringify(out.threats_by_vector));
for (const [fw, d] of Object.entries(fwCoverage)) p(`  ${d.label}`, `${d.mapped}/${d.items} items mapped${d.notMapped.length && d.notMapped.length < 8 ? " · not mapped: " + d.notMapped.join(", ") : ""}`);
p("Scenarios (examples / with expectations)", `${out.scenarios.total} (${out.scenarios.app_examples} / ${out.scenarios.with_expectations})`);
p("Rules exercised", `threats ${out.rules_exercised.threats_confirmed_somewhere}, chains ${out.rules_exercised.chains_confirmed_somewhere}`);
const d = out.detection_vs_author_labels;
p("Detection vs author labels", `TP ${d.true_positives} · FN ${d.false_negatives} · FP ${d.false_positives} · TN ${d.true_negatives} · unlabelled ${d.unlabelled_findings}`);
p("  precision / recall (labelled)", `${d.precision_on_labelled}% / ${d.recall_on_labelled}% · FPR ${d.false_positive_rate}% · FNR ${d.false_negative_rate}% — ${d.caveat}`);
p("Attack correlation vs labels", `${out.attack_correlation_vs_author_labels.agree}/${out.attack_correlation_vs_author_labels.checks}`);
p("Mean assessment completeness", out.mean_assessment_completeness + "% across scenarios");
p("Author-expectation agreement", `${agree}/${checks} (${out.author_expectation_agreement.percent}%) — ${out.author_expectation_agreement.caveat}`);
for (const d of disagreements) console.log("  ✗ " + d);
