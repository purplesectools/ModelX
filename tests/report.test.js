/* Exports, input sanitising, XSS escaping and share-link encryption. */
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const ATM = require("../site/engine.js");
const RP = require("../site/report.js");
const { loadRaw, loadCases } = require("../scripts/build.js");

const R = ATM.prepare(loadRaw());
const CASES = loadCases();
const saas = CASES.find((c) => c.id === "saas_agent");

test("CSV has the documented columns, one row per finding, and neutralises formulas", () => {
  const res = ATM.evaluate(R, saas.answers);
  const csv = RP.toCSV(R, res, {});
  const lines = csv.split("\r\n");
  assert.equal(lines.length, res.findings.length + 1);
  assert.equal(lines[0], RP.CSV_COLUMNS.map((c) => `"${c}"`).join(","));
  for (const col of ["status", "inherent_score", "lifecycle", "component", "vector", "evidence_to_request", "nist_ai_600_1", "evidence_on_record"]) assert.ok(RP.CSV_COLUMNS.includes(col), col);
  assert.ok(!RP.CSV_COLUMNS.some((c) => c.startsWith("remediation")), "no remediation tracking columns");
  const ev = RP.evidenceCSV(R, RP.sanitizeEvidence(R, [{ id: "ev-form1", control: "logging", ref: "=HYPERLINK(\"http://x\")" }]));
  assert.ok(ev.includes(`"'=HYPERLINK`), "formula should be prefixed with a quote");
});

test("JSON export is versioned and carries the full result", () => {
  const res = ATM.evaluate(R, saas.answers);
  const j = RP.toJSON(R, res, { project: "x" });
  assert.equal(j.schema_version, RP.RESULT_SCHEMA_VERSION);
  for (const k of ["overall", "potential_overall", "inherent_overall", "completeness", "findings", "chains", "compliance", "framework_coverage", "breakdown", "to_verify"]) assert.ok(k in j.result, k);
  assert.ok(j.frameworks.nist_genai && j.frameworks.owasp_llm.mapped_on);
  JSON.parse(JSON.stringify(j));
});

test("Markdown export covers every finding, chain, compliance regime and the coverage tables", () => {
  for (const c of CASES) {
    const res = ATM.evaluate(R, c.answers);
    const md = RP.toMarkdown(R, res, { project: c.name, persona: "sec" });
    for (const f of res.findings) assert.ok(md.includes(f.title), `${c.id}: ${f.id}`);
    for (const k of res.chains) assert.ok(md.includes(k.title), `${c.id}: chain ${k.id}`);
    for (const reg of res.compliance) assert.ok(md.includes(reg.name), `${c.id}: ${reg.id}`);
    assert.ok(md.includes("## Coverage of this assessment"));
    assert.ok(md.includes("not a probability"));
  }
});

test("imports drop unknown questions, invalid options and prototype keys", () => {
  const evil = JSON.parse('{"answers":{"caps":["llm","<img src=x onerror=alert(1)>"],"exposure":"public","__proto__":{"x":1},"nope":"1","auth":["none"]},"project":"a\\u0000b<script>","remediation":{"direct_prompt_injection":{"owner":"me"}}}');
  const d = RP.parseSaved(R, JSON.stringify(evil));
  assert.deepEqual(d.answers, { caps: ["llm"], exposure: "public" });
  assert.equal(d.project, "ab<script>");
  assert.equal(d.remediation, undefined, "old remediation data in files is ignored");
  assert.equal(({}).x, undefined);
  assert.throws(() => RP.parseSaved(R, "{}"));
  assert.throws(() => RP.parseSaved(R, "not json"));
});

test("escapeHTML neutralises markup in every context we interpolate", () => {
  assert.equal(RP.escapeHTML(`<img src=x onerror="a('b')">&`), "&lt;img src=x onerror=&quot;a(&#39;b&#39;)&quot;&gt;&amp;");
  assert.equal(RP.escapeHTML(undefined), "");
});

test("app.js escapes rule and user text when building HTML", () => {
  const src = require("fs").readFileSync(require("path").join(__dirname, "..", "site", "app.js"), "utf8");
  const unescaped = [...src.matchAll(/\$\{(T\([^)]*\)|[a-zA-Z]+\.(title|story|fix|label|name|notes|owner|outcome|consequence|quickWin|summary|project|step|evidence|why|detail|headline))\}/g)].map((m) => m[0]);
  assert.deepEqual(unescaped, []);
});

test("plain share links round-trip and are clearly only encoded", () => {
  const frag = RP.encodePlain({ project: "p", answers: { caps: ["llm"] } });
  assert.ok(frag.startsWith("a="));
  const h = RP.readHash("#" + frag);
  assert.equal(h.kind, "plain");
  assert.deepEqual(h.data.answers, { caps: ["llm"] });
  // anyone can read it: decoding needs no secret
  assert.ok(Buffer.from(frag.slice(2), "base64url").toString().includes("llm"));
});

test("encrypted share links round-trip, hide content and reject a wrong passphrase", async () => {
  const payload = { project: "secret project", answers: { caps: ["agent"], data: ["health"] } };
  const frag = await RP.encodeEncrypted(payload, "correct horse battery");
  assert.ok(frag.startsWith("e="));
  assert.ok(!Buffer.from(frag.slice(2), "base64url").toString("latin1").includes("health"));
  const h = RP.readHash(frag);
  assert.equal(h.kind, "encrypted");
  assert.deepEqual(await RP.decrypt(h.blob, "correct horse battery"), payload);
  await assert.rejects(RP.decrypt(h.blob, "wrong passphrase!"), /Wrong passphrase/);
  await assert.rejects(RP.encodeEncrypted(payload, "short"), /8 characters/);
  // two encryptions of the same data differ (random salt and IV)
  assert.notEqual(frag, await RP.encodeEncrypted(payload, "correct horse battery"));
});

test("malformed links are rejected", () => {
  assert.throws(() => RP.readHash("#a=%%%"));
  assert.throws(() => RP.readHash("#a=" + "A".repeat(200001)));
  assert.equal(RP.readHash("#other").kind, null);
});

test("the page loads no external resources and keeps a strict CSP", () => {
  const html = require("fs").readFileSync(require("path").join(__dirname, "..", "site", "index.html"), "utf8");
  assert.ok(/default-src 'none'/.test(html) && /connect-src 'none'/.test(html));
  assert.ok(!/(src|href)="https?:/.test(html));
  const app = require("fs").readFileSync(require("path").join(__dirname, "..", "site", "app.js"), "utf8");
  assert.ok(!/fetch\(|XMLHttpRequest|WebSocket|sendBeacon|innerHTML\s*=[^;\n]*location/.test(app));
});

// ── Storage privacy ────────────────────────────────────────────────────────
class FakeStorage {
  constructor(init) { this.m = new Map(Object.entries(init || {})); }
  get length() { return this.m.size; }
  key(i) { return [...this.m.keys()][i] ?? null; }
  getItem(k) { return this.m.has(k) ? this.m.get(k) : null; }
  setItem(k, v) { this.m.set(k, String(v)); }
  removeItem(k) { this.m.delete(k); }
}

test("no-storage mode removes every assessment key, including legacy v2 data (regression)", () => {
  const v2 = JSON.stringify({ answers: { caps: ["llm"], data: ["health"] }, project: "Old v2 project" });
  const st = new FakeStorage({
    "atm.state.v2": v2, "atm.state.v3": "{}", "atm.snapshots.v1": "[]",
    "atm.state.v1": "{}", "atm.state.v9": "{}", "atm.snapshots.v2": "[]", // older or future versions
    "unrelated.key": "keep", "atm.nostore": "0",
  });
  const removed = RP.setNoStore(st, true);
  assert.equal(st.getItem("atm.state.v2"), null, "legacy v2 assessment must be gone");
  for (const k of [...st.m.keys()]) assert.ok(!/^atm\.(state|snapshots)/.test(k), `left behind: ${k}`);
  assert.equal(st.getItem("atm.nostore"), "1");
  assert.equal(st.getItem("unrelated.key"), "keep", "other sites' / apps' keys are untouched");
  for (const k of RP.STORAGE.legacy) assert.ok(removed.includes(k));
  // A later save in no-storage mode keeps it clean even if an old tab wrote v2 data again.
  st.setItem("atm.state.v2", v2);
  RP.purgeAssessmentData(st);
  assert.equal(st.getItem("atm.state.v2"), null);
  // Turning storage back on only clears the flag.
  RP.setNoStore(st, false);
  assert.equal(st.getItem("atm.nostore"), null);
});

test("app.js routes every no-storage path through the shared purge", () => {
  const src = require("fs").readFileSync(require("path").join(__dirname, "..", "site", "app.js"), "utf8");
  assert.ok(/RP\.setNoStore\(localStorage, noStore\)/.test(src), "toggle uses setNoStore");
  assert.ok(/if \(noStore\) \{ RP\.purgeAssessmentData\(localStorage\); return; \}/.test(src), "save() purges in no-storage mode");
  assert.ok(/if \(noStore\) RP\.purgeAssessmentData\(localStorage\)/.test(src), "startup purges in no-storage mode");
  assert.ok(!/"atm\.state\.v\d"/.test(src), "storage keys are defined only in report.js");
});

test("stylesheet braces balance (a broken rule silently unstyles everything after it)", () => {
  const css = require("fs").readFileSync(require("path").join(__dirname, "..", "site", "styles.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  let depth = 0;
  for (const ch of css) { if (ch === "{") depth++; if (ch === "}") depth--; assert.ok(depth >= 0, "extra closing brace"); }
  assert.equal(depth, 0, "unclosed rule");
});
