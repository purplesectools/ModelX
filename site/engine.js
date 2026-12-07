/* ModelX — deterministic engine.
 * Runs in the browser (window.ATM) and in Node (module.exports) with no dependencies.
 *
 * Finding states: open (a confirmed gap) · unverified (only unknown controls) · mitigated.
 * Unknown controls get no credit, so residual risk is conservative, but they never make a risk "confirmed".
 * The overall rating uses confirmed open findings only; attack chains are prioritisation scenarios,
 * not probabilities, and are not added on top of the findings they are built from.
 *
 * Scoring (explainable):
 *   likelihood = rule base + rule adjustments + exposure (external threats only)
 *                − credit for controls in place (weight × 1 for yes, × 0.5 for partial)
 *   impact     = rule base + rule adjustments + business criticality
 *                + 1 highly sensitive data (confidentiality threats)
 *                + 1 safety-relevant sector (integrity / availability threats)
 *   score = likelihood × impact (each 1–5): Critical ≥ 20, High ≥ 12, Medium ≥ 6, Low < 6
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.ATM = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const SEVERITIES = ["Critical", "High", "Medium", "Low"];
  const SEV_RANK = { Critical: 0, High: 1, Medium: 2, Low: 3, None: 4 };
  const CONTROL_SCORES = { yes: 1, partial: 0.5, no: 0, na: null };
  const EXPOSURE_LIKELIHOOD = { public: 1, customers: 0, partners: 0, internal: -1, batch: -2 };
  const CRITICALITY_IMPACT = { low: -1, moderate: 0, high: 1, critical: 2 };
  const HIGHLY_SENSITIVE = ["health", "card", "children", "biometric", "credentials"];
  const SAFETY_SECTORS = ["healthcare", "critical_infra"];
  const LLM_IMPLIED_BY = ["rag", "agent", "mcp", "harness"];
  const AREAS = ["llm", "rag", "agent", "mcp", "harness", "training", "media", "edge", "platform"];
  const ENTRIES = ["external", "internal", "supply_chain", "physical"];
  const GOALS = ["data_theft", "system_compromise", "privilege_escalation", "model_theft", "service_disruption",
    "detection_bypass", "harmful_output", "decision_manipulation", "compliance_exposure"];
  const GOAL_LABEL = {
    data_theft: "Data theft", system_compromise: "System compromise", privilege_escalation: "Privilege escalation",
    model_theft: "Model theft", service_disruption: "Service disruption", detection_bypass: "Detection bypass",
    harmful_output: "Harmful output", decision_manipulation: "Decision manipulation",
    compliance_exposure: "Compliance exposure",
  };
  const ENGINE_VERSION = "3.1.0";
  const LIFECYCLES = ["governance", "data", "development", "evaluation", "supply_chain", "deployment", "application", "operations"];
  const COMPONENTS = ["data_pipeline", "training_pipeline", "model", "model_registry", "inference_api", "llm_application",
    "retrieval_store", "agent", "tool_server", "harness", "edge_device", "platform", "people_process"];
  const VECTORS = ["user_input", "untrusted_content", "api_access", "supply_chain", "insider_access", "configuration", "physical"];
  const CONTROL_TYPES = ["preventive", "detective", "corrective"];
  const RELATION_KINDS = ["initial_access", "execution", "credential_access", "privilege_escalation", "lateral_movement",
    "persistence", "trust_boundary", "collection", "exfiltration", "impact"];
  // Threats that legitimately have no control question: they are removed by changing the design answer itself.
  const NO_CONTROL_OK = ["weak_endpoint_auth", "secrets_exposure", "cross_tenant_leak"];
  const FRAMEWORK_KEYS = ["owasp_llm", "owasp_ml", "owasp_asi", "owasp_mcp", "atlas", "nist_ai_rmf", "nist_genai"];
  const FRAMEWORK_APPLIES = {
    owasp_llm: { caps: ["llm"] },
    owasp_ml: { any: [{ caps: ["train", "edge"] }, { model_origin: "open_weights" }] },
    owasp_asi: { caps: ["agent", "harness"] },
    owasp_mcp: { caps: ["mcp"] },
    atlas: null,
    nist_ai_rmf: null,
    nist_genai: { caps: ["llm", "genmedia"] },
  };
  const DEFAULT_CONTROL_OPTIONS = [
    { value: "yes", score: "yes", label: "Yes" },
    { value: "partial", score: "partial", label: { ai: "Partly", sec: "Partial" } },
    { value: "no", score: "no", label: "No" },
  ];
  const UNSURE_OPTION = { value: "unsure", score: "no", label: { ai: "Not sure", sec: "Unknown" } };

  // ── Helpers ─────────────────────────────────────────────────────────────
  const asList = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
  const clamp = (x) => Math.max(1, Math.min(5, Math.floor(x + 0.5)));
  function text(value, persona) {
    if (value && typeof value === "object") return value[persona] || value.sec || value.ai || "";
    return value === undefined || value === null ? "" : String(value);
  }
  function severityFor(score) {
    if (score >= 20) return "Critical";
    if (score >= 12) return "High";
    if (score >= 6) return "Medium";
    return "Low";
  }

  // ── Condition language (no eval) ─────────────────────────────────────────
  function leaf(answer, expected) {
    if (expected && typeof expected === "object" && !Array.isArray(expected)) {
      if ("not" in expected) return !leaf(answer, expected.not);
      throw new Error("unknown leaf operator " + JSON.stringify(expected));
    }
    const want = new Set(asList(expected).map(String));
    return asList(answer).some((a) => want.has(String(a)));
  }
  function cond(c, answers) {
    if (!c) return true;
    for (const [k, v] of Object.entries(c)) {
      if (k === "all") { if (!v.every((x) => cond(x, answers))) return false; }
      else if (k === "any") { if (!v.some((x) => cond(x, answers))) return false; }
      else if (k === "none") { if (v.some((x) => cond(x, answers))) return false; }
      else if (!leaf(answers[k], v)) return false;
    }
    return true;
  }
  function* condRefs(c) {
    if (!c) return;
    for (const [k, v] of Object.entries(c)) {
      if (k === "all" || k === "any" || k === "none") for (const x of v) yield* condRefs(x);
      else {
        const inner = v && typeof v === "object" && !Array.isArray(v) ? v.not : v;
        yield [k, asList(inner).map(String)];
      }
    }
  }

  // ── Rules ───────────────────────────────────────────────────────────────
  /** Turn raw rule data (from the YAML files) into an indexed rule set. */
  function prepare(raw) {
    const R = JSON.parse(JSON.stringify(raw));
    for (const q of R.questions) {
      q.tier = q.tier || "core";
      if (q.type === "control") {
        let opts = q.options && q.options.length ? q.options : DEFAULT_CONTROL_OPTIONS.map((o) => ({ ...o }));
        if (!opts.some((o) => o.value === "unsure")) opts = opts.concat([{ ...UNSURE_OPTION }]);
        q.options = opts;
      }
      for (const o of q.options || []) o.value = String(o.value);
    }
    R.qById = Object.fromEntries(R.questions.map((q) => [q.id, q]));
    R.tById = Object.fromEntries(R.threats.map((t) => [t.id, t]));
    R.sectionById = Object.fromEntries(R.sections.map((s) => [s.id, s]));
    R.evidence = R.evidence || {};
    R.guidance = R.guidance || {};
    R.relations = R.relations || [];
    return R;
  }

  const textOk = (v) => (typeof v === "string" && v.trim()) || (v && typeof v === "object" && v.ai && v.sec);

  /** Validate a prepared rule set. Returns a list of problems (empty = valid). */
  function validate(R) {
    const errors = [];
    const sectionIds = new Set(R.sections.map((s) => s.id));
    const checkCond = (c, where) => {
      if (!c) return;
      let refs;
      try { refs = [...condRefs(c)]; } catch (e) { errors.push(`${where}: malformed condition (${e.message})`); return; }
      for (const [qid, vals] of refs) {
        const q = R.qById[qid];
        if (!q) { errors.push(`${where}: condition uses unknown question '${qid}'`); continue; }
        const allowed = new Set((q.options || []).map((o) => String(o.value)));
        for (const v of vals) if (allowed.size && !allowed.has(v))
          errors.push(`${where}: '${v}' is not an option of '${qid}' (options: ${[...allowed].join(", ")})`);
      }
    };
    const checkMaps = (maps, where) => {
      for (const [fw, ids] of Object.entries(maps || {})) {
        if (!FRAMEWORK_KEYS.includes(fw)) { errors.push(`${where}: unknown framework '${fw}'`); continue; }
        const known = (R.frameworks[fw] || {}).items || {};
        for (const id of ids) if (!(id in known)) errors.push(`${where}: '${id}' is not in the pinned ${fw} list (rules/frameworks.yaml)`);
      }
    };
    const checkTest = (t, where, needTools) => {
      if (!t || typeof t !== "object") { errors.push(`${where}: 'test' must have steps and pass`); return; }
      if (needTools && !String(t.tools || "").trim()) errors.push(`${where}: test.tools is required`);
      if (!t.steps || !t.steps.length) errors.push(`${where}: test.steps needs at least one step`);
      if (!String(t.pass || "").trim()) errors.push(`${where}: test.pass (what success looks like) is required`);
    };

    const seenQ = new Set();
    for (const q of R.questions) {
      const where = `question ${q.id}`;
      if (!q.id || seenQ.has(q.id)) errors.push(`${where}: missing or duplicate id`);
      seenQ.add(q.id);
      if (!sectionIds.has(q.section)) errors.push(`${where}: unknown section '${q.section}'`);
      if (!["single", "multi", "control"].includes(q.type)) errors.push(`${where}: type must be single, multi or control`);
      if (!["core", "deep"].includes(q.tier)) errors.push(`${where}: tier must be core or deep`);
      if (!textOk(q.ask)) errors.push(`${where}: 'ask' needs text for both personas (ai, sec)`);
      if (q.type === "control" && !textOk(q.fix_label)) errors.push(`${where}: control questions need a 'fix_label' (ai, sec)`);
      if (q.type === "control" && !CONTROL_TYPES.includes(q.control_type)) errors.push(`${where}: control_type must be one of ${CONTROL_TYPES.join(", ")}`);
      if (q.type === "control" && !String(q.evidence || "").trim()) errors.push(`${where}: control questions need 'evidence' (what proves the control works)`);
      const vals = (q.options || []).map((o) => o.value);
      if (!vals.length) errors.push(`${where}: no options`);
      if (new Set(vals).size !== vals.length) errors.push(`${where}: duplicate option values`);
      for (const o of q.options || []) {
        if (!textOk(o.label)) errors.push(`${where}: option '${o.value}' has no label`);
        if (q.type === "control" && !(o.score in CONTROL_SCORES)) errors.push(`${where}: control option '${o.value}' needs score yes/partial/no/na`);
      }
    }
    for (const s of R.sections) { checkCond(s.show_when, `section ${s.id}`); if (!textOk(s.title)) errors.push(`section ${s.id}: needs a title`); }
    for (const q of R.questions) checkCond(q.show_when, `question ${q.id}`);

    const seenT = new Set();
    for (const t of R.threats) {
      const where = `threat ${t.id} (${t._file || "?"})`;
      if (!t.id || seenT.has(t.id)) errors.push(`${where}: missing or duplicate id`);
      seenT.add(t.id);
      for (const k of ["title", "story", "fix", "consequence", "quick_win"]) if (!textOk(t[k])) errors.push(`${where}: '${k}' needs text for both personas (ai, sec)`);
      if (!AREAS.includes(t.area)) errors.push(`${where}: area must be one of ${AREAS.join(", ")}`);
      if (!LIFECYCLES.includes(t.lifecycle)) errors.push(`${where}: lifecycle must be one of ${LIFECYCLES.join(", ")}`);
      if (!COMPONENTS.includes(t.component)) errors.push(`${where}: component must be one of ${COMPONENTS.join(", ")}`);
      if (!VECTORS.includes(t.vector)) errors.push(`${where}: vector must be one of ${VECTORS.join(", ")}`);
      if (!ENTRIES.includes(t.entry)) errors.push(`${where}: entry must be one of ${ENTRIES.join(", ")}`);
      if (!GOALS.includes(t.goal)) errors.push(`${where}: goal must be one of ${GOALS.join(", ")}`);
      if (!t.cia || !t.cia.length || t.cia.some((x) => !["C", "I", "A"].includes(x))) errors.push(`${where}: cia must be a non-empty subset of C, I, A`);
      for (const k of ["likelihood", "impact"]) if (!Number.isInteger(t[k]) || t[k] < 1 || t[k] > 5) errors.push(`${where}: ${k} must be an integer 1-5`);
      if (!t.rationale || !String(t.rationale.likelihood || "").trim() || !String(t.rationale.impact || "").trim()) errors.push(`${where}: rationale.likelihood and rationale.impact are required (why the base values)`);
      if (!(t.controls || []).length && !NO_CONTROL_OK.includes(t.id)) errors.push(`${where}: needs at least one control (or be listed in NO_CONTROL_OK with a reason)`);
      checkCond(t.when, where);
      for (const a of t.adjust || []) { checkCond(a.when, where + " adjust"); if (!a.why) errors.push(`${where}: every adjust needs a 'why'`); }
      for (const c of t.controls || []) {
        const cq = R.qById[c.q];
        if (!cq || cq.type !== "control") errors.push(`${where}: control '${c.q}' is not a control question`);
        if (!(typeof c.weight === "number" && c.weight > 0)) errors.push(`${where}: control '${c.q}' needs a positive weight`);
      }
      const steps = t.attack_path || [];
      if (steps.length < 2) errors.push(`${where}: attack_path needs at least two steps`);
      for (const st of steps) {
        if (!st || !String(st.step || "").trim()) errors.push(`${where}: each attack_path entry needs a 'step'`);
        else if (st.control && (!R.qById[st.control] || R.qById[st.control].type !== "control")) errors.push(`${where}: attack_path control '${st.control}' is not a control question`);
      }
      checkTest(t.test, where, true);
      checkMaps(t.maps, where);
      if (!(t.themes || []).length) errors.push(`${where}: at least one compliance theme is required`);
      for (const th of t.themes || []) if (!(th in R.themes)) errors.push(`${where}: unknown theme '${th}'`);
    }

    // Duplicate detection: two threats with the same trigger and the same controls.
    const sig = {};
    for (const t of R.threats) {
      const k = JSON.stringify([t.when, (t.controls || []).map((c) => c.q).sort()]);
      if (sig[k]) errors.push(`threat ${t.id}: same trigger and controls as '${sig[k]}' (likely a duplicate)`);
      else sig[k] = t.id;
    }
    const seenR = new Set();
    for (const r of R.relations) {
      const where = `relation ${r.id}`;
      if (!r.id || seenR.has(r.id)) errors.push(`${where}: missing or duplicate id`);
      seenR.add(r.id);
      if (!RELATION_KINDS.includes(r.kind)) errors.push(`${where}: kind must be one of ${RELATION_KINDS.join(", ")}`);
      if (!String(r.why || "").trim()) errors.push(`${where}: 'why' is required`);
      for (const tid of [...(r.from || []), ...(r.to || [])]) if (!R.tById[tid]) errors.push(`${where}: unknown threat '${tid}'`);
      if (!(r.from || []).length || !(r.to || []).length) errors.push(`${where}: needs from and to`);
    }

    const seenC = new Set();
    for (const c of R.chains) {
      const where = `chain ${c.id}`;
      if (!c.id || seenC.has(c.id)) errors.push(`${where}: missing or duplicate id`);
      seenC.add(c.id);
      if (!textOk(c.title) || !textOk(c.outcome)) errors.push(`${where}: needs title and outcome`);
      if ((c.steps || []).length < 2) errors.push(`${where}: a chain needs at least two steps`);
      (c.steps || []).forEach((st, i) => {
        if (!(st.threats || []).length) errors.push(`${where} step ${i + 1}: no threats`);
        for (const tid of st.threats || []) if (!R.tById[tid]) errors.push(`${where} step ${i + 1}: unknown threat '${tid}'`);
        if (!textOk(st.label)) errors.push(`${where} step ${i + 1}: label needs text`);
      });
      checkCond(c.when, where);
      checkTest(c.test, where, false);
      checkMaps(c.maps, where);
    }

    for (const r of R.regimes) {
      const where = `regime ${r.id}`;
      checkCond(r.applies_when, where);
      for (const cl of r.clauses || []) {
        const cw = `${where} ${cl.ref}`;
        checkCond(cl.when, cw);
        for (const th of cl.themes || []) if (!(th in R.themes)) errors.push(`${cw}: unknown theme '${th}'`);
        for (const tid of cl.threats || []) if (!R.tById[tid]) errors.push(`${cw}: unknown threat '${tid}'`);
        if (!((cl.themes || []).length || (cl.threats || []).length || cl.obligation)) errors.push(`${cw}: needs themes, threats or obligation: true`);
      }
    }
    const hosting = R.qById.hosting;
    if (hosting) for (const o of hosting.options) if (!R.evidence[o.value]) errors.push(`evidence.yaml: no entry for hosting option '${o.value}'`);
    const caps = R.qById.caps;
    if (caps) for (const o of caps.options) if (!R.guidance[o.value]) errors.push(`guidance.yaml: no entry for capability '${o.value}'`);
    return errors;
  }

  // ── Answers and visibility ───────────────────────────────────────────────
  function normalize(answers) {
    const out = {};
    for (const [k, v] of Object.entries(answers || {})) {
      if (v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length)) continue;
      out[k] = Array.isArray(v) ? v.map(String) : String(v);
    }
    if (out.caps) {
      const caps = out.caps.slice();
      if (caps.some((c) => LLM_IMPLIED_BY.includes(c)) && !caps.includes("llm")) caps.push("llm");
      out.caps = caps;
    }
    return out;
  }
  function applicable(R, answers) {
    const all = normalize(answers);
    let cur = { ...all };
    let vis = [];
    for (let i = 0; i < 8; i++) {
      const secOk = new Set(R.sections.filter((s) => cond(s.show_when, cur)).map((s) => s.id));
      vis = R.questions.filter((q) => secOk.has(q.section) && cond(q.show_when, cur));
      const ids = new Set(vis.map((q) => q.id));
      const next = normalize(Object.fromEntries(Object.entries(all).filter(([k]) => ids.has(k))));
      if (JSON.stringify(next) === JSON.stringify(cur)) return { questions: vis, answers: cur };
      cur = next;
    }
    return { questions: vis, answers: cur };
  }

  // ── Evaluation ──────────────────────────────────────────────────────────
  // Control states:
  //   in_place (yes) · partial · missing (no) · unknown ("not sure", or not asked / not answered).
  // Unknown controls get NO credit (residual risk is conservative), but a finding whose only gaps
  // are unknown controls is reported as "unverified", never as a confirmed open risk.
  function controlState(R, qid, eff, applicableIds, persona) {
    const q = R.qById[qid];
    if (!q || !applicableIds.has(qid)) return null;
    const ans = eff[qid];
    const opt = q.options.find((o) => o.value === ans);
    let score, unknown;
    if (!opt || ans === "unsure") { score = 0; unknown = true; }
    else {
      score = CONTROL_SCORES[opt.score];
      if (score === null) return null;
      unknown = false;
    }
    return {
      q: qid, label: text(q.ask, persona), fix: text(q.fix_label || q.ask, persona),
      answer: opt ? text(opt.label, persona) : null, score, assumed: unknown,
      notAsked: !opt && !(qid in eff),
      controlType: q.control_type || "", evidence: q.evidence || "",
      status: unknown ? "unknown" : score === 1 ? "in_place" : score === 0.5 ? "partial" : "missing",
    };
  }

  function evalThreat(R, t, eff, applicableIds, persona) {
    const ra = t.rationale || {};
    const reasons = [`Base likelihood ${t.likelihood}: ${ra.likelihood || "rule author's estimate for a typical system"}`, `Base impact ${t.impact}: ${ra.impact || "rule author's estimate"}`];
    let L = t.likelihood, I = t.impact;
    for (const a of t.adjust || []) {
      if (!cond(a.when, eff)) continue;
      const dl = a.likelihood || 0, di = a.impact || 0;
      L += dl; I += di;
      const parts = [dl ? `likelihood ${dl > 0 ? "+" : ""}${dl}` : "", di ? `impact ${di > 0 ? "+" : ""}${di}` : ""].filter(Boolean);
      reasons.push(`${parts.join(", ")}: ${a.why}`);
    }
    if (t.entry === "external" && eff.exposure in EXPOSURE_LIKELIHOOD) {
      const d = EXPOSURE_LIKELIHOOD[eff.exposure];
      if (d) { L += d; reasons.push(`likelihood ${d > 0 ? "+" : ""}${d}: exposure is '${text(optLabel(R, "exposure", eff.exposure), persona)}'`); }
    }
    if (eff.criticality in CRITICALITY_IMPACT) {
      const d = CRITICALITY_IMPACT[eff.criticality];
      if (d) { I += d; reasons.push(`impact ${d > 0 ? "+" : ""}${d}: business criticality is '${eff.criticality}'`); }
    }
    const safety = asList(eff.sector).filter((s) => SAFETY_SECTORS.includes(s));
    if (safety.length && t.cia.some((c) => c === "I" || c === "A")) { I += 1; reasons.push(`impact +1: safety-relevant sector (${safety.join(", ")})`); }
    const sens = asList(eff.data).filter((d) => HIGHLY_SENSITIVE.includes(d));
    if (t.cia.includes("C") && sens.length) { I += 1; reasons.push(`impact +1: highly sensitive data (${sens.join(", ")})`); }

    const controls = [];
    let credit = 0;
    for (const c of t.controls || []) {
      const st = controlState(R, c.q, eff, applicableIds, persona);
      if (!st) continue;
      st.weight = c.weight;
      controls.push(st);
      credit += c.weight * st.score;
    }
    if (credit) reasons.push(`likelihood −${credit}: credit for controls in place`);
    const unknownN = controls.filter((c) => c.status === "unknown").length;
    if (unknownN) reasons.push(`${unknownN} control${unknownN === 1 ? "" : "s"} unknown: given no credit until confirmed`);
    const inhL = clamp(L), lik = clamp(L - credit), imp = clamp(I), score = lik * imp;
    const missing = controls.filter((c) => c.score < 1);
    const confirmedGaps = controls.filter((c) => c.status === "missing" || c.status === "partial");
    // Status: mitigated (every control in place) · open (a confirmed gap, or no control can address it)
    //         · unverified (the only gaps are unknown controls).
    let status;
    // A threat is only "open" without controls when it is a design-level threat (NO_CONTROL_OK).
    // If its controls exist but none is asked for this system, nothing confirms the gap: unverified.
    const designLevel = !(t.controls || []).length;
    if (controls.length && !missing.length) status = "mitigated";
    else if (confirmedGaps.length || (designLevel && !controls.length)) status = "open";
    else status = "unverified";
    if (!controls.length && !designLevel) reasons.push("None of this risk's controls is asked for this system, so it can't be confirmed: shown as unverified");
    const confidence = !controls.length || unknownN === 0 ? "High" : unknownN * 2 < controls.length ? "Medium" : "Low";

    const path = (t.attack_path || []).map((st) => {
      const c = st.control ? controlState(R, st.control, eff, applicableIds, persona) : null;
      return { step: st.step, control: c };
    });
    const test = t.test || {};
    const evidence = [...new Set(controls.map((c) => c.evidence).filter(Boolean))];
    return {
      id: t.id, title: text(t.title, persona), area: t.area, entry: t.entry, goal: t.goal, goalLabel: GOAL_LABEL[t.goal],
      lifecycle: t.lifecycle || "", component: t.component || "", vector: t.vector || "",
      kind: t.goal === "compliance_exposure" ? "gap" : "threat",
      status,
      inherent: { likelihood: inhL, impact: imp, score: inhL * imp, severity: severityFor(inhL * imp) },
      likelihood: lik, impact: imp, score, severity: severityFor(score), confidence,
      reasons, controls, missing, confirmedGaps, unknown: controls.filter((c) => c.status === "unknown"),
      assumed: unknownN > 0, evidence,
      story: text(t.story, persona), consequence: text(t.consequence, persona),
      fix: text(t.fix, persona), quickWin: text(t.quick_win, persona),
      path, test: { tools: test.tools || "", steps: test.steps || [], pass: test.pass || "" },
      maps: t.maps || {}, themes: t.themes || [], cia: t.cia, related: [],
    };
  }

  function optLabel(R, qid, value) {
    const q = R.qById[qid];
    const o = q && q.options.find((x) => x.value === value);
    return o ? o.label : value;
  }

  function attackerProfile(entry, eff) {
    if (entry === "supply_chain") return { key: "supply_chain", label: "Supply-chain attacker", detail: "Controls a package, model, dataset, tool or extension you depend on" };
    if (entry === "physical") return { key: "physical", label: "Attacker with the device", detail: "Has physical access to a device or app package" };
    if (entry === "internal") return { key: "insider", label: "Insider or compromised account", detail: "Has valid internal access, or has stolen it" };
    const m = {
      public: ["anon", "Anonymous internet attacker", "No account or prior access needed"],
      customers: ["customer", "Signed-in user or stolen account", "Has (or has stolen) a normal user account"],
      partners: ["partner", "Partner API client", "Holds partner API credentials"],
      internal: ["insider", "Insider or compromised account", "Has valid internal access, or has stolen it"],
      batch: ["data", "Attacker who can influence input data", "Shapes the data the system processes"],
    }[eff.exposure] || ["anon", "External attacker", "No prior access assumed"];
    return { key: m[0], label: m[1], detail: m[2] };
  }

  // Chain states (a chain is a prioritisation scenario, not a probability):
  //   confirmed — every step has a confirmed open finding
  //   potential — every step is reachable, but at least one step rests only on unverified findings
  //   blocked   — every step's threat applies, but some step is fully mitigated
  function evalChain(R, c, byId, eff, persona) {
    if (!cond(c.when, eff)) return null;
    const steps = [];
    let allFired = true;
    for (const st of c.steps) {
      const fired = st.threats.map((t) => byId[t]).filter(Boolean);
      const live = fired.filter((f) => f.status !== "mitigated");
      if (!fired.length) allFired = false;
      steps.push({ label: text(st.label, persona), fired, live, open: live.filter((f) => f.status === "open") });
    }
    if (!allFired) return null;
    const first = steps[0].live[0] || steps[0].fired[0];
    const attacker = attackerProfile(first.entry, eff);
    const test = c.test || {};
    const base = {
      id: c.id, title: text(c.title, persona), outcome: text(c.outcome, persona), attacker, maps: c.maps || {},
      test: { steps: test.steps || [], pass: test.pass || "" },
    };
    const stepOut = steps.map((s) => {
      const missing = {};
      for (const f of s.live) for (const m of f.missing) missing[m.q] = m;
      const blockedBy = s.live.length ? [] : s.fired.flatMap((f) => f.controls.filter((x) => x.score === 1).map((x) => x.fix));
      return {
        label: s.label, findings: s.live.map((f) => f.id), blocked: !s.live.length, unverified: s.live.length > 0 && !s.open.length,
        missing: Object.values(missing), blockedBy: [...new Set(blockedBy)],
      };
    });
    if (stepOut.some((s) => s.blocked)) {
      return { ...base, status: "blocked", blockedAt: stepOut.findIndex((s) => s.blocked), steps: stepOut };
    }
    const status = stepOut.some((s) => s.unverified) ? "potential" : "confirmed";
    const L = Math.min(...steps.map((s) => Math.max(...s.live.map((f) => f.likelihood))));
    const I = Math.min(5, Math.max(...steps.flatMap((s) => s.live.map((f) => f.impact))) + 1);
    const cost = (s) => [s.live.length, s.live.reduce((a, f) => a + (f.missing.length || 3), 0)];
    let w = 0;
    steps.forEach((s, i) => { const a = cost(s), b = cost(steps[w]); if (a[0] < b[0] || (a[0] === b[0] && a[1] < b[1])) w = i; });
    return {
      ...base, status, likelihood: L, impact: I, score: L * I, severity: severityFor(L * I), priority: severityFor(L * I),
      breakAt: w, breakFindings: stepOut[w].findings, steps: stepOut,
    };
  }

  const FIVE_STATES = {
    no_gaps_found: "Assessed — no gaps found",
    gaps: "Assessed — gaps found",
    not_assessed: "Not assessed (unknown controls)",
    not_applicable: "Not applicable",
    not_mapped: "Outside this tool — evidence separately",
  };

  /** Compliance with five honest states per clause. A missing threat is never proof of compliance:
   *  "no gaps found" only means every related control this tool checks was answered "yes". */
  function compliance(R, findings, eff) {
    const out = [];
    for (const r of R.regimes) {
      if (!cond(r.applies_when, eff)) continue;
      const status = r.kind === "regulation"
        ? (["pilot", "production"].includes(eff.stage) ? "Applies now" : "Applies before launch")
        : "In scope (selected)";
      const clauses = [];
      const clause = (ref, title, rel, opts) => {
        const o = opts || {};
        let state;
        if (o.na) state = "not_applicable";
        else if (o.obligationOnly) state = "not_mapped";
        else if (rel.some((f) => f.status === "open")) state = "gaps";
        else if (rel.some((f) => f.status === "unverified")) state = "not_assessed";
        else if (rel.length) state = "no_gaps_found";
        else state = "not_applicable";
        const ctl = {};
        for (const f of rel) for (const c of f.controls) if (!ctl[c.q] || c.score < ctl[c.q].score) ctl[c.q] = { q: c.q, fix: c.fix, status: c.status, evidence: c.evidence };
        clauses.push({
          ref, title, state, stateLabel: FIVE_STATES[state], obligation: !!o.obligationOnly,
          why: o.na ? "Clause condition does not match your answers"
            : o.obligationOnly ? "Process or documentation obligation; this tool does not assess it"
            : rel.length ? `${rel.length} related risk${rel.length === 1 ? "" : "s"} evaluated`
            : "No related risks apply to this system",
          findings: rel.filter((f) => f.status === "open").map((f) => f.id),
          unverified: rel.filter((f) => f.status === "unverified").map((f) => f.id),
          mitigated: rel.filter((f) => f.status === "mitigated").map((f) => f.id),
          controls: Object.values(ctl),
        });
      };
      for (const cl of r.clauses || []) {
        const na = !cond(cl.when, eff);
        const rel = na ? [] : findings.filter((f) => (cl.themes || []).some((t) => f.themes.includes(t)) || (cl.threats || []).includes(f.id));
        clause(cl.ref, cl.title, rel, { na, obligationOnly: !!cl.obligation && !(cl.themes || []).length && !(cl.threats || []).length });
      }
      if (r.from_maps) {
        const names = (R.frameworks[r.from_maps] || {}).items || {};
        for (const ref of Object.keys(names)) {
          const rel = findings.filter((f) => (f.maps[r.from_maps] || []).includes(ref));
          const mapped = R.threats.some((t) => ((t.maps || {})[r.from_maps] || []).includes(ref));
          if (!mapped) clause(ref, names[ref], [], { obligationOnly: true });
          else clause(ref, names[ref], rel);
        }
      }
      const tally = Object.fromEntries(Object.keys(FIVE_STATES).map((k) => [k, clauses.filter((c) => c.state === k).length]));
      out.push({ id: r.id, name: r.name, kind: r.kind, status, note: r.note || "", clauses, tally, atRisk: tally.gaps });
    }
    return out;
  }

  /** Framework coverage. Item states: open · unverified · mitigated · not_applicable (mapped, but no
   *  rule fired for this system) · not_mapped (no rule in this rule set addresses the item). */
  function coverage(R, findings, chains, eff) {
    const cov = {};
    for (const [fw, c] of Object.entries(FRAMEWORK_APPLIES)) {
      if (c && !cond(c, eff)) continue;
      const meta = R.frameworks[fw] || {};
      const items = {};
      for (const [id, name] of Object.entries(meta.items || {})) {
        const mapped = R.threats.some((t) => ((t.maps || {})[fw] || []).includes(id)) || R.chains.some((ch) => ((ch.maps || {})[fw] || []).includes(id));
        const fs = findings.filter((f) => (f.maps[fw] || []).includes(id));
        const cs = chains.filter((ch) => ch.status !== "blocked" && (ch.maps[fw] || []).includes(id)).map((ch) => ch.id);
        const status = !mapped ? "not_mapped"
          : fs.some((f) => f.status === "open") ? "open"
          : fs.some((f) => f.status === "unverified") ? "unverified"
          : fs.length ? "mitigated" : "not_applicable";
        if (fw === "atlas" && (status === "not_applicable" || status === "not_mapped") && !cs.length) continue;
        items[id] = { name, status, findings: fs.map((f) => f.id), chains: cs, previous: (meta.previous_edition || {})[id] || null };
      }
      cov[fw] = { label: meta.label || fw, version: meta.version, status: meta.status || "", mappedOn: meta.mapped_on || "", url: meta.url, items };
    }
    return cov;
  }

  /** Fix first: root causes (missing controls) ranked by the confirmed risk they leave open
   *  plus a bonus per confirmed/potential chain they break. */
  function fixFirst(findings, chains, k) {
    const live = Object.fromEntries(findings.filter((f) => f.status !== "mitigated").map((f) => [f.id, f]));
    const gains = {};
    for (const f of Object.values(live)) for (const c of f.missing) {
      if (c.status === "unknown") continue;
      const g = gains[c.q] || (gains[c.q] = { q: c.q, label: c.fix, risk: 0, findings: [], chains: 0, controlType: c.controlType });
      g.risk += f.score; g.findings.push(f.id);
    }
    for (const ch of chains) if (ch.status !== "blocked") {
      const seen = new Set();
      for (const fid of ch.breakFindings) for (const c of live[fid].missing) if (gains[c.q] && !seen.has(c.q)) { seen.add(c.q); gains[c.q].chains += 1; }
    }
    const ranked = Object.values(gains);
    for (const f of Object.values(live)) if (!f.controls.length) ranked.push({ q: null, label: f.quickWin, risk: f.score, findings: [f.id], chains: 0, controlType: "" });
    ranked.sort((a, b) => (b.risk + 5 * b.chains) - (a.risk + 5 * a.chains) || String(a.q).localeCompare(String(b.q)));
    return ranked.slice(0, k || 6);
  }

  /** Controls to verify: unknown controls ranked by the risk that depends on them. */
  function toVerify(findings) {
    const out = {};
    for (const f of findings) for (const c of f.controls) if (c.status === "unknown") {
      const g = out[c.q] || (out[c.q] = { q: c.q, label: c.label, evidence: c.evidence, notAsked: c.notAsked, risk: 0, findings: [] });
      g.risk += f.score; g.findings.push(f.id);
    }
    return Object.values(out).sort((a, b) => b.risk - a.risk || a.q.localeCompare(b.q));
  }

  /** Related threats: other applicable findings that share a chain or a missing control. */
  function relate(findings, chains) {
    const byId = Object.fromEntries(findings.map((f) => [f.id, f]));
    const rel = Object.fromEntries(findings.map((f) => [f.id, new Set()]));
    for (const ch of chains) {
      const ids = ch.steps.flatMap((s) => s.findings);
      for (const a of ids) for (const b of ids) if (a !== b && rel[a]) rel[a].add(b);
    }
    const byCtl = {};
    for (const f of findings) if (f.status !== "mitigated") for (const c of f.missing) (byCtl[c.q] = byCtl[c.q] || []).push(f.id);
    for (const ids of Object.values(byCtl)) for (const a of ids) for (const b of ids) if (a !== b) rel[a].add(b);
    for (const f of findings) f.related = [...rel[f.id]].filter((x) => byId[x]).sort();
  }

  /** Assessment completeness: how much of the applicable questionnaire is actually known. */
  function completeness(R, applicableQs, askedIds, eff) {
    const bySection = {};
    let total = 0, known = 0, unknownCtl = 0, notAsked = 0;
    for (const q of applicableQs) {
      const sec = bySection[q.section] || (bySection[q.section] = { id: q.section, title: text((R.sectionById[q.section] || {}).title, "sec"), total: 0, known: 0 });
      sec.total += 1; total += 1;
      const ans = eff[q.id];
      const isKnown = askedIds.has(q.id) && ans !== undefined && ans !== "unsure";
      if (isKnown) { sec.known += 1; known += 1; }
      else if (q.type === "control") { unknownCtl += 1; if (!askedIds.has(q.id)) notAsked += 1; }
    }
    const pct = total ? Math.round((100 * known) / total) : 0;
    return {
      percent: pct, known, total, unknownControls: unknownCtl, notAskedControls: notAsked,
      level: pct >= 90 ? "Complete" : pct >= 70 ? "Mostly complete" : pct >= 40 ? "Partial" : "Preliminary",
      sections: Object.values(bySection).map((s) => ({ ...s, percent: s.total ? Math.round((100 * s.known) / s.total) : 0 })),
    };
  }

  /** Risk breakdown by a finding dimension (lifecycle, component, vector, area). */
  function breakdown(findings, key) {
    const out = {};
    for (const f of findings) {
      const k = f[key] || "other";
      const b = out[k] || (out[k] = { key: k, open: 0, unverified: 0, mitigated: 0, inherent: 0, residual: 0 });
      b[f.status] += 1; b.inherent += f.inherent.score; if (f.status !== "mitigated") b.residual += f.score;
    }
    return Object.values(out).sort((a, b) => b.residual - a.residual || a.key.localeCompare(b.key));
  }

  /** Control coverage: share of applicable controls in place (yes = 1, partial = 0.5). */
  function controlCoverage(R, applicableQs, eff) {
    let n = 0, s = 0;
    for (const q of applicableQs) {
      if (q.type !== "control") continue;
      const opt = q.options.find((o) => o.value === eff[q.id]);
      const sc = opt ? CONTROL_SCORES[opt.score] : 0;
      if (sc === null) continue;
      n += 1; s += sc;
    }
    const pct = n ? Math.round((100 * s) / n) : 0;
    const level = pct >= 80 ? "Strong" : pct >= 60 ? "Established" : pct >= 35 ? "Developing" : "Initial";
    return { percent: pct, level, controls: n };
  }

  /** Attack graph: attacker entry points → steps → outcomes, merged across chains. */
  function attackGraph(chains) {
    const nodes = {}, edges = {};
    const node = (id, label, kind, col) => {
      if (!nodes[id]) nodes[id] = { id, label, kind, col, chains: [] };
      nodes[id].col = Math.max(nodes[id].col, col);
      return nodes[id];
    };
    const edge = (a, b, label, status, chainId) => {
      const id = a + "→" + b;
      const e = edges[id] || (edges[id] = { from: a, to: b, labels: [], status, chains: [] });
      if (label && !e.labels.includes(label)) e.labels.push(label);
      if (status === "active" || (status === "potential" && e.status === "blocked")) e.status = status;
      e.chains.push(chainId);
    };
    for (const ch of chains) {
      const entryId = "entry:" + ch.attacker.key;
      node(entryId, ch.attacker.label, "entry", 0).chains.push(ch.id);
      let prev = entryId;
      ch.steps.forEach((s, i) => {
        const key = (s.findings[0] || "blocked:" + ch.id + ":" + i);
        const id = "step:" + key;
        const n = node(id, s.label, s.blocked ? "blocked" : "step", i + 1);
        n.chains.push(ch.id);
        const lbl = s.blocked ? "blocked: " + (s.blockedBy[0] || "control in place") : (s.missing[0] ? s.missing[0].fix : "");
        edge(prev, id, lbl, ch.status !== "blocked" && !s.blocked ? (s.unverified ? "potential" : "active") : "blocked", ch.id);
        prev = id;
      });
      const outId = "out:" + ch.outcome;
      node(outId, ch.outcome, ch.status !== "blocked" ? "outcome" : "outcome_blocked", ch.steps.length + 1).chains.push(ch.id);
      edge(prev, outId, "", ch.status === "confirmed" ? "active" : ch.status, ch.id);
    }
    // Layer by longest path from the entry points (bounded, so a rare cycle can't loop forever).
    const ns = Object.values(nodes), es = Object.values(edges);
    for (const n of ns) n.col = n.kind === "entry" ? 0 : 1;
    for (let pass = 0; pass < ns.length; pass++) {
      let changed = false;
      for (const e of es) {
        const a = nodes[e.from], b = nodes[e.to];
        if (b.col < a.col + 1 && b.col < ns.length) { b.col = a.col + 1; changed = true; }
      }
      if (!changed) break;
    }
    // outcomes always in the last column
    const maxCol = Math.max(0, ...Object.values(nodes).map((n) => n.col));
    for (const n of Object.values(nodes)) if (n.kind.startsWith("outcome")) n.col = maxCol;
    return { nodes: Object.values(nodes), edges: Object.values(edges) };
  }

  function summaryText(R, res, eff, persona) {
    const caps = asList(eff.caps);
    const capNames = caps.filter((c) => c !== "llm" || !caps.some((x) => LLM_IMPLIED_BY.includes(x)))
      .map((c) => { const o = R.qById.caps.options.find((x) => x.value === c); return o ? (o.short || text(o.label, persona)) : c; });
    const open = res.findings.filter((f) => f.status === "open");
    const unv = res.findings.filter((f) => f.status === "unverified");
    const crit = open.filter((f) => f.severity === "Critical").length, high = open.filter((f) => f.severity === "High").length;
    const conf = res.chains.filter((c) => c.status === "confirmed").length, pot = res.chains.filter((c) => c.status === "potential").length;
    const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
    const parts = [];
    parts.push(`This ${capNames.length ? "system (" + capNames.join(", ") + ")" : "AI system"} has ${plural(open.length, "confirmed open risk")}` +
      (crit || high ? ` (${crit} critical, ${high} high)` : "") +
      (unv.length ? ` and ${unv.length} unverified (controls not yet confirmed)` : "") + ".");
    if (conf || pot) parts.push(`${plural(conf, "attack chain")} ${conf === 1 ? "is" : "are"} confirmed${pot ? ` and ${pot} more ${pot === 1 ? "is" : "are"} possible if unknown controls turn out to be missing` : ""}.`);
    const top = open.slice(0, 3).map((f) => (/^[A-Z][a-z]/.test(f.title) ? f.title[0].toLowerCase() + f.title.slice(1) : f.title));
    if (top.length) parts.push(`The most serious confirmed exposures are ${top.length > 1 ? top.slice(0, -1).join(", ") + " and " + top[top.length - 1] : top[0]}.`);
    const blocked = res.chains.filter((c) => c.status === "blocked").length;
    if (blocked) parts.push(`${plural(blocked, "further attack chain")} ${blocked === 1 ? "is" : "are"} already broken by controls you have in place.`);
    if (res.fixFirst.length) parts.push(`The single most valuable fix is: ${res.fixFirst[0].label.replace(/\.$/, "")}.`);
    if (res.completeness.percent < 70) parts.push(`The assessment is ${res.completeness.level.toLowerCase()} (${res.completeness.percent}% of applicable questions answered), so treat the rating as provisional.`);
    const regs = res.compliance.filter((r) => r.kind === "regulation").map((r) => r.name);
    if (regs.length) parts.push(`Regulations in scope: ${regs.join(", ")}.`);
    return parts.join(" ");
  }

  /** Alternative attack paths derived from typed relations between findings that apply to this system.
   *  Only live (open or unverified) findings form a path. A relation into a mitigated finding is a
   *  disruption point. Paths whose sequence a curated chain already covers are marked, not repeated. */
  function derivePaths(R, findings, chains, opts) {
    const max = (opts && opts.max) || 40;
    const byId = Object.fromEntries(findings.map((f) => [f.id, f]));
    const live = (id) => byId[id] && byId[id].status !== "mitigated";
    const out = {}, blockedEdges = {};
    for (const r of R.relations) for (const a of r.from) for (const b of r.to) {
      if (!live(a) || !byId[b] || a === b) continue;
      if (byId[b].status === "mitigated") { (blockedEdges[a] = blockedEdges[a] || []).push({ to: b, rel: r }); continue; }
      (out[a] = out[a] || []).push({ to: b, rel: r });
    }
    const incoming = new Set(Object.values(out).flat().map((e) => e.to));
    const starts = Object.keys(out).filter((id) => !incoming.has(id) || ["external", "supply_chain", "physical"].includes(byId[id].entry));
    const paths = [];
    const seen = new Set();
    const walk = (node, nodes, edges) => {
      const next = (out[node] || []).filter((e) => !nodes.includes(e.to));
      if (!next.length || nodes.length >= 4) {
        if (nodes.length >= 2) { const k = nodes.join(">"); if (!seen.has(k)) { seen.add(k); paths.push({ nodes: nodes.slice(), edges: edges.slice() }); } }
        return;
      }
      for (const e of next) walk(e.to, nodes.concat(e.to), edges.concat({ from: node, to: e.to, kind: e.rel.kind, relation: e.rel.id, why: e.rel.why }));
    };
    for (const s0 of starts.sort()) walk(s0, [s0], []);
    const covers = (ch, nodes) => {
      let i = 0;
      for (const st of ch.steps) if (i < nodes.length && st.findings.includes(nodes[i])) i++;
      return i === nodes.length;
    };
    const res = paths.map((p) => {
      const fs = p.nodes.map((id) => byId[id]);
      const L = Math.min(...fs.map((f) => f.likelihood));
      const I = Math.min(5, Math.max(...fs.map((f) => f.impact)) + 1);
      const status = fs.every((f) => f.status === "open") ? "confirmed" : "potential";
      const coveredBy = chains.filter((c) => c.status !== "blocked" && covers(c, p.nodes)).map((c) => c.id);
      // cheapest place to cut: the node with the fewest non-in-place controls (ties: earliest)
      let cut = 0, best = Infinity;
      fs.forEach((f, i) => { const n = f.controls.filter((c) => c.score < 1).length || 99; if (n < best) { best = n; cut = i; } });
      return {
        id: "p:" + p.nodes.join(">"), nodes: p.nodes, edges: p.edges, status, likelihood: L, impact: I, score: L * I,
        priority: severityFor(L * I), entry: fs[0].entry, start: fs[0].id, end: fs[fs.length - 1].id, coveredBy, cutAt: cut,
        blockedNext: (blockedEdges[p.nodes[p.nodes.length - 1]] || []).map((e) => ({ to: e.to, relation: e.rel.id })),
      };
    });
    const SO = { confirmed: 0, potential: 1 };
    res.sort((a, b) => SO[a.status] - SO[b.status] || b.score - a.score || b.nodes.length - a.nodes.length || a.id.localeCompare(b.id));
    // One path per (entry finding, final finding): the highest-priority route. Others are variants.
    const pair = {};
    for (const p of res.filter((x) => !x.coveredBy.length)) { const k = p.start + ">" + p.end; if (!pair[k]) { pair[k] = p; p.variants = 0; } else pair[k].variants += 1; }
    const alternatives = Object.values(pair);
    alternatives.sort((a, b) => SO[a.status] - SO[b.status] || b.score - a.score || b.nodes.length - a.nodes.length || a.id.localeCompare(b.id));
    // Group by outcome: several distinct ways to reach the same final compromise.
    const byEnd = {};
    for (const p of alternatives) (byEnd[p.end] = byEnd[p.end] || []).push(p.id);
    // Shared prerequisites: findings that appear on several live paths.
    const count = {};
    for (const p of alternatives) for (const n of new Set(p.nodes)) count[n] = (count[n] || 0) + 1;
    const shared = Object.entries(count).filter(([, n]) => n >= 2).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([id, n]) => ({ id, paths: n }));
    const blocked = [];
    for (const [a, es] of Object.entries(blockedEdges)) for (const e of es) blocked.push({ from: a, to: e.to, relation: e.rel.id, kind: e.rel.kind, why: e.rel.why });
    blocked.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
    return { relationsUsed: [...new Set(res.flatMap((p) => p.edges.map((e) => e.relation)))].sort(), total: res.length, covered: res.filter((x) => x.coveredBy.length).length, distinct: alternatives.length, paths: alternatives.slice(0, max), truncated: Math.max(0, alternatives.length - max), byEnd, shared: shared.slice(0, 12), blocked };
  }

  /** Present a derived path in the same shape as a chain, so the graph and reports can draw it. */
  function pathAsChain(p, findings, eff) {
    const byId = Object.fromEntries(findings.map((f) => [f.id, f]));
    const fs = p.nodes.map((id) => byId[id]);
    const last = fs[fs.length - 1];
    return {
      id: p.id, derived: true, title: fs.map((f) => f.title).join(" → "), outcome: last.consequence, attacker: attackerProfile(fs[0].entry, eff || {}),
      status: p.status, likelihood: p.likelihood, impact: p.impact, score: p.score, severity: p.priority, priority: p.priority,
      breakAt: p.cutAt, breakFindings: [p.nodes[p.cutAt]], maps: {}, test: { steps: [], pass: "" },
      steps: fs.map((f, i) => ({ label: f.title, findings: [f.id], blocked: false, unverified: f.status === "unverified",
        missing: f.controls.filter((c) => c.score < 1), blockedBy: [], via: i ? p.edges[i - 1] : null })),
    };
  }

  /** Control-centric view: for each applicable control, what it protects, what it would fix,
   *  which attack paths it is on, and how broad its reach is across components. */
  function controlView(R, findings, chains, derived) {
    const out = {};
    const get = (c) => out[c.q] || (out[c.q] = { q: c.q, label: c.label, fix: c.fix, status: c.status, answer: c.answer, controlType: c.controlType, evidence: c.evidence,
      findings: [], protects: [], exposes: [], components: new Set(), residual: 0, chains: [], chainsBlocked: [], pathsOn: 0, pathsCut: 0, cutsAlone: [] });
    for (const f of findings) for (const c of f.controls) {
      const g = get(c);
      g.findings.push(f.id);
      if (c.status === "in_place") g.protects.push(f.id);
      else if (f.status !== "mitigated") {
        g.exposes.push(f.id); g.residual += f.score; g.components.add(f.component);
        if (f.controls.filter((x) => x.score < 1).length === 1) g.cutsAlone.push(f.id);
      }
    }
    for (const ch of chains) for (const st of ch.steps) {
      for (const m of st.missing || []) if (out[m.q] && !out[m.q].chains.includes(ch.id) && ch.status !== "blocked") out[m.q].chains.push(ch.id);
    }
    for (const ch of chains.filter((c) => c.status === "blocked")) {
      const fids = (R.chains.find((c) => c.id === ch.id).steps[ch.blockedAt].threats || []);
      for (const fid of fids) { const f = findings.find((x) => x.id === fid); if (!f) continue; for (const c of f.controls) if (c.status === "in_place" && out[c.q] && !out[c.q].chainsBlocked.includes(ch.id)) out[c.q].chainsBlocked.push(ch.id); }
    }
    const byId = Object.fromEntries(findings.map((f) => [f.id, f]));
    for (const p of (derived && derived.paths) || []) {
      const on = new Set(), cut = new Set();
      for (const id of p.nodes) for (const c of byId[id].controls) if (c.score < 1) { on.add(c.q); if (byId[id].controls.filter((x) => x.score < 1).length === 1) cut.add(c.q); }
      for (const q of on) out[q].pathsOn += 1;
      for (const q of cut) out[q].pathsCut += 1;
    }
    const list = Object.values(out).map((g) => ({ ...g, components: [...g.components].sort(),
      leverage: g.exposes.length >= 3 && g.components.size >= 2 ? "high" : g.exposes.length >= 2 ? "medium" : g.exposes.length ? "low" : "none" }));
    list.forEach((g) => { g.rank = g.residual + 5 * g.chains.length + 2 * g.pathsCut + 3 * g.cutsAlone.length; });
    list.sort((a, b) => b.rank - a.rank || a.q.localeCompare(b.q));
    let p = 0;
    for (const g of list) g.priority = g.exposes.length ? (++p <= 5 ? "Now" : p <= 12 ? "Next" : "Later") : (g.status === "in_place" ? "Maintain" : "—");
    return list;
  }

  /** Why we ask: which rules each question feeds (as a control, a trigger or a score adjustment). */
  function questionUse(R) {
    const use = Object.fromEntries(R.questions.map((q) => [q.id, { control: [], trigger: [], adjust: [], chains: [], compliance: [] }]));
    const refs = (c) => (c ? [...condRefs(c)].map(([k]) => k) : []);
    for (const t of R.threats) {
      for (const c of t.controls || []) if (use[c.q]) use[c.q].control.push(t.id);
      for (const k of refs(t.when)) if (use[k]) use[k].trigger.push(t.id);
      for (const a of t.adjust || []) for (const k of refs(a.when)) if (use[k]) use[k].adjust.push(t.id);
    }
    for (const c of R.chains) for (const k of refs(c.when)) if (use[k]) use[k].chains.push(c.id);
    for (const r of R.regimes) {
      for (const k of refs(r.applies_when)) if (use[k]) use[k].compliance.push(r.id);
      for (const cl of r.clauses || []) for (const k of refs(cl.when)) if (use[k]) use[k].compliance.push(r.id);
    }
    // global scoring inputs
    for (const k of ["exposure", "criticality", "data", "sector"]) if (use[k]) use[k].scoring = true;
    for (const u of Object.values(use)) for (const key of ["control", "trigger", "adjust", "chains", "compliance"]) u[key] = [...new Set(u[key])];
    return use;
  }

  function worstOf(list) {
    return list.length ? list.slice().sort((a, b) => SEV_RANK[a] - SEV_RANK[b])[0] : "None";
  }

  function evaluate(R, answers, opts) {
    const mode = (opts && opts.mode) || "thorough";
    const persona = (opts && opts.persona) || "sec";
    const { questions: applicableQs, answers: eff0 } = applicable(R, answers);
    const applicableIds = new Set(applicableQs.map((q) => q.id));
    // Quick mode asks core questions, but any question the user has answered counts too.
    const asked = applicableQs.filter((q) => mode === "thorough" || q.tier === "core" || (q.id in eff0 && eff0[q.id] !== "unsure"));
    const askedIds = new Set(asked.map((q) => q.id));
    const eff = Object.fromEntries(Object.entries(eff0).filter(([k]) => askedIds.has(k)));

    const ORDER = { open: 0, unverified: 1, mitigated: 2 };
    const findings = R.threats.filter((t) => cond(t.when, eff)).map((t) => evalThreat(R, t, eff, applicableIds, persona));
    findings.sort((a, b) => ORDER[a.status] - ORDER[b.status] || SEV_RANK[a.severity] - SEV_RANK[b.severity] || b.score - a.score || a.id.localeCompare(b.id));
    const byId = Object.fromEntries(findings.map((f) => [f.id, f]));
    const CORDER = { confirmed: 0, potential: 1, blocked: 2 };
    const chains = R.chains.map((c) => evalChain(R, c, byId, eff, persona)).filter(Boolean);
    chains.sort((a, b) => CORDER[a.status] - CORDER[b.status] || SEV_RANK[a.severity || "None"] - SEV_RANK[b.severity || "None"] || (b.score || 0) - (a.score || 0) || a.id.localeCompare(b.id));
    relate(findings, chains);
    const derived = derivePaths(R, findings, chains);
    const open = findings.filter((f) => f.status === "open");
    const unv = findings.filter((f) => f.status === "unverified");
    // Overall rating comes from confirmed findings only. Chains are prioritisation scenarios and are
    // NOT added on top (that would count the same weaknesses twice).
    const overall = worstOf(open.map((f) => f.severity));
    const potentialOverall = worstOf(open.concat(unv).map((f) => f.severity));
    const inherentOverall = worstOf(findings.map((f) => f.inherent.severity));
    const counts = Object.fromEntries(SEVERITIES.map((s) => [s, open.filter((f) => f.severity === s).length]));
    const unverifiedCounts = Object.fromEntries(SEVERITIES.map((s) => [s, unv.filter((f) => f.severity === s).length]));
    const sum = (xs) => xs.reduce((a, b) => a + b, 0);
    const res = {
      engine: ENGINE_VERSION, mode, persona, answers: eff, asked: asked.map((q) => q.id), unanswered: asked.filter((q) => !(q.id in eff)).map((q) => q.id),
      overall, potentialOverall, inherentOverall, counts, unverifiedCounts, findings, chains,
      riskTotals: { inherent: sum(findings.map((f) => f.inherent.score)), residual: sum(findings.filter((f) => f.status !== "mitigated").map((f) => f.score)), confirmed: sum(open.map((f) => f.score)) },
      fixFirst: fixFirst(findings, chains, 6),
      toVerify: toVerify(findings),
      coverage: coverage(R, findings, chains, eff),
      compliance: compliance(R, findings, eff),
      controlCoverage: controlCoverage(R, asked, eff),
      completeness: completeness(R, applicableQs, askedIds, eff),
      breakdown: { lifecycle: breakdown(findings, "lifecycle"), component: breakdown(findings, "component"), vector: breakdown(findings, "vector"), area: breakdown(findings, "area") },
      evidence: asList(eff.hosting).filter((h) => R.evidence[h]).map((h) => R.evidence[h]),
      guidance: asList(eff.caps).filter((c) => R.guidance[c]).map((c) => ({ cap: c, ...R.guidance[c] })),
      graph: attackGraph(chains),
      paths: derived,
      controls: controlView(R, findings, chains, derived),
      rulesVersion: (R.meta || {}).rules_version || "",
    };
    res.summary = summaryText(R, res, eff, persona);
    return res;
  }

  return { prepare, validate, evaluate, applicable, questionUse, normalize, cond, text, severityFor, attackGraph, SEVERITIES, GOAL_LABEL, FIVE_STATES, RELATION_KINDS, derivePaths, controlView, pathAsChain, LIFECYCLES, COMPONENTS, VECTORS, CONTROL_TYPES, ENGINE_VERSION };
});
