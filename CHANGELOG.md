# Changelog

## 3.1.0 — 2026-12-07

**Renamed to ModelX** (app title, page, reports, exports, package). Saved data keys (`atm.*`) are unchanged, so nothing saved is lost.

**Visual design**
- Typefaces: Inter (body) and Plus Jakarta Sans (headings), both OFL-1.1. They are bundled in `site/fonts` and loaded only from the site itself; the CSP adds `font-src 'self'`.
- No plain white anywhere: cards, tables, pop-ups and panels are tinted glass that picks up the persona colours. Every clickable item is a styled button: "Why this rating" and similar toggles are pill buttons, finding rows have a chevron button, and links became buttons.
- Text colours are tinted to each persona instead of flat black. Unselected controls sit on a tinted surface. Selected answers are filled: the persona gradient, or green, amber, red or grey for Yes, Partly, No and Not sure. There are soft background glows, gradient accents (page titles, section markers, primary buttons, card top edges) and layered card shadows.

**Engagement setup**
- Every assessment now starts with a setup step: name, who the report is for (AI/ML engineer or pen tester), and depth (Quick or Thorough). The always-visible top bar is gone. The sidebar shows the engagement and its settings; click it to change them.
- The report header is a single cover card: rating panel, one row of figures, and one status line with "Continue answering".

**Report navigation and clarity**
- **Safeguards, explained:** "Not in place" is replaced by explicit safeguard states: *Missing safeguard* (you answered No), *Partial safeguard*, *Unconfirmed safeguard* (not answered yet) and *Safeguard in place*. Each shows the safeguard, your answer and a plain-language tooltip.
- **Finding detail in tabs:** Overview (what can happen, what the attacker gets, key figures, your safeguards, related risks, why this rating) · Attack path (numbered steps with the safeguard under each) · How to fix (quick win, full fix, safeguards to add) · How to test (test plan, evidence table) · Frameworks (one table).
- The report sections are one prominent tab strip at the top of the report, sticky while scrolling: Overview · Risks · Attack paths · Attack graph · Controls · Frameworks · Compliance · Coverage · Compare & export. Overview is the default. The full cover appears on Overview; other tabs show a compact header.
- Quick wins moved into Controls. Compare moved into Compare & export.
- **Frameworks:** pick a framework (pills with triggered/total counts). Items are grouped as *confirmed gap*, *needs confirming*, *covered by your controls*, *not triggered* and *not covered by these rules*. Each item lists the actual findings that trigger it; click one to open it in Risks.
- **Settling unverified risks:** the Risks tab opens with the control questions that would settle the most unverified risks, answerable in place. Every unverified finding shows its own questions. In Quick mode, answering a Thorough-only control now counts.

**Removed**
- The "Tested?" status on attack chains and paths.
- The evidence register (records, statuses, CSV). Each control still describes the evidence that would prove it.
- Remediation tracking (owner, priority, target date, status, risk acceptance, closure evidence), with its tab, filters, form and CSV columns. ModelX is a threat-modelling tool, not a ticket tracker: export findings (CSV or JSON) into your own tracker. Remediation data in older saved files is ignored.

**Fixes**
- **Question UI:** answers are now one-click choice buttons. Control answers are colour-coded: Yes green, Partly amber, No red, Not sure grey. Multi-select answers are checkbox chips, with "None" exclusive. Each question is numbered and gets a tick when answered. "Why we ask" is now a "?" button that opens a short popover with the risks the question affects. No question uses a dropdown any more.
- **Simpler sidebar:** the five project buttons became three:
  - an example picker that loads on selection, and asks before replacing your answers
  - "Save, open or share…", which opens one dialog for download, open file, share link and the keep-in-browser setting
  - "Start over"
- Saved v2 assessments are migrated on first load. The v2 copy is left in place; v3.0 deleted it.
- **False confirmed risk from a capability alone:** with only "AI tooling / harness" selected, *unsafe code execution* showed as a confirmed High. Its only control (sandboxing) sat in a section that harness projects never see, and the engine treated "no askable control" as "confirmed open". The same fault affected *physical adversarial attacks* (edge without training) and *harmful content* (image generation without an LLM).
  - The three controls (`sandbox`, `adv_testing`, `content_safety`) now appear wherever their risks apply.
  - The engine now reports a risk with no askable control as *unverified*. Only design-level threats can be confirmed without a control.
  - Regression tests cover every single capability and every pair of capabilities.
  - The sidebar now says "Confirmed risk" and shows the possible worst case.
- **Privacy (release blocker):** "Don't keep answers on this device" now removes all assessment data, including legacy v2 data and snapshots. Storage keys are defined in one place, and the purge also runs on save and at startup while the mode is on. "Start a new assessment" also clears legacy data, so cleared answers can't return through migration. There is a regression test in `tests/report.test.js` plus a browser test.

**Rules**
- 6 consolidated threats: `feature_store_compromise`, `synthetic_data_feedback`, `distributed_training_compromise`, `ai_config_drift`, `ungoverned_ai_use`, `voice_spoofing`.
- New options and adjustments:
  - online learning, on `feedback_manipulation`
  - third-party LoRA/adapters/checkpoints, on `unsafe_model_artifacts`
  - speech input, on `multimodal_injection`
  - distributed training, a new `training_setup` option
- 10 new questions:
  - `feature_store`, `feature_store_access`, `synthetic_data_controls`, `adapters`, `training_cluster_security`
  - `voice_use`, `liveness_detection`, `ai_use_policy`, `impact_assessment`, `config_as_code`
- Every threat now records a `rationale` for its base likelihood and impact, shown in "Why this rating".
- Validation now rejects:
  - threats with no control (except three listed design-level threats)
  - likely duplicate threats (same trigger and same controls)
  - invalid relations
- NIST AI RMF MAP 1.1 and MAP 5.1 pinned; ATLAS AML.T0048.003 now mapped.

**Attack correlation**
- `rules/relations.yaml`: 21 typed "enables" relations, each with a kind and a reason.
- Alternative attack paths are derived only from the findings that apply. Routes curated chains already cover are excluded. One path is kept per entry → outcome, with variants counted, plus shared prerequisites, cheapest cut point and blocked relations.
- The attack graph can include derived paths.

**Controls, remediation, evidence, comparison**
- Controls tab: per-control protects/exposes, residual risk addressed, components, chains, paths cut, leverage, Now/Next/Later; threat-to-control matrix.
- Remediation:
  - new fields: plan, compensating controls, risk acceptance (by, until, notes), closure evidence
  - dashboard and filters: critical/high, unverified, open, overdue, no owner, accepted
- Snapshots (browser-local, up to 30) and comparison with a snapshot or an earlier exported file. Both sides are re-evaluated with the current rules. The comparison shows new, resolved and reopened findings; severity, status, control and chain changes; and the risk change.

**Reports**
- Executive report: architecture, scope, inherent vs residual, top risks and business impact, critical paths, lifecycle distribution, remediation roadmap, compliance position.
- The technical report adds architecture, derived paths, controls by leverage, and evidence and remediation details per finding.
- Print view renders tables. JSON schema 1.1 (adds evidence, tests, derived paths, controls).

**Tests**
- 32 → 46 tests and 28 → 42 scenarios.
- New tests cover conditional questions, relations, the control view, comparison, evidence, remediation, export consistency and tampering.
- `metrics.js` reports precision, recall and FP/FN rates over the author-labelled subset only, with the unlabelled count.

**Evaluated, not adopted**
- OWASP Agent Control Standard as a mapping target: it is a v0.1.0 runtime spec with no control IDs to map to. See docs/FRAMEWORKS.md.

## 3.0.0 — 2026-12-07

**Honest results**
- Findings are now *confirmed open*, *unverified* (depends only on unknown controls) or *mitigated*. Quick mode no longer treats unasked controls as missing.
- The overall rating uses confirmed findings only. Attack chains are no longer counted on top of the findings they're built from.
- Risk is shown before controls (inherent) and after them (residual). Assessment completeness is shown per section.
- Chains are *confirmed*, *potential* or *blocked*. Their score is labelled a priority heuristic, not a probability.
- Compliance clauses now have five states. Framework items with no rule are shown as "not covered by these rules".

**Coverage**
- 12 new questions and 7 new threats: label manipulation, preference (RLHF/DPO) poisoning, federated poisoning, conversion/quantization integrity, ungated release, AI availability/failover, orphaned AI assets.
- New chain: `tampered_release`.
- Graph ML, AutoML and distillation options. GPU/multi-model serving isolation as a control.
- New mappings: NIST AI 600-1 (Generative AI Profile) and ISO/IEC 23894. Framework status and mapping date recorded.
- Every threat now has `lifecycle`, `component` and `vector`. Every control now has `control_type` and `evidence`. Related threats are derived from shared chains and controls.

**Reporting**
- New Coverage tab: risk by lifecycle, component and vector; control effectiveness by type; completeness.
- "Confirm these next" list of unknown controls. "Why we ask" on every question.
- Remediation tracking per finding (owner, priority, target date, status, notes), saved and exported.
- Exports moved to `site/report.js`. CSV columns are documented and formula injection is neutralised. JSON is versioned (`schema_version` 1.0).

**Security**
- Share links show a warning first. Optional passphrase encryption: AES-GCM, key from PBKDF2-SHA256 with 310,000 iterations.
- Option to keep no answers on the device.
- Imports and links are sanitised in one tested module.

**Tests**
- 12 → 32 tests and 11 → 28 scenarios. Added author-labelled expectations, per-rule and per-chain positive/negative tests, a golden snapshot, export, XSS and crypto tests, and `scripts/metrics.js`.
