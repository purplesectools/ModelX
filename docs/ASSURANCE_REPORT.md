# v3.1 assurance report

## Status of the v3.1 specification

| Area | Status | Notes |
|---|---|---|
| Static, local-first, no network, deterministic YAML engine | Implemented | CSP unchanged; Node is used only for build and test |
| Backward compatibility | Implemented | v2 and v3.0 saved data and files load; v2 storage is migrated, not deleted |
| Lifecycle coverage (§2) | Implemented, consolidated | 6 new threats and 4 new adjustments instead of one threat per bullet. Most bullets were already covered (see the v3 section below) |
| Rule metadata (§3) | Implemented, without duplicate fields | Actor = `entry`; preconditions = `when`; validation = `test`. Severity is computed; related threats and evidence are derived. Base-value rationales added to all 86 threats |
| Rule validation (§3) | Implemented | Invalid conditions; unknown controls and framework IDs; threats without controls; duplicate triggers; unused questions; unreachable rules |
| Question quality (§4) | Implemented | Every conditional question is shown and hidden in some scenario. "Why we ask" is derived from the rules. Four answer states |
| Scoring (§5) | Implemented | Inherent and residual risk, completeness, confidence (as share of known controls) and control effectiveness, each separate. No probabilities |
| Attack correlation (§6) | Implemented | Curated chains plus relation-derived paths from actual findings. Confirmed, potential and blocked states; tested status recorded separately; alternative paths, shared prerequisites, disruption points |
| Control-centric view (§6) | Implemented | Table, leverage, priority, matrix |
| Framework traceability (§7) | Implemented | Version, status and date per framework; five compliance states. ACS evaluated, not adopted |
| Reports and visualisations (§8) | Implemented | Executive and technical reports. Visuals: lifecycle, component, vector, control effectiveness, completeness, graph, matrix. A business-criticality chart was omitted because one assessment has one value |
| Version comparison (§9) | Implemented, browser-local | Limits: up to 30 snapshots, per browser, lost if storage is cleared, not kept in no-storage mode |
| Evidence (§10) | Implemented as references | No file storage. "Validated" is a reviewer's statement, not a verification |
| Remediation (§11) | Implemented | Single user; approvals are recorded notes, not a workflow with sign-off identities |
| Security hardening (§12) | Implemented and tested | See SECURITY.md for limits: storage isn't encrypted, passphrase strength, link history |
| Detection metrics (§13) | Partially implemented, by design | Precision and recall are only meaningful against author labels; real-world accuracy can't be measured without labelled real systems |
| Git (§17, item 11) | Not done | That item was cut off in the specification, and the project isn't a git repository here. A suggested commit message is below |

## v3.1 before and after

| | v3.0 | v3.1 |
|---|---|---|
| Questions (core / Thorough-only) | 106 (76 / 30) | 116 (82 / 34) |
| Control questions (preventive / detective / corrective) | 70 (48 / 17 / 5) | 77 (53 / 18 / 6) |
| Threats | 80 | 86 |
| Curated chains / relations | 20 / 0 | 20 / 21 |
| Scenarios (with expectations) | 28 (17) | 42 (31) |
| Tests | 32 | 46 |
| Questions asked, 11 examples (Quick / Thorough) | 27–43 / 41–67 | 28–45 / 44–67 |
| ATLAS / NIST AI RMF / NIST 600-1 items mapped | 64/66 · 11/12 · 10/12 | 65/66 · 13/14 · 10/12 |

## v3.1 test results

- `npm test`: **48 / 48 passing** (includes the no-storage regression for legacy v2 data). `tests/browser-nostore.py`: PASS.
- `node scripts/metrics.js`:
  - 86/86 threats and 20/20 chains confirmed in some scenario; all 21 relations exercised.
  - Detection against author labels: TP 80, FN 0, FP 0, TN 17, plus **660 unlabelled findings that were not judged**.
  - Attack-correlation labels: 16/16.
  - 127/127 author expectations agree.
  - These numbers are enforced by the suite and describe intended behaviour, not real-world accuracy.
- Headless Chrome, no console errors:
  - v2 migration
  - snapshot save and compare
  - evidence add and status change
  - test-status recording
  - derived graph
  - executive print view

## v3.1 known limitations and technical debt

- Derived paths can be numerous for large agent systems. The UI shows the top 40 distinct entry → outcome routes, and the count of the rest is reported. Relations are author judgments and are not calibrated.
- Priority remains a heuristic. Confidence is a share of known answers, not a statistical confidence.
- `app.js` is now about 780 lines of HTML-string rendering and has no UI unit tests. Splitting it into components is the main debt.
- Snapshots and evidence share browser storage limits (about 5 MB per origin). The app warns when a save fails.
- Remediation approvals aren't tied to identities; this is a single-user local tool.

Suggested commit message:

```
v3.1: attack-path derivation, controls view, comparison, evidence, v2 migration

- relations.yaml with 21 typed relations; derived alternative paths from live findings
- controls view and threat-to-control matrix; remediation dashboard and filters
- browser-local snapshots and comparison; evidence register (never changes ratings)
- 6 consolidated threats, 10 questions, base-value rationale on every threat
- executive and technical reports; JSON schema 1.1
- 46 tests, 42 scenarios; metrics against author labels only
```

---

# v3 assurance report

This report describes what changed in v3.0.0 in response to the "comprehensive AI security assurance platform" feedback. It lists what was implemented, what was deliberately left out, the test results, and how ready the tool is for production use.

## What we took from the feedback, and what we didn't

**Implemented**
- Separating *unknown* from *missing* controls.
- Five compliance states.
- Inherent vs residual risk.
- Assessment completeness.
- No double-counting of chains.
- Share-link hardening.
- Positive and negative tests per rule and per chain.
- The missing lifecycle areas.
- Lifecycle, component and vector fields on threats; control type and evidence on controls.
- Remediation fields and richer exports.
- NIST AI 600-1 and ISO/IEC 23894 mappings.
- Potential (unverified) attack paths.
- 25+ scenarios; coverage reporting; honest metrics.

**Not implemented, on purpose**
- *Full evidence scoring* (quality, freshness and similar per control). The tool records *what evidence would prove* each control, but it can't inspect evidence. Scoring evidence nobody uploaded would be false precision.
- *The 23-field rule schema.* Every field adds work for each contributor. We added only the fields the engine and reports actually use.
- *Risk by business criticality chart.* A single assessment has one criticality value, so the chart would carry no information.
- *Probabilistic chain likelihoods.* There is no data to calibrate them. Chains carry a labelled heuristic priority instead.
- *Replacing rules with an LLM.* The engine stays deterministic, so every result traces to a readable rule.

## Defects fixed

| # | Defect | Fix |
|---|---|---|
| 1 | Quick mode counted unasked controls as *missing*, overstating confirmed risk. | Unknown controls give no credit, but the finding is *unverified*, not confirmed. |
| 2 | The overall rating took the worse of findings and chains, counting the same weaknesses twice. | The rating comes from confirmed findings only. Chains are prioritisation scenarios. |
| 3 | Compliance listed only clauses with hits; silence could read as compliance. | Every applicable clause gets one of five states, with traceability. |
| 4 | Framework coverage hid items the rules never address. | They are shown as *not covered by these rules*. |
| 5 | Share links were Base64 with no warning. | A warning modal, optional AES-GCM encryption, and a notice when an unencrypted link is opened. |
| 6 | Fairness, explainability and data-licensing controls sat in the training section, so LLM-only systems got those risks with no way to address them. | Moved to the platform section. A test now fails if a risk fires with none of its controls applicable. |
| 7 | Saved state restored any stored keys. | Restored state is whitelisted and sanitised. |
| 8 | CSV cells beginning `=`, `+`, `-` or `@` could run as spreadsheet formulas. | Such cells are prefixed with a quote. |

## Files changed

- `site/engine.js`
  - finding, chain, compliance and coverage states
  - inherent and residual risk
  - completeness, breakdowns, related threats, `toVerify`, `questionUse`
  - validation of the new fields
- `site/report.js` (new): exports, sanitisers, share-link encoding and encryption.
- `site/app.js`
  - new states throughout
  - Coverage tab, "Confirm these next", "Why we ask"
  - remediation form, share and unlock modals, no-storage option
- `site/index.html`, `site/styles.css`: modal container and new styles.
- `rules/questions.yaml`: 12 new questions; `control_type` and `evidence` on all 70 controls; 3 controls moved to the platform section.
- `rules/threats/lifecycle.yaml` (new): 7 threats.
- All threat files: `lifecycle`, `component`, `vector` and `nist_genai`.
- `rules/chains.yaml`: `tampered_release`; the first step of `poison_then_evade` now includes labelling, federated and preference poisoning.
- `rules/frameworks.yaml`: NIST AI 600-1; status and mapping date per framework.
- `rules/compliance.yaml`: ISO/IEC 23894 (process-level clauses only).
- `tests/cases.yaml`, `tests/scenarios.test.js`, `tests/report.test.js`, `tests/golden.json` (new); `tests/rules.test.js` updated.
- `scripts/build.js`: `loadCases`, rules version; `scripts/metrics.js` (new).
- `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`.

## New questions

`labeling`, `label_qa`, `training_setup`, `robust_aggregation`, `preference_data`, `model_conversion`*, `post_conversion_eval`, `release_style`*, `model_promotion_gate`, `serving_isolation`*, `failover`, `decommissioning`*

\* Thorough mode only. The `ml_task` question also gains a **graph ML** option, and `frameworks_target` gains **ISO/IEC 23894**.

## New threats and chains

| Threat | Lifecycle | Main control |
|---|---|---|
| `label_manipulation` | data | `label_qa` |
| `preference_poisoning` | development | `data_validation`, `alignment_regression` |
| `federated_poisoning` | development | `robust_aggregation` |
| `conversion_integrity` | supply chain | `post_conversion_eval` |
| `unsafe_model_release` (incl. shadow/canary paths) | deployment | `model_promotion_gate` |
| `ai_availability_failure` | operations | `failover` |
| `orphaned_ai_assets` | governance | `decommissioning` |

**Other new adjustments**
- Graph ML raises the likelihood of evasion and poisoning.
- AutoML raises the likelihood of pipeline compromise.
- Distillation triggers and raises IP regurgitation.
- `serving_isolation` now controls `shared_inference_leakage`.
- *Monitoring bypass* stays covered by `blind_spots` and the detective controls; it isn't a separate threat.

**New chain:** `tampered_release` — the model artifact is modified in the pipeline or during conversion → it is released without a gate → there is no rollback.

## New mappings

- **NIST AI 600-1** (July 2024): risks are referenced by their exact published names. 10 of 12 are mapped. *CBRN Information or Capabilities* and *Environmental Impacts* have no rules and are shown as not covered.
- **ISO/IEC 23894:2023**
  - Mapped at clause level only: 6.3.4, 6.4.2.5, 6.5, 6.6, 6.7.
  - It is guidance, not certifiable. The tool supports identification and analysis (6.4); it does not perform treatment or monitoring.

## Before and after

| | v2 (static, previous) | v3 |
|---|---|---|
| Questions (core / Thorough-only) | 94 (67 / 27) | 106 (76 / 30) |
| Control questions | 63 | 70 (48 preventive, 17 detective, 5 corrective) |
| Threats / chains / regimes | 73 / 19 / 10 | 80 / 20 / 11 |
| Lifecycle stages with threats | not tagged | 8 of 8 |
| Frameworks mapped | 6 | 7 (+ ISO/IEC 23894 as a regime) |
| Scenarios / with expectations | 11 / 0 | 28 / 17 |
| Tests | 12 | 32 |
| Quick-mode questions (11 examples) | 26–42 | 27–43 |
| Thorough-mode questions | 37–64 | 41–67 |

## Test results

`npm test`: **32 / 32 passing**.
- 12 quality-gate tests
- 10 scenario and rule tests
- 10 export and security tests

`node scripts/metrics.js`:
- **80/80** threats are confirmed in at least one scenario; **20/20** chains are confirmed.
- **Every threat** is mitigated when its controls are answered "yes". The three threats without controls (`weak_endpoint_auth`, `secrets_exposure`, `cross_tenant_leak`) disappear instead when the answer that triggers them changes.
- **Every threat** becomes unverified when one of its controls is "not sure".
- **Every chain** can be blocked by fixing one step, and can become potential.
- **Author-expectation agreement: 88/88.**

> This 100% figure is enforced by the test suite, so it can't be anything else on a green build. It shows the engine does what the rule authors intended. It is **not** precision, recall or real-world accuracy. No labelled dataset of real AI systems and their actual incidents stands behind it.

**Also checked in headless Chrome**
- No console errors across the report tabs.
- Remediation edits persist.
- An encrypted share link rejects a wrong passphrase and opens with the right one.
- The no-storage option clears local storage.
- Mobile layout renders.

## Known limitations

- **Calibration is expert judgment.** Likelihood and impact values aren't fitted to incident data.
- **Binary trust in answers.** A "yes" is believed; the tool can't verify evidence.
- **Coverage is what the rules know.** Unusual architectures get the nearest rules. Not covered:
  - ATLAS AML.T0010.002 and AML.T0048.003
  - NIST AI RMF GOVERN 1.1
  - NIST AI 600-1 CBRN and environmental risks
- **Compliance is clause-level and indicative.** Applicability dates and scope still need legal review.
- **Share-link encryption depends on the passphrase.** PBKDF2 slows guessing but doesn't stop weak passphrases. The link also sits in browser history until the page clears it.
- **One system per assessment.** There is no portfolio view and no comparison between versions.

## Technical debt

- `app.js` is a single ~600-line file that builds HTML strings. A component split would make UI tests possible; today UI checks are the headless smoke script, not unit tests.
- The XSS guard is a source-pattern test plus central escaping, not DOM-level fuzzing.
- `golden.json` must be regenerated deliberately after calibration changes.
- Remediation data lives in local storage beside the answers; there is no multi-user sync, by design.

## Production readiness

**Ready:** free, local-first threat modelling for teams that want a structured first pass and a pen-test plan.

**Not ready, and not intended:** use as an audit or certification tool, or as a replacement for penetration testing or architecture review.

Before using it to gate real releases, an organisation should:
- review the calibration against its own risk appetite
- add scenarios from its own systems to `tests/cases.yaml`
- pin a rules version
