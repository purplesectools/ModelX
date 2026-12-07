# Architecture

```
rules/*.yaml ──(scripts/build.js: validate)──▶ site/rules.js (window.ATM_RULES)
tests/scenarios.yaml ─────────────────────────▶ site/examples.js (window.ATM_EXAMPLES)

browser:  index.html ─▶ engine.js   pure, deterministic: prepare · validate · evaluate · derivePaths · controlView
                        report.js   pure: exports, sanitisers, share-link crypto, snapshots, comparison
                        app.js      UI only: renders HTML strings, handles events, stores state locally
```

- **No backend, no network.** The CSP is `default-src 'none'; connect-src 'none'; script-src 'self'`; inline styles are allowed, scripts are not. Node is used only to build and test.
- **Engine and report modules are UMD.** The same files run in the browser and under `node:test`, so the tested code is the shipped code.
- **The rule set is data.** Questions, threats, chains, relations, compliance regimes, framework lists, evidence sources and guidance are YAML. The build fails on any invalid rule.

## Evaluation pipeline (`engine.evaluate`)

1. **Normalise answers.** Selecting RAG, an agent, MCP or a harness implies an LLM.
2. **Find applicable questions.** Fixed-point iteration over `show_when`; answers to hidden questions are discarded. Quick mode asks only `core` questions.
3. **Evaluate each threat whose `when` matches.** Compute inherent and residual risk, control states and status (open, unverified or mitigated).
4. **Evaluate curated chains.** Each is confirmed, potential or blocked.
5. **Relate findings.** Shared chains and shared missing controls give "related" lists.
6. **Derive paths from relations** (see METHODOLOGY.md).
7. **Build the remaining views:**
   - control view
   - fix-first and to-verify lists
   - five-state compliance
   - framework coverage
   - completeness and breakdowns
   - attack graph

## Browser storage

| Key | Contents |
|---|---|
| `atm.state.v3` | answers, remediation, evidence, test results, persona, mode, project |
| `atm.snapshots.v1` | up to 30 assessment snapshots |
| `atm.nostore` | "don't keep answers on this device" flag |
| `atm.state.v2` | v2 data; read once for migration. Kept as a fallback, but removed by "Start a new assessment" and by no-storage mode |

All keys are defined once in `report.js` (`STORAGE`). Turning on no-storage mode calls `purgeAssessmentData`, which removes the current, snapshot and every legacy key, plus any `atm.state.*` / `atm.snapshots.*` key from another version. The same purge runs on every save and at startup while the mode is on.

Everything read from storage, files or links goes through `report.js` sanitisers. Unknown keys, options and ids are dropped.

## Attack graph

Curated chains and, optionally, the top 15 derived paths are merged into one directed graph:
- Entry nodes come from the attacker profile; step nodes are keyed by finding; outcome nodes are on the right.
- Layout: longest-path layering, then barycentre ordering.
- Edges are red (confirmed), dotted orange (potential) or dashed grey (blocked).
