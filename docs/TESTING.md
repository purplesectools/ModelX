# Testing

```bash
npm test                      # build + 48 tests
UPDATE_GOLDEN=1 npm test      # only after an intended scoring change; explain it in the PR
node scripts/metrics.js       # coverage and agreement with author labels
```

| File | What it checks |
|---|---|
| `tests/rules.test.js` | Rules validate; every threat and chain fires; every question changes the report; a hardened system has no open risks; ML projects never see LLM questions; Quick vs Thorough; determinism |
| `tests/scenarios.test.js` | 42 scenarios with author expectations; per-threat positive/negative; unknown → unverified; per-chain confirmed/potential/blocked; no double counting; inherent ≥ residual; five compliance states; Quick/Thorough consistency; golden snapshot |
| `tests/features.test.js` | Every conditional question shown and hidden somewhere; hidden answers ignored; every relation exercised; derived paths use live findings only and disappear when a step is fixed; control-view arithmetic; fixing the top control lowers risk; comparison (resolved / new / reopened / control changes); evidence never changes results and expires; remediation states; test-result validation; snapshot tampering; export consistency; share-link tampering |
| `tests/report.test.js` | No-storage mode removes every assessment key, including legacy v2 data; app wiring uses the shared purge; CSV columns and formula neutralising; versioned JSON; Markdown completeness; import sanitising; HTML escaping; plain and encrypted links; malformed links; CSP and no network APIs |

## Scenarios

- `tests/scenarios.yaml`: 11 app examples.
- `tests/cases.yaml`: 31 test cases with `expect` blocks. They cover:
  - classical and deep learning; CV, speech and multimodal
  - federated, online and distributed training; feature stores; synthetic data; labelling; RLHF
  - LLM apps, RAG, agents, multi-agent, MCP, coding and harness agents
  - model serving; edge; third-party foundation models; governance

## What the metrics mean

`metrics.js` reports precision, recall and false-positive/negative rates **only over threats the rule authors labelled**. In the current suite:
- 80 threats are labelled as present, 17 as absent, and 660 fired findings are unlabelled.
- The 100% figures mean the engine does what the authors intended. They are not real-world detection accuracy: no dataset of real systems with known threats exists behind them, and false positives among unlabelled findings can't be measured.

## Browser checks

`python3 tests/browser-nostore.py` (Playwright + Chrome, not part of `npm test`) seeds v2 data, loads the app, turns on no-storage mode, keeps editing and reloads. It fails if any assessment key remains or if v2 data is migrated in no-storage mode.


`tools/` headless-Chrome scripts (not shipped) exercise:
- v2 → v3 migration
- snapshots and comparison
- evidence and test-result recording
- derived graph, executive print view
- encrypted links with a wrong and a right passphrase
- no-storage mode
- the mobile layout

They also assert that the console has no errors. UI rendering has no unit tests.
