# Contributing rules

The rule set is the product. Anyone can propose a threat, chain, question or mapping by editing YAML; no JavaScript is needed.

## Quality gate (runs on every pull request)

`npm test` fails if:

1. A rule is malformed, or text is missing for one of the two personas (`ai`, `sec`).
2. A framework ID isn't in the pinned list in `rules/frameworks.yaml`.
3. A condition references a question or option value that doesn't exist (catches typos that would otherwise silently never fire).
4. A threat or chain is never confirmed in any scenario (`tests/scenarios.yaml` or `tests/cases.yaml`).
5. A threat isn't mitigated when all its controls are answered "yes", or doesn't become *unverified* when one of them is "not sure". (A threat with no controls needs an applicability negative in `tests/scenarios.test.js`.)
6. A chain can't be blocked by fixing one step, or can't become *potential*.
7. An author-written expectation in `tests/cases.yaml` fails, or the golden scoring snapshot changes. If the change is intended, run `UPDATE_GOLDEN=1 npm test` and explain it in the pull request.
8. A question never changes the report. Every question must earn its place.

A maintainer then reviews calibration and wording before merging.

## Writing a threat

```yaml
- id: my_new_threat
  title: {ai: "Plain title", sec: "Security title"}
  area: agent                 # llm | rag | agent | mcp | harness | training | media | edge | platform
  lifecycle: application      # governance | data | development | evaluation | supply_chain | deployment | application | operations
  component: agent            # data_pipeline | training_pipeline | model | model_registry | inference_api | llm_application |
                              # retrieval_store | agent | tool_server | harness | edge_device | platform | people_process
  vector: untrusted_content   # user_input | untrusted_content | api_access | supply_chain | insider_access | configuration | physical
  when: {caps: agent, tools: [send]}
  entry: external             # external | internal | supply_chain | physical (attacker's starting point)
  cia: [C, I]
  likelihood: 3               # 1–5 for a typical system, before controls
  impact: 4                   # 1–5
  rationale:                  # required: why these base values
    likelihood: "Agents with send tools can be told to send data out."
    impact: "Data leaves through a legitimate channel."
  adjust:                     # optional; each needs a why
    - when: {data: [health]}
      impact: 1
      why: "health data is in scope"
  controls:                   # control questions that reduce likelihood
    - {q: egress_control, weight: 2}
  goal: data_theft            # data_theft | system_compromise | privilege_escalation | model_theft |
                              # service_disruption | detection_bypass | harmful_output |
                              # decision_manipulation | compliance_exposure
  attack_path:                # 2–5 steps; `control` names the control that would stop that step
    - {step: "Agent reads sensitive data during a task"}
    - {step: "Outbound destinations aren't restricted", control: egress_control}
  story: {ai: "...", sec: "..."}
  consequence: {ai: "What the attacker gets", sec: "..."}
  fix: {ai: "...", sec: "..."}
  quick_win: {ai: "Something doable in under a day", sec: "..."}
  test:
    tools: "tools a tester would use"
    steps: ["...", "..."]
    pass: "What a pass looks like"
  maps:
    owasp_asi: [ASI02]
    atlas: [AML.T0086]
    nist_genai: ["Information Security"]   # NIST AI 600-1 risk names, exactly as published
  themes: [data_protection]   # drives compliance mapping (see compliance.yaml)
```

**Calibration:**
- **likelihood 4–5:** routinely exploited with public tooling. **2:** needs insider access or unusual skill.
- **impact 5:** safety, large-scale breach or full compromise. **3:** contained harm.
- **weights:** 2–3 for the primary control, 1 for supporting controls.

Every threat needs at least one control question. The only exceptions are threats removed by changing a design answer itself (`NO_CONTROL_OK` in `site/engine.js`); each of these needs an applicability negative in `tests/scenarios.test.js`. The build also rejects two threats with the same trigger and the same controls, since that is a likely duplicate. Prefer an `adjust` on an existing threat over a new threat when only the likelihood changes (for example online learning on `feedback_manipulation`).

## Writing a relation (`rules/relations.yaml`)

A relation says that one threat enables another. Paths are derived only from findings that apply to the system being assessed.

```yaml
- id: execution_steals_credentials
  kind: credential_access     # initial_access | execution | credential_access | privilege_escalation | lateral_movement |
                              # persistence | trust_boundary | collection | exfiltration | impact
  from: [unsafe_code_execution, mcp_command_injection]
  to: [secrets_exposure, harness_credential_exposure]
  why: "Code running on the host can read keys, tokens and environment variables."
```

Only add a relation you could demonstrate in a test. Every relation must be exercised by some scenario (`npm test` checks this).

## Writing a chain

At least two steps. A step is satisfied if **any** of its threats is open. Include a `test` with `steps` and `pass`. Keep chains to real attacker progressions you could demonstrate.

## Adding a question

- **Gate it by architecture.** Use `show_when` on the answer that makes it relevant, so it never appears for systems it doesn't apply to. The test suite requires every conditional question to be shown in some scenario and hidden in another.
- **Pick the tier.** Use `tier: core` only if Quick mode needs it. Everything else is `deep` (Thorough).
- **Give it a purpose.** "Why we ask" is generated from the rules the question feeds; a question that feeds nothing fails the build.

### Question fields

Only add a question if a threat, adjustment, chain or compliance clause uses it. Control questions need a `fix_label` (the short action shown in "Fix these first"), a `control_type` (`preventive`, `detective` or `corrective`) and `evidence` (what proves the control works). Add answers for it to at least one scenario.

## Adding a scenario

Add it to `tests/cases.yaml` with an `expect` block (`open`, `unverified`, `mitigated`, `absent`, `chains`, `overall`, `hidden_sections`). Use `extends` to start from another scenario. Expectations describe what the rules *should* do, so write them before you change the rules.

## Updating a framework version

Edit `rules/frameworks.yaml`, run `npm test`, and fix the IDs it reports.
