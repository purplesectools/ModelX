# Methodology: scoring and attack correlation

Everything here is deterministic. The same answers and the same rules always produce the same report. No value in the report is a calibrated probability.

## 1. Answers

Each applicable question is in one of four states:

| State | Meaning | Effect |
|---|---|---|
| Confirmed | Answered with a real option | Used as given; **self-reported, not verified** |
| Unknown | Answered "Not sure" | Control gets no credit; the risk is *unverified* |
| Unanswered | Applicable but not answered (or not asked in Quick mode) | Same as unknown |
| Not applicable | The question is hidden by the architecture, or the option scores `na` | Ignored; answers to hidden questions are discarded |

**Completeness** = answered applicable questions ÷ applicable questions. It is reported per section.

## 2. Risk per finding

```
likelihood (inherent) = rule base + rule adjustments + exposure (external entry threats only:
                        public +1, internal −1, batch −2)
impact               = rule base + rule adjustments + criticality (low −1, high +1, critical +2)
                        + 1 highly sensitive data (C threats) + 1 safety sector (I/A threats)
control credit       = Σ weight × score   (yes 1, partial 0.5, no / unknown 0)
likelihood (residual) = inherent likelihood − control credit
score                = likelihood × impact, each clamped to 1–5
severity             = Critical ≥ 20 · High ≥ 12 · Medium ≥ 6 · Low < 6
```

Every rule records a **rationale** for its base likelihood and impact. Every adjustment records a `why`. The report's "Why this rating" lists each factor in order.

**Finding states**

- **Mitigated:** every applicable control is in place.
- **Open (confirmed):** at least one control is answered *no* or *partial*, or no control can address it (three design-level threats).
- **Unverified:** the only gaps are unknown controls.

**Confidence** says how much of a rating rests on known answers:
- *High:* no controls are unknown.
- *Medium:* fewer than half are unknown.
- *Low:* otherwise.

It is not a probability.

**Control effectiveness** is shown as counts of controls in place, partial, missing and unknown, by type (preventive, detective, corrective). A "yes" is never presented as verified. Evidence records (section 5) don't change any score.

## 3. Overall ratings

| Rating | Computed from |
|---|---|
| Overall (headline) | Worst *confirmed open* finding |
| If unknowns are missing | Worst of open and unverified findings |
| Inherent | Worst finding before any control credit |

Chains and paths are **not** added to these ratings. They are built from the same findings, so adding them would count one weakness twice. Total risk scores (sum of scores) are shown before controls, after controls, and for confirmed findings only.

## 4. Attack correlation

### Curated chains (`rules/chains.yaml`)

A chain is a validated scenario with ordered steps; each step lists threats.

| State | Condition |
|---|---|
| Confirmed | Every step has a confirmed open finding |
| Potential | Every step has a live finding, but some step rests only on unverified ones |
| Blocked | Every step's threat applies, but some step is fully mitigated |
| Not shown | A step's threats don't apply to this system |

The break point is the step with the fewest live findings and missing controls.

### Derived paths (`rules/relations.yaml`)

Relations are typed "enables" links between threats. Each has a kind and a one-sentence `why`. The kinds are:
- initial access, execution, credential access, privilege escalation
- lateral movement, persistence, trust-boundary crossing
- collection, exfiltration, impact

How paths are built from the **findings that apply to this system**:

1. Draw an edge A → B when A is live (open or unverified), B applies, and a relation lists A → B.
2. If B is mitigated, the edge is recorded as **blocked** (a disruption point) instead.
3. Walk maximal paths of 2–4 findings. Starts are external, supply-chain or physical entry findings, or findings with no incoming edge.
4. Drop routes whose sequence a curated chain already covers.
5. Keep the highest-priority route per entry → outcome pair; the others are counted as variants.

**Path status:**
- *Confirmed:* every node is confirmed open.
- *Potential:* otherwise.

The **cheapest place to cut** is the node with the fewest non-in-place controls.

**Outputs**
- outcomes reachable by several routes (alternative paths)
- shared prerequisites (findings on several paths)
- blocked relations
- the paths each control is on, and the ones it alone cuts

**Testing status is separate from answer status.** Any chain or path can be marked untested, exploited, partly exploited or not exploitable. That record is reported, but it doesn't change the computed status.

### Priority (heuristic)

```
priority = min(step likelihood) × min(5, max(step impact) + 1)
```

This ranks paths for remediation and test planning. It is not a likelihood of attack and isn't calibrated against incident data.

## 5. Controls, evidence and remediation

**Control view**, for each applicable control:
- risks it protects and risks still exposed without it
- residual risk it addresses, and the components affected
- chains it appears on and paths it cuts
- leverage: **high** = 3+ exposed risks across 2+ components

Controls are ranked Now (top 5), Next (top 12) and Later.

**Evidence** is a reference with a type, status and dates:
- **Statuses:** supplied → reviewed → validated, or rejected. A record becomes **expired** once its expiry date passes.
- **"Validated" is a human reviewer's claim.** The tool never inspects evidence and never changes an answer or a score because of it.

**Remediation** fields (owner, priority, target date, status, plan, compensating controls, risk acceptance, closure evidence) are tracking data. They also never change a score. To reflect a fix, update the control answer.

## 6. Comparison

**Snapshots** store answers, remediation, rules version and the statuses recorded at save time. To compare, both sides are re-evaluated with the **current** rules, so differences come from answer changes, not rule changes. The rules version each snapshot was recorded with is shown.

**Reopened** = live now, not live in the baseline, but open in an earlier snapshot (or mitigated in the baseline).
