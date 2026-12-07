# Framework mapping guide

All framework IDs are pinned in `rules/frameworks.yaml` with `version`, `status` and `mapped_on`. The build rejects any ID not in that list, so typos and invented IDs can't ship.

| Framework | Version / status | Mapped as | Items covered |
|---|---|---|---|
| OWASP Top 10 for LLM Applications | 2026, published Aug 2026 (2025 IDs shown alongside) | per threat | 10/10 |
| OWASP ML Security Top 10 | 2023, draft v0.3 | per threat | 10/10 |
| OWASP Top 10 for Agentic Applications | 2026, published Dec 2025 | per threat | 10/10 |
| OWASP MCP Top 10 | 2025, beta | per threat | 10/10 |
| MITRE ATLAS | data release 2026.07 (pinned subset) | per threat / chain | 65/66 pinned |
| NIST AI RMF 1.0 | Jan 2023 | per threat and as a regime | 13/14 pinned subcategories |
| NIST AI 600-1 (GenAI Profile) | July 2024, final | per threat, by exact risk name | 10/12 |
| ISO/IEC 42001, 27001, SOC 2 | current | compliance regime, theme-level | clause level |
| ISO/IEC 23894:2023 | guidance (not certifiable) | compliance regime, process-level | 5 clauses |
| EU AI Act, GDPR, DPDP, CCPA, HIPAA, PCI DSS | in force | compliance regime with `applies_when` | clause level |

## How a mapping is made

- **Threat → framework item:** the threat's `maps` block. The "why" is the threat's story, and the evidence expected is the evidence of its controls.
- **Compliance clause → threats:** through `themes` (each threat carries themes) or explicit `threats`. Clauses that are pure process or documentation obligations are marked as outside this tool.
- **States per clause:** no gaps found · gaps found · not assessed (unknown controls) · not applicable · outside this tool.

  "No gaps found" means only that every related control the tool asks about was answered "yes". It is **never** a compliance claim.
- **States per framework item:** open · unverified · mitigated · not applicable here · not covered by these rules.

## Not mapped, and why

- **NIST AI 600-1** *CBRN Information or Capabilities* and *Environmental Impacts*: no rule addresses them. They are shown as not covered.
- **NIST AI RMF GOVERN 1.1** (legal requirements): treated as a process obligation; no rule claims it.
- **ATLAS AML.T0010.002:** no rule yet.
- **OWASP GenAI Agent Control Standard (ACS):** evaluated and **not** added as a mapping target.
  - It is a runtime-enforcement specification (lifecycle hooks, dispositions, conformance profiles such as ACS-Core), not a list of risks or numbered controls.
  - It was at v0.1.0 when evaluated, and its repository publishes no control IDs to map to.
  - Revisit when a numbered conformance-requirement list is stable. Until then, agent controls (approval, sandbox, egress, identity) describe the behaviours ACS enforces, without claiming ACS conformance.

## Updating a framework

1. Edit `rules/frameworks.yaml`: new version, status, `mapped_on`, items.
2. Run `npm test`. Every threat that references a removed ID fails validation. Fix each one.
3. Run `node scripts/metrics.js` and record the before/after item coverage in CHANGELOG.md.
