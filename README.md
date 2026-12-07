# ModelX

_Threat modelling for AI and ML systems._

Free, deterministic threat modelling for **any AI or ML system**. Describe your project, then get:

- **Individual risks, stated honestly:** each is **confirmed open**, **unverified** (a control you haven't confirmed) or **mitigated**, with risk before and after your controls, why it's rated as it is, an attack path naming the missing control at each step, what the attacker gains, a quick win plus the full fix, and a test plan (tools, steps, pass criteria).
- **Attack chains:** correlated findings that combine into a bigger attack, with the attacker's starting position, a step-by-step walkthrough using your actual answers, the easiest step to break, and an end-to-end test. Chains are **confirmed**, **potential** (they depend on unknown controls) or **blocked**. Their priority is a heuristic for ordering work, not a probability, and it is never added on top of the findings it is built from.
- **An attack graph:** entry points → steps → outcomes, merged across chains. Edges show the missing control; blocked paths are greyed.
- **Framework mapping:** OWASP Top 10 for LLM Applications (2026, with the 2025 IDs alongside), OWASP ML Security Top 10, OWASP Top 10 for Agentic Applications (2026), OWASP MCP Top 10, MITRE ATLAS (2026.07), NIST AI RMF and NIST AI 600-1 (Generative AI Profile). Framework items the rules don't cover are listed, not hidden.
- **Compliance impact:** EU AI Act (including Annex III high-risk signals from sector and decision answers), GDPR / UK GDPR, India DPDP Act, CCPA / CPRA, HIPAA and PCI DSS, triggered by your data, sector and jurisdictions, plus ISO/IEC 42001, ISO/IEC 23894, ISO/IEC 27001, SOC 2 and NIST AI RMF if you target them. Every clause gets one of five states: no gaps found, gaps found, not assessed, not applicable, or outside this tool. A missing threat is never treated as proof of compliance.
- **Two personas:** **AI engineer** (plain language, what to change, quick wins) and **Pen tester / security engineer** (attack paths, test plans, tools, evidence sources and framework IDs first).
- **Alternative attack paths:** derived from typed relations between *your* findings (initial access, execution, credential access, lateral movement, exfiltration…), with alternative routes to the same outcome, shared prerequisites, the cheapest place to cut, blocked relations and a test-result record for each path.
- **Controls view:** for each control, the risks it protects, the risks it leaves exposed, the components affected, the chains and paths it cuts, its leverage and a Now/Next/Later priority; plus a threat-to-control matrix.
- **Compare versions:** save snapshots in the browser or load an earlier export, then see new, resolved and reopened findings, severity and control changes, chain changes and the change in risk.
- **Evidence register:** references with type, status (supplied, reviewed, validated, rejected, expired) and dates. Evidence never changes a rating.
- **Coverage:** assessment completeness by section; risk by lifecycle stage, component and attack vector; control effectiveness by type (preventive, detective, corrective).
- **Remediation tracking:** owner, priority, target date, status, plan, compensating controls, risk acceptance (who, until when, notes), closure evidence; dashboard and filters (critical/high, unverified, open, overdue, no owner, accepted).
- **Exports:** executive and technical reports (PDF via print, or Markdown), findings CSV with remediation columns, evidence CSV, comparison Markdown, versioned JSON.

It covers LLM apps, RAG, agents, MCP, AI tooling and harnesses (coding agents, agent frameworks, eval and red-team harnesses), classical ML (classification, fraud, recommenders, computer vision, forecasting, NLP, graph ML, reinforcement learning), data labelling, LLM fine-tuning and preference tuning (RLHF/DPO), federated learning, AutoML, distillation, model conversion and quantization, release and rollback, failover and model retirement, generative media, file and media input, edge and on-device models, and the platform underneath: hosting, encryption, network, ML platform access, CI/CD, dependencies, service identities, logs and documentation.

## No server. Nothing leaves the browser.

The app is static HTML, CSS and JavaScript. There is no backend, no analytics and no network calls; the page's Content Security Policy blocks them. Answers are saved only in the browser's local storage (you can switch that off), until you download them or create a share link.

**Share links:** the app warns before creating one. Without a passphrase the link is only Base64-encoded, which is **not** encryption: anyone with the link can read the answers. With a passphrase it is encrypted in the browser with AES-GCM, using a key derived via PBKDF2-SHA256 (310,000 iterations).

- **Use it:** open `site/index.html` (double-click works) or the hosted GitHub Pages site.
- **Host it free:** push to GitHub and enable Pages with "GitHub Actions" as the source. `.github/workflows/pages.yml` tests the rules and deploys `site/`. A custom domain works through the Pages settings.

## How it works

```
rules/                  the rule set (YAML, no code): this is the product
  questions.yaml        every question, two persona wordings, when it is shown
  threats/*.yaml        threats: conditions, scoring, controls, attack path, test plan, mappings
  chains.yaml           curated attack chains with end-to-end tests
  relations.yaml        typed "enables" relations used to derive alternative attack paths
  compliance.yaml       regulations / standards → clauses → themes
  frameworks.yaml       pinned framework versions and IDs
  evidence.yaml         where to collect evidence, per hosting environment
  guidance.yaml         executive-summary priorities per kind of system
scripts/build.js        validates rules and writes site/rules.js
scripts/metrics.js      rule-set coverage and author-expectation agreement
site/                   the app (engine.js, report.js, app.js, styles.css, index.html)
tests/                  quality gate; scenarios.yaml (app examples) + cases.yaml (test-only)
docs/                   ARCHITECTURE, METHODOLOGY (scoring and correlation), FRAMEWORKS, TESTING, ASSURANCE_REPORT
SECURITY.md             security and privacy properties and limitations
```

### Adaptive questions

The first question asks what you're building (pick all that apply). Each section and question has a `show_when` condition, so a classical ML project never sees LLM, agent or MCP questions. A test enforces this.

**Assessment depth:** **Quick** asks only the core questions (about 25–40 for typical projects). **Thorough** asks every question that applies. In Quick mode, controls that weren't asked are **unknown**: they get no credit (residual risk stays conservative), but a risk that depends only on unknown controls is reported as *unverified*, never as confirmed. The report lists the controls to confirm next. Each question has a "Why we ask" note listing the rules it feeds.

### Scoring (explainable)

```
likelihood = rule base + rule adjustments + exposure (external threats only)
             − credit for controls in place (weight × 1 for yes, × 0.5 for partial)
impact     = rule base + rule adjustments + business criticality
             + 1 highly sensitive data (confidentiality threats)
             + 1 safety-relevant sector (integrity / availability threats)
score      = likelihood × impact (each 1–5) → Critical ≥ 20 · High ≥ 12 · Medium ≥ 6 · Low < 6
```

- **Inherent risk** is the score before any control credit; **residual risk** is after it. Unknown controls get no credit.
- A finding is **mitigated** when every applicable control is in place, **open** when a control is answered no or partial (or no control can address it), and **unverified** when the only gaps are unknown controls.
- The **overall rating** is the worst *confirmed open* finding. The report also shows the rating if every unknown control turned out to be missing, and the rating before any controls.
- Full details: [docs/METHODOLOGY.md](docs/METHODOLOGY.md).
- A **chain** is confirmed when every step has a confirmed open finding, potential when some step rests only on unverified findings, and blocked when some step is fully controlled. Its priority (weakest step's likelihood × (worst impact + 1)) is a heuristic for ordering work.
- **Confidence** reflects how many of a finding's controls are known. **Completeness** is the share of applicable questions answered.

Every report shows "Why this rating" with each factor.

### Design choice: deterministic rules

The same answers always give the same report, and every result traces back to a rule anyone can read and review. The trade-off is deliberate: the tool knows what its rules know. Unusual architectures get the nearest rules, not new reasoning. The community rule set is how coverage grows.

## Develop

```bash
npm install
npm test        # validate rules, rebuild site/rules.js, run the quality gate (48 tests)
node scripts/metrics.js   # coverage counts and author-expectation agreement
npm run serve   # optional local web server
```

## Contributing

Rules are YAML; see [CONTRIBUTING.md](CONTRIBUTING.md). Every pull request runs the quality gate:
- valid structure
- framework IDs that exist in the pinned versions
- every threat and chain fires in some scenario, and stops when its controls are in place
- author-written scenario expectations hold
- every question changes the report

## Disclaimer

A threat-modelling aid. It does not replace penetration testing, architecture review or legal advice. Compliance mappings are a starting point; confirm scope with qualified counsel. Test results show agreement with expectations the rule authors wrote, not real-world accuracy.
