# Web Security Audit Skill

[简体中文 (default)](README.md) | English

Evidence-driven, reusable local Web security auditing for AI coding agents.

**Version 0.1.0 — early alpha.** A working CLI and Agent Skill read local projects, record locations and file digests, and produce reports and evidence requests for further review. The [17-domain design](docs/coverage-matrix.md) remains a roadmap.

## Executable security checklist

The catalog contains **12 definitions: six built-in checks, two optional scanner adapters and four structured review tasks**. Default audits select the six built-ins and four review tasks. External scanners require explicit selection. Project discovery supports several file types; Python call-site checks analyze Python only, and the Node lockfile check concerns the root manifest only.

### Six built-in checks

| Check | Rule ID | What it examines | Boundary |
|---|---|---|---|
| Python shell execution leads | `PY-SHELL-001` | AST calls explicitly passing `shell=True` | Review the actual callable, input trust and reachability |
| Python dynamic evaluation | `PY-EVAL-001` | `eval()`, `exec()`, `builtins.eval()` and `builtins.exec()` calls | No code execution, cross-file taint analysis or exploitability proof |
| Python disabled TLS verification leads | `PY-TLS-001` | Explicit `verify=False`, `verify_mode` / `cert_reqs` keyword arguments using `CERT_NONE`, and `._create_unverified_context()` calls | These syntax patterns only; actual libraries, call chains and deployment need review |
| Python debug-mode leads | `PY-DEBUG-001` | Calls explicitly passing `debug=True` | Does not establish exposed production debugging |
| Credential/private-key-shaped text | `SEC-SECRETS-001` | Limited patterns for GitHub tokens/PATs, `sk-` keys, AWS `AKIA` access-key IDs and PEM private-key headers in captured UTF-8 text | No credential validation, complete secret-type coverage, binary analysis or Git-history scan; raw values are omitted |
| Root Node lockfile presence | `DEP-LOCK-001` | Root `package.json` dependencies/devDependencies and captured supported root lockfiles, such as `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` and `bun.lock` | Presence only; no version, integrity or CVE assessment. Dependencies without a lockfile in a complete snapshot can produce LOW / FAIL; unread files leave evidence gaps |

Python and secret-pattern hits generally produce `POTENTIAL` review leads. A clean, complete supported snapshot can produce `PASS` only for the selected narrow check. Parse failures, skipped files and exhausted budgets retain errors or coverage gaps.

### Two optional external scans

| Check | Rule ID | Actual scan scope | Requirement |
|---|---|---|---|
| Gitleaks credential scan | `TOOL-GITLEAKS-001` | Gitleaks default rules over a temporary text snapshot, with project-owned configuration and source `gitleaks:allow` comments disabled; no Git history | Install a trusted Gitleaks executable and select `--tool gitleaks --allow-external-tools` |
| Semgrep Python rules | `TOOL-SEMGREP-001` | Two bundled rules for Python `eval()` / `exec()` and `subprocess.*(..., shell=True, ...)`; no remote or target-project rules | Install a trusted Semgrep executable and select `--tool semgrep --allow-external-tools` |

Both adapters use captured temporary snapshots, trusted configuration, clean environments and process budgets. Raw tool messages, snippets and credential values are discarded. Hits require review; missing tools, execution failures and incomplete coverage do not count as a pass. `--offline` cannot be combined with external tools. Process limits do not provide an OS network sandbox.

### Four evidence-dependent review tasks

| Review | Rule ID | Concrete checklist | Current automation |
|---|---|---|---|
| OTP / MFA attempt controls and lifecycle | `AUTH-OTP-001` | Verification, resend, reset, recovery and alternate entries; account/flow binding, server-side attempt budgets, expiry, one-time use, retries, atomic counters and shared multi-instance state | Creates a review task and can locate named Python verification functions; does not prove effective limiting |
| Object, field and tenant authorization | `AUTHZ-OBJECT-001` | Server-side ownership and tenant/field boundaries; anonymous, owner, other-user and administrator cases; batch, background and administrative paths | Requires actual decision-point tracing and separately authorized cross-identity evidence |
| Session and token lifecycle | `SESSION-VALIDATION-001` | Issuance and validation, JWT algorithm/issuer/audience/expiry, refresh, revocation, logout and alternate flows | Requires real call chains, configuration and runtime results |
| API resource and deployment controls | `API-RESOURCE-001` | Endpoint rate, payload, batch, pagination and complexity budgets; failure behavior, signatures, replay protection and deployed configuration | Provides review guidance; sends no active requests or load tests and does not attest effective controls |

These four tasks normally remain `UNVERIFIED` for source projects; named OTP leads can be `POTENTIAL`. The CLI does not import or attest manual `PASS` / `FAIL` assertions. Agents or humans should keep supplementary evidence following the [review guide](references/manual-review.md).

## Supporting capabilities

- **Discovery:** bounded file reads, language and limited Node/Python framework candidates, explicit omissions and snapshot digests. Documentation claims do not establish implemented controls.
- **OTP probability estimation:** `otp-risk` models uniform independent guesses from code space, accepted-code count and attempts; it does not measure the effective operational attempt budget.
- **Evidence and reporting:** JSON, Markdown, inert HTML and SARIF, plus profile, coverage, remediation and evidence files: eight outputs.
- **Gates and regression:** strict JSON contracts, explicit missing evidence and expiring exemptions; new/persistent/not-reproduced comparisons. Not-reproduced findings need further evidence, and baselines do not hide current findings.

## Quick start

Python 3.11+; use an isolated environment. Run from this repository and replace example paths with real local directories:

```text
python -m pip install -c requirements-dev.lock .
web-security-audit rules
web-security-audit doctor --path /path/to/project
web-security-audit audit --path /path/to/project --offline --output /existing-parent/new-report
```

Select modules or explicitly enable a scanner:

```text
web-security-audit audit --path /path/to/project --offline --module injection --module secrets --output /existing-parent/new-static-report
web-security-audit audit --path /path/to/project --module secrets --tool gitleaks --allow-external-tools --output /existing-parent/new-secret-report
web-security-audit audit --path /path/to/project --module injection --tool semgrep --allow-external-tools --output /existing-parent/new-code-report
web-security-audit otp-risk --space 1000000 --accepted 1 --attempts 100
```

Reports require a **new directory outside the audited project**. Scanners are never installed automatically. Exit `2` means review items or evidence gaps remain; this is expected for default application review tasks without runtime evidence. See [usage](docs/usage.md) for policies, tool paths and exit codes, and [installation](docs/installation.md) for setup.

## Checks not yet automated

SQL/NoSQL injection, XSS, SSRF, CSRF, browser controls such as CORS/CSP, file-upload security, database/RLS authorization, general cross-file data flow, distributed concurrency, CVE database queries and full 17-domain coverage are not automated. Some topics can be manually reviewed using the guides; they are not completed automatic checks.

Active DAST/ZAP, network attacks or load tests, automatic remediation, automated SEO/GEO measurement, signed reports and complete standards mappings are not implemented. Current code refuses active network testing; L1/L2/L3 are target labels only. See [implementation status](docs/implementation-status.md), [limitations](docs/limitations.md) and [roadmap](ROADMAP.md).

## Agent Skill and development

Use [SKILL.md](SKILL.md) with the complete repository resources in Codex or Claude Code. Installing the Python package does not register a Skill; follow the [installation guide](docs/installation.md).

For development, install `requirements-dev.lock` and run unittest, Ruff and `scripts/check_project.py`. See [CI](https://github.com/QQ595332727/web-security-audit-skill/actions) and the [test guide](docs/testing-and-acceptance.md).

[Architecture](docs/architecture.md) · [17-domain roadmap](docs/coverage-matrix.md) · [Methodology](docs/audit-methodology.md) · [Safety](docs/safety-model.md) · [Sources](docs/standards-and-sources.md) · [SEO/GEO plan](docs/seo-geo-strategy.md)

Only assess systems you own or are authorized to assess. Runtime security conclusions require evidence from the corresponding environment.

Copyright 2026 QQ595332727. [Apache-2.0](LICENSE); third-party terms remain separate in [NOTICE](NOTICE).
