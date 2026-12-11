# Web Security Audit Skill

English | [简体中文](README.zh-CN.md)

Evidence-driven local static auditing and Agent review for Web projects.

**Version 0.1.0 — early alpha.** A working CLI and Skill are available. This is a limited implementation of the [larger design](docs/requirements.md), not a production security certification.

## What works

- Bounded, read-only project discovery with conservative framework candidates.
- Six narrow built-in checks: Python shell/eval/TLS/debug call sites, credential-shaped text, and root Node lockfile presence.
- Explicit Gitleaks and Semgrep adapters using temporary snapshots and project-owned configuration.
- Four structured review workflows for OTP/MFA, object authorization, sessions and API resource controls.
- JSON, Markdown, inert HTML, SARIF, evidence, coverage, remediation and baseline comparison.
- Conservative gates, strict JSON contracts, expiring exemption records and stable exit codes.

## Run

Python 3.11+; use an isolated environment. From this repository:

```text
python -m pip install -c requirements-dev.lock .
web-security-audit doctor
web-security-audit audit --path /path/to/project --offline --output /existing-parent/new-report
```

Reports require a **new directory outside the audited project**. Exit 2 means incomplete evidence; it is expected for default application review workflows. Built-in suspicious observations are POTENTIAL, not confirmed exploits.

External tools are optional, never installed automatically, and require explicit execution permission. Active network testing is refused. See [usage](docs/usage.md), [installation](docs/installation.md), [implemented scope](docs/implementation-status.md), and [limitations](docs/limitations.md).

## Agent Skill

Use [SKILL.md](SKILL.md) with the whole repository's supporting resources. Follow the [installation guide](docs/installation.md) for Codex or Claude Code; installing the Python package does not automatically register a Skill.

## Development

```text
python -m pip install -r requirements-dev.lock
python -m pip install --no-build-isolation --no-deps -e .
python -m unittest discover -s tests -v
python -m ruff check .
python scripts/check_project.py
```

[CI](https://github.com/QQ595332727/web-security-audit-skill/actions) tests Linux/Windows and Python 3.11/3.14; optional real scanner tests are documented separately.

[Architecture](docs/architecture.md) · [Coverage design](docs/coverage-matrix.md) · [Evidence model](docs/audit-methodology.md) · [Safety](docs/safety-model.md) · [Sources](docs/standards-and-sources.md) · [Roadmap](ROADMAP.md) · [SEO/GEO plan](docs/seo-geo-strategy.md)

Only assess systems you own or are authorized to assess. Automated auditing cannot prove the absence of vulnerabilities or replace professional assessment.

Copyright 2026 QQ595332727. [Apache-2.0](LICENSE); third-party terms remain separate in [NOTICE](NOTICE).
