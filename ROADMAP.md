# Roadmap

[简体中文说明](docs/requirements.md)

Status: planning and documentation only. No implementation milestone is complete, and no release dates are promised.

## Documentation baseline

- [x] Define the mission, current scope, and explicit limitations.
- [x] Document the architecture, 17 security areas, evidence model, and OTP priorities.
- [x] Describe safe execution, rules, policies, reports, adapters, CLI, and CI requirements.
- [x] Record source checks, installation design, SEO/GEO strategy, and contribution materials.
- [x] Map the original brief to documentation and future acceptance evidence.

## Phase 1 — Core infrastructure

- [ ] Agree the implementation scope and lock runtime, dependencies, formats, and sources.
- [ ] Build the installable Skill, project discovery, schemas, policy engine, reports, CLI, and safety controls.
- [ ] Validate real behavior with unit, integration, and boundary tests.

Exit evidence: an independently runnable local workflow, honest incomplete/error states, and tested safety denials. Documentation alone does not satisfy this phase.

## Phase 2 — Core security modules

- [ ] Implement and validate authentication, OTP/MFA, authorization, sessions, APIs, injection, secrets, and dependency rules.
- [ ] Add safe, unsafe, insufficient-evidence, and not-applicable cases.
- [ ] Demonstrate that unused middleware and frontend-only controls cannot produce false passes.

Exit evidence: rule-by-rule coverage and observed limitations, not a target rule count.

## Phase 3 — Tool integrations

- [ ] Integrate Semgrep, Gitleaks, OSV-Scanner, and Trivy as appropriate.
- [ ] Evaluate a strictly bounded OWASP ZAP adapter.
- [ ] Verify versions, permissions, licenses, output parsing, errors, and missing-tool behavior.

Exit evidence: real tool executions and recorded environments, alongside parser fixtures.

## Phase 4 — Advanced analysis

- [ ] Validate call chains, security logic, tenancy, concurrency, distributed state, and dynamic testing.
- [ ] Add remaining coverage areas and conditional AI application rules.
- [ ] Implement evidence reconciliation, regression, and optional SEO/GEO recommendations.

Exit evidence: isolated scenario results and explicit support boundaries for each capability.

## Phase 5 — Release readiness

- [ ] Validate GitHub Actions, SARIF, baselines, and expiring exemptions.
- [ ] Test supported operating systems and agent clients.
- [ ] Complete self-audit, dependency/source licensing, packaging, provenance, and release review.
- [ ] Publish an approved release to an explicitly selected destination.

Use Semantic Versioning for future software releases. No tag, GitHub Release, or Python package is created by this documentation milestone.

Acceptance details: [Testing and acceptance](docs/testing-and-acceptance.md).
