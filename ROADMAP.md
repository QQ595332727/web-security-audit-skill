# Roadmap

Current code: **0.1.0 early alpha**. See [implemented scope](docs/implementation-status.md); the full Web security architecture is not complete.

## Delivered in 0.1.0

- [x] Installable Python CLI and repository-form Agent Skill.
- [x] Bounded discovery, six narrow built-in checks, strict JSON contracts and conservative gates.
- [x] Four structured application-control review workflows without invented runtime conclusions.
- [x] Explicit Gitleaks/Semgrep adapters, temporary snapshots, clean environments and bounded processes.
- [x] Eight report artifacts, transparent exemptions and baseline comparison.
- [x] Isolated behavioral/security tests, pinned CI actions/development dependencies and local wheel/sdist build support.

A checked item denotes this limited implementation, not all goals from the original design.

## Phase 2 — Deeper core modules

- [ ] Improve language-aware call-chain and data-flow analysis.
- [ ] Add a reviewed evidence-ingestion protocol without confusing operator assertions with verified runtime evidence.
- [ ] Validate OTP/MFA, authorization and session controls in isolated runtime scenarios.
- [ ] Expand useful rules with safe/unsafe/insufficient/not-applicable cases, not placeholder counts.

## Phase 3 — More tools and dependency evidence

- [ ] Add OSV-Scanner and Trivy adapters with database freshness, precise version matching and explicit network policy.
- [ ] Validate broader Semgrep/Gitleaks version compatibility.
- [ ] Evaluate bounded ZAP only after enforceable network and authorization controls exist.

## Phase 4 — Advanced analysis

- [ ] Validate tenancy, distributed state, concurrency and fault handling.
- [ ] Add conditional AI application checks and other areas in the [17-domain design](docs/coverage-matrix.md).
- [ ] Add optional SEO/GEO measurement with separate policy and privacy boundaries.

## Phase 5 — Release maturity

- [ ] Complete client behavior acceptance, source/tool license review and independent security assessment.
- [ ] Add report authenticity/provenance and broader platform evidence.
- [ ] Establish supported-version/disclosure maintenance policies.
- [ ] Publish an approved software release to an explicitly chosen destination.

No GitHub Release, tag or PyPI publication is implied by a source commit. Use Semantic Versioning for future releases; no delivery dates or production readiness are promised.
