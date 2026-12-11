# Reviewed documentation-only onboarding baseline

Checked: 2026-12-11. Engineering Standards: 0.3.0, commit 698b625ec90bef676645932528c6139df1221229.

Scope: a GitHub MCP snapshot of main at 6637c91a0976d53ee3ad2e7e21c768bc61fe475a, followed by this documentation milestone. The snapshot is not a local Git checkout; there is no local branch or dirty-state claim. No application, database or production environment was audited.

The initial automated classifier read future authentication, authorization and async-job wording in README files as implemented capabilities. Manual review supersedes those candidate classifications: this milestone contains no executable application, routes, database, runtime dependencies, deployment or active workflows. No confirmed application vulnerabilities are asserted.

Always-applicable requirements remain applicable and manual-review; missing evidence is not verified compliance. Runtime capability rules are not applicable to this documentation-only scope based on the file inventory and explicit project status, not merely a failed keyword search. This says nothing about a future audited Web application. No policy overrides or risk exemptions have been approved.

| Rule | Level | Reviewed applicability | Compliance |
|---|---|---|---|
| INPUT-EMAIL-001 | MUST | not_applicable | not-applicable |
| INPUT-EMAIL-GMAIL-001 | DEFAULT | not_applicable | not-applicable |
| AUTH-PASSWORD-001 | MUST | not_applicable | not-applicable |
| AUTH-SESSION-001 | MUST | not_applicable | not-applicable |
| AUTH-OTP-001 | MUST | not_applicable | not-applicable |
| AUTH-VERIFY-001 | MUST | not_applicable | not-applicable |
| AUTHZ-SERVER-001 | MUST | not_applicable | not-applicable |
| RATE-LIMIT-001 | MUST | not_applicable | not-applicable |
| SEC-SECRET-001 | MUST | applicable | manual-review |
| SEC-UPLOAD-001 | MUST | not_applicable | not-applicable |
| DB-MIGRATION-001 | MUST | not_applicable | not-applicable |
| DB-RLS-001 | MUST | not_applicable | not-applicable |
| API-IDEMPOTENCY-001 | MUST | not_applicable | not-applicable |
| API-ASYNC-001 | MUST | not_applicable | not-applicable |
| ERR-PROBLEM-001 | DEFAULT | not_applicable | not-applicable |
| LOG-REDACT-001 | MUST | applicable | manual-review |
| TEST-BOUNDARY-001 | MUST | applicable | manual-review |
| DEPLOY-EVIDENCE-001 | MUST | not_applicable | not-applicable |
| CF-STATIC-001 | SHOULD | not_applicable | not-applicable |

## Validation and remaining work

The documentation milestone checks local links, source/status consistency, Unicode content, file types, whitespace and obvious credential patterns before publication. These checks are not a complete security audit or Git-history secret scan. Runtime boundary tests, log-redaction tests and release evidence are absent because no executable tool is delivered. Reassess all applicability when implementation begins.

Detailed reviewed reasons are retained in compliance-baseline.json and project-profile.json. The engineering lock is a maintainer-workflow record, not ASVS compliance or a public-source licensing lock.
