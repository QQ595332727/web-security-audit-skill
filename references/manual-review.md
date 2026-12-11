# Application control review

Read only the sections relevant to the authorized target. The CLI's manual workflows remain UNVERIFIED until separately reviewed; version 0.1 does not import or attest manual PASS/FAIL decisions.

## OTP / MFA

Trace verification, resend, reset, recovery and alternate endpoints. Follow server-side attempt accounting to its actual callers and storage. Check account/flow scope, atomic updates, shared multi-instance state, code binding, expiry, one-time consumption, retries and failure behavior.

A limiter function or Redis dependency is a lead, not proof. A missing keyword does not prove absence. Use [the OTP design](../docs/otp-security.md) for the probability assumptions and future bounded runtime cases. Do not send real verification messages or guess codes.

## Authorization

Identify actors, objects, ownership, tenant and field boundaries. Follow authorization checks at the real server/database decision point, including batch, background and administrator paths. Frontend button visibility cannot establish authorization.

## Sessions and APIs

Review issuance and validation, token algorithm/issuer/audience/expiry, refresh/revocation/logout and alternate flows. Enumerate API budgets, signatures, replay protection and resource limits in relation to actual deployment.

## Findings

Keep a separate supplementary review with actual locations, observed control behavior, missing evidence, impact, confidence and remediation. Runtime, concurrent and production claims need authorized observations from those environments. Do not modify the machine JSON report to imply that a CLI scan proved them.
