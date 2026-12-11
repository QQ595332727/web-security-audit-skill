# Security policy

## Current status

Version 0.1.0 is an early alpha source implementation. No production-security guarantee, published support window, response-time commitment, bounty program or safe-harbor agreement is provided.

The CLI performs bounded local static checks. It refuses active network targets, does not automatically repair source or install tools, and does not authorize testing external systems. External scanners are trusted executables, not a complete OS/network sandbox; see [limitations](docs/limitations.md).

## Reporting a sensitive issue

Do not post working exploits, credentials, private project information or sensitive evidence in a public issue or pull request.

If GitHub displays a private **Report a vulnerability** option for this repository, use it. Its availability is not asserted by this policy. Otherwise, open a public issue containing only a request for a private contact channel, without vulnerability details, and wait for the maintainer to provide one.

Once a private channel is agreed, share the affected revision, a minimal sanitized reproduction, impact and safety constraints. Use synthetic data, not live third-party systems or real credentials.

A report is not permission to expand testing or publish sensitive material. Security review should include the tool's command/path/process/output boundaries and dependency provenance, with evidence tied to an actual revision and environment.
