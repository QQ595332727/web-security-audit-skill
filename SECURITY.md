# Security policy

## Current status

This repository contains planning documents, not a released security auditing application. No software versions are currently supported, and this documentation does not authorize testing any external system.

## Reporting a sensitive issue

Do not post working exploits, credentials, private project information, or sensitive evidence in a public issue or pull request.

If GitHub displays a private **Report a vulnerability** option for this repository, use that channel. Its availability has not been verified as part of this documentation milestone. Otherwise, open a public issue containing only a request for a private contact channel, without vulnerability details, and wait for the maintainer to provide one.

Once a private channel is agreed, share a minimal description, affected revision, sanitized reproduction, impact, and any relevant safety limits. Use synthetic data and avoid testing live third-party or production systems.

There is no published response-time commitment, bounty program, or safe-harbor agreement. A report is not permission to expand testing or publish sensitive material.

## Future implementation requirements

Before a release, verify the disclosure channel and support policy, audit the tool's command/path/network boundaries and evidence handling, and document remaining risks. See the [safety model](docs/safety-model.md) and [test plan](docs/testing-and-acceptance.md).
