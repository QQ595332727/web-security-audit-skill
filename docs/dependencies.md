# Dependencies and third-party boundaries

Checked from the isolated local environment on 2026-12-11. Exact tested versions are pinned in [requirements-dev.lock](../requirements-dev.lock). This is a metadata inventory, not a legal opinion or a CVE clearance.

| Package | Tested version | License expression observed in distribution metadata |
|---|---|---|
| jsonschema | 4.26.0 | MIT |
| attrs | 26.1.0 | MIT |
| jsonschema-specifications | 2025.9.1 | MIT |
| referencing | 0.37.0 | MIT |
| rpds-py | 2026.9.1 | MIT |
| setuptools | 84.2.1 | MIT |
| build | 1.6.1 | MIT |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause |
| pyproject-hooks | 1.3.3 | MIT |
| colorama | 0.4.6 | Not specified in the inspected metadata; review its distribution license before redistribution |
| Ruff | 0.17.7 | MIT |
| PyYAML | 6.0.4 | MIT (legacy metadata field) |

The Python runtime package directly requires jsonschema; attrs, jsonschema-specifications, referencing and rpds-py are its tested dependency set. Other entries support development, validation or building and are not runtime requirements of this project.

No dependency source is vendored. The wheel contains project code/data and project license notices; normal Python installation installs dependencies separately. Redistribution of a full environment/container must retain each package's own notices.

Optional Gitleaks and Semgrep binaries are not included. Gitleaks 8.30.1 was tested from an official, checksum-verified distribution; its upstream repository advertises MIT. Semgrep 1.189.0 is pinned in a separate CI environment; upstream package metadata advertises LGPL-2.1. Those terms do not grant rights to commercial services or external registry rule packs. This project ships its own small Semgrep configuration, not registry rules.

Semgrep's separate environment resolves its own transitive dependencies. It is not covered by the project's complete development constraint set. A production tool distribution would need its own provenance, license and dependency review.

No known-vulnerability database scan or complete third-party redistribution audit is asserted by this inventory. See [the source catalog](standards-and-sources.md) and [NOTICE](../NOTICE).
