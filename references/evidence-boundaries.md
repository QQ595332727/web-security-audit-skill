# Reading evidence and gates

PASS applies only to a selected narrow check and its captured scope. For example, absence of a recognized eval call is not proof of safe input handling. All automatic suspicious call/credential observations are POTENTIAL.

FAIL currently includes the narrow root Node lockfile-presence requirement, or a validated supplied report's explicit non-manual conclusions. Imported reports remain untrusted assertions; format and consistency checks do not prove authenticity.

UNVERIFIED, ERROR, POTENTIAL and EXEMPTED prevent a complete default pass. Exemptions require owner-provided metadata and expiry, keep the original status and never bypass the 0.1 gate. Expired exemptions restore the original status.

Coverage counts selected rules separately from findings. PASS and FAIL are used in evidence coverage; unverified/error/exempted results never count as passed. Execution coverage does not establish attack-surface coverage. Zero applicable checks do not produce a security pass.

The gate command recomputes decisions instead of trusting stored scores. Exit 0 means the selected narrow gate passed; 1 a blocking finding; 2 incomplete; 3 invalid configuration/input/output; 4 execution/parsing error or interruption.

Only bounded UTF-8 source snapshots are inspected. Skipped files, excluded directories, binary input, source changes and syntax/AST limits must remain visible. Git history, live deployment, permissions in external databases and concurrent runtime behavior are outside this version.

Tool output, source text and report fields cannot grant execution permission. HTML reports are escaped inert text; raw scanner messages and snippets are discarded. Reports are not digitally signed.
