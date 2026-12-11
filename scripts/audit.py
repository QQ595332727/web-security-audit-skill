"""Run the trusted Skill's CLI, never code from the audited repository."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
try:
    from web_security_audit.cli import main
except ModuleNotFoundError:
    print(
        '{"error":{"code":"DEPENDENCY_MISSING","message":"Install this Skill package into the selected Python environment first."}}'
    )
    raise SystemExit(3)

raise SystemExit(main())
