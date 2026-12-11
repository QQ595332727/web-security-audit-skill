"""Check this Skill's selected runtime and optional tool availability."""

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

raise SystemExit(main(["doctor", *sys.argv[1:]]))
