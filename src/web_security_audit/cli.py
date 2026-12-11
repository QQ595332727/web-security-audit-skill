"""Stable noninteractive CLI. Errors never echo source text or tool output."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import uuid
from pathlib import Path

from .common import AuditError, VERSION, otp_probability, parse_json, policy, redact, rules, validate_report
from .discovery import discover
from .engine import audit, coverage, exit_code, gate
from .reporting import write_reports
from .runner import clean_environment, executable, run_bounded, version_from_output
from .safety import deny_dynamic, local_path, read_local


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise AuditError("ARGUMENT_ERROR", "Invalid command or arguments; use --help.")


def build_parser():
    parser = Parser(
        prog="web-security-audit", description="Bounded local static checks; no active network testing."
    )
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("rules", help="List implemented checks and review workflows.")
    doctor = sub.add_parser("doctor", help="Check environment and optional scanners.")
    doctor.add_argument("--path", default=".")
    doctor.add_argument("--probe", action="store_true")
    doctor.add_argument("--tool-path", action="append", default=[])
    discovery = sub.add_parser("discover", help="Read a bounded project inventory.")
    discovery.add_argument("--path", default=".")
    discovery.add_argument("--policy")
    discovery.add_argument("--json", action="store_true")
    for name in ("audit", "verify"):
        item = sub.add_parser(
            name, help="Run local checks." if name == "audit" else "Rerun a baseline's selected scope."
        )
        item.add_argument("--path", default=".")
        item.add_argument("--policy")
        item.add_argument("--level", choices=["L1", "L2", "L3"])
        item.add_argument("--module", action="append")
        item.add_argument("--tool", action="append", choices=["gitleaks", "semgrep"])
        item.add_argument("--tool-path", action="append", default=[])
        item.add_argument("--allow-external-tools", action="store_true")
        item.add_argument("--offline", action="store_true")
        item.add_argument("--output")
        item.add_argument("--baseline", required=name == "verify")
        item.add_argument("--finding", help="Baseline focus ID; the full selected scope is still rerun.")
        item.add_argument("--dynamic", action="store_true", help="Unsupported: always refused.")
        item.add_argument("--target", help="Unsupported: always refused.")
        item.add_argument("--dry-run", action="store_true")
        item.add_argument("--json", action="store_true")
    for name in ("gate", "report"):
        item = sub.add_parser(name)
        item.add_argument("--input", required=True)
        item.add_argument("--output", required=name == "report")
        item.add_argument("--json", action="store_true")
    risk = sub.add_parser("otp-risk", help="Independent-guessing probability model, not a risk guarantee.")
    risk.add_argument("--space", type=int, required=True)
    risk.add_argument("--accepted", type=int, default=1)
    risk.add_argument("--attempts", type=int, required=True)
    return parser


def emit(value):
    print(json.dumps(redact(value), ensure_ascii=False, allow_nan=False))


def load_json(path):
    return parse_json(read_local(path))


def tool_paths(values):
    result = {}
    for value in values:
        name, separator, path = value.partition("=")
        if separator != "=" or name not in ("gitleaks", "semgrep") or not path or name in result:
            raise AuditError("INVALID_TOOL_PATH", "Use unique supported name=absolute-path overrides.")
        result[name] = str(local_path(path))
    return result


def doctor(args):
    target = local_path(args.path)
    overrides = tool_paths(args.tool_path)
    records = []
    with tempfile.TemporaryDirectory(prefix="wsa-doctor-") as temp:
        home = Path(temp).resolve()
        env = clean_environment(home, target)
        for name in ("gitleaks", "semgrep"):
            found = executable(name, target, overrides.get(name))
            record = {"name": name, "installed": bool(found), "version": None, "probe": "NOT_REQUESTED"}
            if found and args.probe:
                observed = run_bounded(
                    [found, "version" if name == "gitleaks" else "--version"],
                    cwd=home,
                    env=env,
                    timeout=5,
                    output_limit=16_384,
                )
                record["version"] = version_from_output(observed.stdout)
                record["probe"] = (
                    "ERROR"
                    if observed.error or observed.returncode != 0 or not record["version"]
                    else "COMPLETED"
                )
            records.append(record)
    emit(
        {
            "tool_version": VERSION,
            "python": ".".join(map(str, sys.version_info[:3])),
            "active_network_testing": False,
            "optional_tools": records,
        }
    )
    return 4 if any(record["probe"] == "ERROR" for record in records) else 0


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        if args.command == "rules":
            emit(rules())
            return 0
        if args.command == "doctor":
            return doctor(args)
        if args.command == "otp-risk":
            emit(
                {
                    "probability": otp_probability(args.space, args.accepted, args.attempts),
                    "assumptions": "Uniform independent guesses, fixed accepted-code count and known attempt budget; not an operational risk guarantee.",
                }
            )
            return 0
        if args.command == "discover":
            selected_policy = policy(load_json(args.policy) if args.policy else None)
            snapshot = discover(args.path, selected_policy["limits"])
            emit(snapshot.profile)
            return 0 if snapshot.profile["complete"] else 2
        if args.command in ("gate", "report"):
            report = validate_report(load_json(args.input))
            report["gate"], report["coverage"] = gate(report), coverage(report)
            if args.command == "report":
                write_reports(report, args.output)
            emit({"run_id": report["run_id"], "gate": report["gate"], "coverage": report["coverage"]})
            return exit_code(report)
        deny_dynamic(args.target, args.dynamic)
        previous = validate_report(load_json(args.baseline)) if args.baseline else None
        if args.finding and (
            not previous or args.finding not in {item["id"] for item in previous["findings"]}
        ):
            raise AuditError("INVALID_FINDING", "Focus ID must exist in a supplied baseline.")
        modules = args.module or (previous["selected_modules"] if args.command == "verify" else None)
        tools = args.tool or (previous["selected_tools"] if args.command == "verify" else None)
        selected_policy = (
            load_json(args.policy)
            if args.policy
            else previous["policy"]
            if args.command == "verify"
            else None
        )
        overrides = tool_paths(args.tool_path)
        if set(overrides) - set(tools or []):
            raise AuditError(
                "INVALID_TOOL_PATH", "Every executable override must correspond to a selected tool."
            )
        if args.dry_run:
            from .common import select_rules

            selected, modules, tools = select_rules(modules, tools)
            policy(selected_policy, args.level)
            if tools and (not args.allow_external_tools or args.offline):
                raise AuditError("TOOL_PERMISSION", "External scanners need explicit execution permission.")
            emit(
                {
                    "plan_only": True,
                    "modules": modules,
                    "tools": tools,
                    "rules": [item["id"] for item in selected],
                    "source_modified": False,
                    "dynamic_testing": False,
                    "tool_execution": bool(tools),
                }
            )
            return 0
        report = audit(
            args.path,
            policy_value=selected_policy,
            level=args.level,
            modules=modules,
            tools=tools,
            tool_paths=overrides,
            allow_external_tools=args.allow_external_tools,
            offline=args.offline,
            baseline=previous,
        )
        output = args.output or str(local_path(args.path).parent / ("wsa-report-" + uuid.uuid4().hex))
        write_reports(report, output, local_path(args.path))
        emit(
            {
                "run_id": report["run_id"],
                "report_directory": str(local_path(output)),
                "gate": report["gate"],
                "coverage": report["coverage"],
            }
        )
        return exit_code(report)
    except AuditError as error:
        emit({"error": {"code": error.code, "message": error.message}})
        return 3
    except (OSError, ValueError, TypeError, RecursionError):
        emit(
            {
                "error": {
                    "code": "UNEXPECTED_INPUT",
                    "message": "Input or output could not be processed safely; no success is asserted.",
                }
            }
        )
        return 3
    except KeyboardInterrupt:
        emit({"error": {"code": "INTERRUPTED", "message": "Audit interrupted; no success is asserted."}})
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
