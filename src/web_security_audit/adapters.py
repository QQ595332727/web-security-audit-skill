"""Explicit static adapters; never run a target's tools, hooks or configuration."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path

from .common import AuditError, parse_json, resource
from .detectors import result
from .runner import clean_environment, executable, run_bounded, version_from_output

# Inputs that could change a scanner's behavior are never copied.
TOOL_CONFIGS = {
    ".gitignore",
    ".gitleaksignore",
    ".gitleaks.toml",
    ".semgrepignore",
    ".semgrep.yml",
    ".semgrep.yaml",
    ".gitmodules",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
}
SEMGREP_IDS = {"wsa-python-eval", "wsa-python-shell"}


def _lookup_path(raw, snapshot_dir: Path, source_map):
    if not isinstance(raw, str) or len(raw) > 4096:
        raise AuditError("TOOL_PARSE", "Scanner location is invalid.")
    candidate = Path(raw)
    if candidate.is_absolute():
        try:
            relative = candidate.relative_to(snapshot_dir).as_posix()
        except ValueError:
            raise AuditError("TOOL_PATH", "Scanner returned a path outside its source snapshot.") from None
    else:
        relative = candidate.as_posix()
        while relative.startswith("./"):
            relative = relative[2:]
    if relative not in source_map:
        raise AuditError("TOOL_PATH", "Scanner location does not match the captured source inventory.")
    return source_map[relative]


def parse_output(name, raw: bytes, returncode: int, snapshot_dir: Path, source_map: dict):
    """Return only known source locations; discard messages, secrets and snippets."""
    data = parse_json(raw, 4_194_304)
    locations = set()
    errors = False
    if name == "gitleaks":
        if not isinstance(data, list) or (returncode == 10) != bool(data):
            raise AuditError("TOOL_PARSE", "Gitleaks output and exit status disagree.")
        entries = data
    elif name == "semgrep":
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("results"), list)
            or not isinstance(data.get("errors"), list)
        ):
            raise AuditError("TOOL_PARSE", "Semgrep output is missing required result/error fields.")
        entries = data["results"]
        errors = bool(data["errors"])
        scanned = data.get("paths", {}).get("scanned") if isinstance(data.get("paths"), dict) else None
        if not isinstance(scanned, list):
            raise AuditError("TOOL_PARSE", "Semgrep output is missing its scanned-file inventory.")
        scanned_names = {_lookup_path(path, snapshot_dir, source_map).relative for path in scanned}
        expected = {path for path in source_map if path.lower().endswith(".py")}
        if scanned_names != expected:
            errors = True
    else:
        raise AuditError("UNKNOWN_TOOL", "Unsupported tool output.")
    if len(entries) > 10_000:
        raise AuditError("TOOL_PARSE", "Scanner result count exceeds the parser budget.")
    for item in entries:
        if not isinstance(item, dict):
            raise AuditError("TOOL_PARSE", "Scanner result is not an object.")
        if name == "gitleaks":
            source = _lookup_path(item.get("File"), snapshot_dir, source_map)
            line = item.get("StartLine")
        else:
            if item.get("check_id") not in SEMGREP_IDS:
                raise AuditError("TOOL_PARSE", "Semgrep returned a rule outside the trusted bundled set.")
            source = _lookup_path(item.get("path"), snapshot_dir, source_map)
            line = item.get("start", {}).get("line") if isinstance(item.get("start"), dict) else None
        if type(line) is not int or not 1 <= line <= source.text.count("\n") + 1:
            raise AuditError("TOOL_PARSE", "Scanner returned an invalid source line.")
        locations.add((source.relative, line))
    return sorted(locations), errors


def scan_adapter(name, rule, snapshot, limits, override=None):
    record = {
        "name": name,
        "state": "MISSING",
        "version": None,
        "error": None,
        "returncode": None,
        "files_submitted": 0,
        "excluded_inputs": [],
    }
    tool_path = executable(name, snapshot.root, override)
    if not tool_path:
        return [
            result(
                rule,
                "UNVERIFIED",
                "Selected scanner is not installed; no scan was performed.",
                snapshot,
                execution="NOT_STARTED",
                tool=name,
            )
        ], record
    source_map = {
        source.relative: source for source in snapshot.files if Path(source.relative).name not in TOOL_CONFIGS
    }
    record["excluded_inputs"] = [
        source.display for source in snapshot.files if Path(source.relative).name in TOOL_CONFIGS
    ]
    with tempfile.TemporaryDirectory(prefix="wsa-tool-") as temp:
        home = Path(temp).resolve()
        source_dir = home / "source"
        source_dir.mkdir(mode=0o700)
        env = clean_environment(home, snapshot.root)
        try:
            for relative, source in source_map.items():
                if time.monotonic() >= snapshot.deadline:
                    raise AuditError("TIMEOUT", "Snapshot preparation exhausted the audit budget.")
                destination = source_dir.joinpath(*relative.split("/"))
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(source.text, encoding="utf-8", newline="\n")
            record["files_submitted"] = len(source_map)
            remaining = min(limits["tool_timeout"], snapshot.deadline - time.monotonic())
            if remaining <= 0:
                raise AuditError("TIMEOUT", "Audit time budget exhausted.")
            version_args = ["version"] if name == "gitleaks" else ["--version"]
            probe = run_bounded(
                [tool_path, *version_args], cwd=home, env=env, timeout=min(5, remaining), output_limit=16_384
            )
            version = version_from_output(probe.stdout)
            if probe.error or probe.returncode != 0 or not version:
                raise AuditError("TOOL_VERSION", "Scanner version could not be verified.")
            record["version"] = version
            major_minor = tuple(int(part) for part in version.split(".")[:2])
            if name == "gitleaks" and not (major_minor[0] == 8 and major_minor >= (8, 19)):
                raise AuditError("TOOL_VERSION", "This adapter supports Gitleaks 8.19+ in major version 8.")
            if name == "semgrep" and major_minor[0] not in (1, 2):
                raise AuditError("TOOL_VERSION", "This adapter supports Semgrep major versions 1 and 2.")
            trusted_config = home / ("gitleaks.toml" if name == "gitleaks" else "semgrep.yaml")
            trusted_config.write_bytes(resource(trusted_config.name))
            if name == "gitleaks":
                argv = [
                    tool_path,
                    "dir",
                    "--config",
                    str(trusted_config),
                    "--no-banner",
                    "--redact=100",
                    "--report-format=json",
                    "--report-path=-",
                    "--exit-code=10",
                    "--ignore-gitleaks-allow",
                    "--max-archive-depth=0",
                    "--max-decode-depth=0",
                    str(source_dir),
                ]
            else:
                argv = [
                    tool_path,
                    "scan",
                    "--config",
                    str(trusted_config),
                    "--json",
                    "--quiet",
                    "--metrics=off",
                    "--disable-version-check",
                    "--disable-nosem",
                    "--no-git-ignore",
                    "--no-rewrite-rule-ids",
                    "--oss-only",
                    "--jobs=1",
                    "--max-memory=512",
                    "--timeout=5",
                    "--timeout-threshold=1",
                    "--max-target-bytes=" + str(limits["max_file_bytes"]),
                    str(source_dir),
                ]
            remaining = min(limits["tool_timeout"], snapshot.deadline - time.monotonic())
            if remaining <= 0:
                raise AuditError("TIMEOUT", "Audit time budget exhausted.")
            proc = run_bounded(
                argv, cwd=home, env=env, timeout=remaining, output_limit=limits["tool_output_bytes"]
            )
            record["returncode"] = proc.returncode
            if proc.error:
                raise AuditError(proc.error, "Scanner execution did not complete within safe limits.")
            if proc.returncode not in ((0, 10) if name == "gitleaks" else (0, 1)):
                raise AuditError("TOOL_EXIT", "Scanner returned an unsupported error status.")
            locations, has_errors = parse_output(name, proc.stdout, proc.returncode, source_dir, source_map)
            observations = [
                result(
                    rule,
                    "POTENTIAL",
                    "External scanner observation; raw messages, snippets and credential values were discarded.",
                    snapshot,
                    source_map[path],
                    line,
                    tool=name,
                )
                for path, line in locations
            ]
            if len(observations) >= limits["max_findings"]:
                raise AuditError("FINDING_LIMIT", "Scanner finding budget exceeded.")
            record["state"] = "ERROR" if has_errors else "COMPLETED"
            if has_errors:
                record["error"] = "TOOL_COVERAGE_OR_PARSE"
                observations.append(
                    result(
                        rule,
                        "ERROR",
                        "Scanner reported parse errors or did not cover the expected Python inventory.",
                        snapshot,
                        execution="ERROR",
                        tool=name,
                    )
                )
            elif not observations:
                status = "PASS" if snapshot.profile["complete"] else "UNVERIFIED"
                observations.append(
                    result(
                        rule,
                        status,
                        "Scanner reported no observations in the captured snapshot; this is not a security guarantee.",
                        snapshot,
                        tool=name,
                    )
                )
            return observations, record
        except AuditError as error:
            record.update({"state": "ERROR", "error": error.code})
            return [
                result(
                    rule,
                    "ERROR",
                    "Scanner execution or parsing failed; raw output was not persisted.",
                    snapshot,
                    execution="ERROR",
                    tool=name,
                )
            ], record
        except OSError:
            record.update({"state": "ERROR", "error": "TOOL_SNAPSHOT"})
            return [
                result(
                    rule,
                    "ERROR",
                    "Temporary scanner snapshot could not be prepared safely.",
                    snapshot,
                    execution="ERROR",
                    tool=name,
                )
            ], record
