"""Narrow syntactic detectors; observations are not exploitability assertions."""

from __future__ import annotations

import ast
import re
import time

from .common import AuditError, digest, finding_id, parse_json
from .discovery import Snapshot, parse_python

TOKEN_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b"),
    re.compile(r"\bAKIA[A-Z0-9]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)
PY_IDS = ("PY-SHELL-001", "PY-EVAL-001", "PY-TLS-001", "PY-DEBUG-001")


def result(rule, status, message, snapshot, source=None, line=None, *, execution="COMPLETED", tool=None):
    locations = [{"path": source.display, "line": line}] if source is not None and line is not None else []
    ev = []
    if source is not None or status in ("PASS", "FAIL", "NOT_APPLICABLE"):
        ev = [
            {
                "id": "E-"
                + digest((rule["id"] + str(locations) + snapshot.profile["snapshot_digest"]).encode())[:20],
                "kind": "tool" if tool else "static" if locations else "inventory",
                "path": source.display if source else None,
                "line": line,
                "source_sha256": source.sha256 if source else snapshot.profile["snapshot_digest"],
            }
        ]
    return {
        "id": finding_id(rule["id"], locations, tool),
        "rule_id": rule["id"],
        "rule_version": rule["version"],
        "title": rule["title"],
        "module": rule["module"],
        "status": status,
        "severity": rule["severity"],
        "confidence": "medium" if status == "POTENTIAL" else "high" if status in ("PASS", "FAIL") else "low",
        "execution": execution,
        "message": message,
        "missing_evidence": list(rule["required_evidence"])
        if status in ("POTENTIAL", "UNVERIFIED", "ERROR")
        else [],
        "remediation": rule["remediation"],
        "locations": locations,
        "evidence": ev,
        "tool": tool,
        "original_status": None,
        "exemption": None,
    }


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _name(node.value)
        return prefix + "." + node.attr if prefix else node.attr
    return ""


def _is_literal(node):
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_is_literal(item) for item in node.elts)
    return False


def builtins(snapshot: Snapshot, selected: list[dict], max_findings: int):
    selected_by_id = {rule["id"]: rule for rule in selected if rule["mode"] != "adapter"}
    observations = {rule_id: [] for rule_id in PY_IDS if rule_id in selected_by_id}
    parse_failures = False
    py_files = [source for source in snapshot.files if source.relative.lower().endswith(".py")]
    exhausted = False
    count = 0
    otp_candidate = None
    if observations or "AUTH-OTP-001" in selected_by_id:
        for source in py_files:
            if time.monotonic() >= snapshot.deadline:
                exhausted = True
                break
            try:
                tree = parse_python(source)
            except AuditError:
                parse_failures = True
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and otp_candidate is None:
                    # A named verification function is a review lead, not proof that
                    # server-side limiting is absent or that the function is used.
                    if re.fullmatch(r"(?:verify|check|validate)_(?:otp|totp|code)", node.name):
                        otp_candidate = (source, node.lineno)
                if not isinstance(node, ast.Call):
                    continue
                name = _name(node.func)
                ids = set()
                if any(
                    k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                    for k in node.keywords
                ):
                    ids.add("PY-SHELL-001")
                if name in ("eval", "exec", "builtins.eval", "builtins.exec"):
                    ids.add("PY-EVAL-001")
                if name.endswith("._create_unverified_context") or any(
                    (k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False)
                    or (k.arg in ("verify_mode", "cert_reqs") and _name(k.value).endswith("CERT_NONE"))
                    for k in node.keywords
                ):
                    ids.add("PY-TLS-001")
                if any(
                    k.arg == "debug" and isinstance(k.value, ast.Constant) and k.value.value is True
                    for k in node.keywords
                ):
                    ids.add("PY-DEBUG-001")
                for rule_id in sorted(ids & observations.keys()):
                    if count >= max_findings:
                        exhausted = True
                        break
                    observations[rule_id].append((source, node.lineno))
                    count += 1
                if exhausted:
                    break
            if exhausted:
                break

    output = []
    for rule in selected_by_id.values():
        rid = rule["id"]
        if rule["mode"] == "manual":
            if rid == "AUTH-OTP-001" and otp_candidate:
                source, line = otp_candidate
                output.append(
                    result(
                        rule,
                        "POTENTIAL",
                        "Named OTP verification entry found; trace actual limiting, wrappers, state and alternate paths.",
                        snapshot,
                        source,
                        line,
                    )
                )
            elif snapshot.profile["kind"] == "documentation" and snapshot.profile["complete"]:
                output.append(
                    result(
                        rule,
                        "NOT_APPLICABLE",
                        "The complete selected snapshot contains documents and no recognized application source or manifest.",
                        snapshot,
                    )
                )
            else:
                output.append(
                    result(
                        rule,
                        "UNVERIFIED",
                        "Requires Agent or human call-chain review and authorized runtime evidence; this CLI does not attest it.",
                        snapshot,
                        execution="NOT_STARTED",
                    )
                )
        elif rid in PY_IDS:
            unique = {}
            for source, line in observations.get(rid, []):
                unique[(source.relative, line)] = (source, line)
            for source, line in unique.values():
                output.append(
                    result(
                        rule,
                        "POTENTIAL",
                        "Syntactic Python call-site observation; reachability, data flow and actual impact are not confirmed.",
                        snapshot,
                        source,
                        line,
                    )
                )
            if parse_failures or exhausted:
                output.append(
                    result(
                        rule,
                        "ERROR",
                        "Python parsing, analysis time, or finding budget prevented complete analysis.",
                        snapshot,
                        execution="ERROR",
                    )
                )
            elif not unique:
                state = (
                    "NOT_APPLICABLE"
                    if not py_files and snapshot.profile["complete"]
                    else "PASS"
                    if snapshot.profile["complete"]
                    else "UNVERIFIED"
                )
                output.append(
                    result(
                        rule,
                        state,
                        "No matching call sites in the bounded supported Python snapshot; this is not a security guarantee.",
                        snapshot,
                        execution="COMPLETED",
                    )
                )
        elif rid == "SEC-SECRETS-001":
            hits = {}
            for source in snapshot.files:
                if time.monotonic() >= snapshot.deadline:
                    exhausted = True
                    break
                for pattern in TOKEN_PATTERNS:
                    for match in pattern.finditer(source.text):
                        line = source.text.count("\n", 0, match.start()) + 1
                        hits[(source.relative, line)] = (source, line)
                        if len(hits) >= max_findings:
                            exhausted = True
                            break
                    if exhausted:
                        break
                if exhausted:
                    break
            for source, line in hits.values():
                output.append(
                    result(
                        rule,
                        "POTENTIAL",
                        "Recognized credential-shaped material; value omitted. Authenticity and exposure require private review.",
                        snapshot,
                        source,
                        line,
                    )
                )
            if exhausted:
                output.append(
                    result(
                        rule,
                        "ERROR",
                        "Time or finding budget prevented complete secret-pattern analysis.",
                        snapshot,
                        execution="ERROR",
                    )
                )
            elif not hits:
                state = "PASS" if snapshot.profile["complete"] else "UNVERIFIED"
                output.append(
                    result(
                        rule,
                        state,
                        "No recognized credential-shaped patterns in the bounded UTF-8 snapshot; binary files and Git history are not assessed.",
                        snapshot,
                    )
                )
        elif rid == "DEP-LOCK-001":
            by_path = {source.relative: source for source in snapshot.files}
            manifest = by_path.get("package.json")
            if manifest is None:
                state = "NOT_APPLICABLE" if snapshot.profile["complete"] else "UNVERIFIED"
                output.append(
                    result(
                        rule,
                        state,
                        "No root Node manifest was read; incomplete inventories cannot establish absence.",
                        snapshot,
                    )
                )
                continue
            try:
                data = parse_json(manifest.text.encode())
                if not isinstance(data, dict) or any(
                    not isinstance(data.get(k, {}), dict) for k in ("dependencies", "devDependencies")
                ):
                    raise ValueError
                has_deps = bool(data.get("dependencies") or data.get("devDependencies"))
                locked = any(
                    name in by_path
                    for name in (
                        "package-lock.json",
                        "npm-shrinkwrap.json",
                        "yarn.lock",
                        "pnpm-lock.yaml",
                        "bun.lock",
                        "bun.lockb",
                    )
                )
                state = (
                    "NOT_APPLICABLE"
                    if not has_deps
                    else "PASS"
                    if locked
                    else "FAIL"
                    if snapshot.profile["complete"]
                    else "UNVERIFIED"
                )
                output.append(
                    result(
                        rule,
                        state,
                        "Root manifest dependency/lockfile presence check only; no version, CVE, integrity or install verification.",
                        snapshot,
                        manifest,
                        1,
                    )
                )
            except (AuditError, ValueError, TypeError):
                output.append(
                    result(
                        rule,
                        "ERROR",
                        "Root Node manifest is not supported valid JSON.",
                        snapshot,
                        execution="ERROR",
                    )
                )
    # Bound emitted observations without silently losing selected-rule results.
    if len(output) > max_findings:
        raise AuditError("FINDING_LIMIT", "Findings exceeded the configured report limit.")
    return output
