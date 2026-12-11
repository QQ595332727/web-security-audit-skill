"""Rule orchestration, conservative gates, coverage and regression."""

from __future__ import annotations

import time
import uuid
from collections import Counter
from datetime import datetime, timezone

from .adapters import scan_adapter
from .common import (
    AuditError,
    SCOPE,
    STATUSES,
    TOOL_RULES,
    VERSION,
    digest,
    effective_status,
    policy,
    redact,
    resource,
    rules,
    select_rules,
    utc_now,
    validate_report,
)
from .detectors import builtins
from .discovery import discover
from .safety import deny_dynamic


def gate(report, now=None):
    """Recompute from findings, not a stored gate or coverage percentage."""
    reasons = []
    blocked = [
        item
        for item in report["findings"]
        if effective_status(item, now) == "FAIL" and item["severity"] in report["policy"]["block_severities"]
    ]
    unknown = [
        item
        for item in report["findings"]
        if effective_status(item, now) in ("POTENTIAL", "UNVERIFIED", "ERROR", "EXEMPTED")
    ]
    has_errors = any(item["status"] == "ERROR" for item in report["findings"]) or any(
        tool["state"] == "ERROR" for tool in report["tools"]
    )
    if has_errors:
        reasons.append("Execution errors prevent a complete pass.")
    if blocked:
        reasons.append("Confirmed findings meet the blocking severity policy.")
    if unknown:
        reasons.append("Selected checks have potential, unverified, errored or exempted results.")
    if not report["profile"]["complete"]:
        reasons.append("The bounded snapshot omitted or could not read some entries.")
    applicable = [item for item in report["findings"] if effective_status(item, now) != "NOT_APPLICABLE"]
    if not applicable:
        reasons.append("No applicable checks were established; this is not a security pass.")
    return {
        "status": "FAIL" if blocked else "INCOMPLETE" if reasons else "PASS",
        "reasons": reasons,
        "has_tool_errors": has_errors,
    }


def coverage(report, now=None):
    grouped = {}
    for item in report["findings"]:
        grouped.setdefault(item["rule_id"], []).append(item)
    priority = ("ERROR", "FAIL", "POTENTIAL", "UNVERIFIED", "EXEMPTED", "PASS", "NOT_APPLICABLE")
    states = {}
    for rule_id, items in grouped.items():
        present = {effective_status(item, now) for item in items}
        states[rule_id] = next(state for state in priority if state in present)
    counts = Counter(states.values())
    applicable = sum(state != "NOT_APPLICABLE" for state in states.values())
    completed = sum(
        states[rule_id] != "NOT_APPLICABLE" and all(item["execution"] == "COMPLETED" for item in items)
        for rule_id, items in grouped.items()
    )
    verified = counts["PASS"] + counts["FAIL"]
    return {
        "rules_total": len(rules()),
        "selected": len(grouped),
        "applicable": applicable,
        "counts": {status: counts[status] for status in STATUSES},
        "execution_coverage": completed / applicable if applicable else None,
        "evidence_coverage": verified / applicable if applicable else None,
        "pass_rate": counts["PASS"] / verified if verified else None,
    }


def exit_code(report):
    decision = gate(report)
    if decision["has_tool_errors"]:
        return 4
    return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}[decision["status"]]


def apply_exemptions(report, now=None):
    now = now or datetime.now(timezone.utc)
    by_id = {item["id"]: item for item in report["findings"]}
    for exemption in report["policy"]["exemptions"]:
        item = by_id.get(exemption["finding_id"])
        expiry = datetime.fromisoformat(exemption["expires_at"].replace("Z", "+00:00"))
        if item and expiry > now and item["status"] in ("FAIL", "POTENTIAL", "UNVERIFIED"):
            item["original_status"] = item["status"]
            item["status"] = "EXEMPTED"
            item["exemption"] = exemption
    # Transparent risk records, never a gate bypass in 0.1.


def compare(current, previous):
    validate_report(previous)
    if (
        previous["selected_rules"] != current["selected_rules"]
        or previous["selected_tools"] != current["selected_tools"]
    ):
        raise AuditError("BASELINE_SCOPE", "Baseline and current selected rule/tool scopes must match.")
    active = {"FAIL", "POTENTIAL", "UNVERIFIED", "ERROR", "EXEMPTED"}
    before = {item["id"] for item in previous["findings"] if effective_status(item) in active}
    after = {item["id"] for item in current["findings"] if effective_status(item) in active}
    return {
        "baseline_run_id": previous["run_id"],
        "new": sorted(after - before),
        "persistent": sorted(after & before),
        "not_reproduced": sorted(before - after),
        "notice": "Not reproduced means absent from this modeled scan, not proven fixed or safe. Historical findings never suppress the current gate.",
    }


def audit(
    path,
    *,
    policy_value=None,
    level=None,
    modules=None,
    tools=None,
    tool_paths=None,
    allow_external_tools=False,
    offline=False,
    dynamic=False,
    target=None,
    baseline=None,
):
    deny_dynamic(target, dynamic)
    selected, modules, tools = select_rules(modules, tools)
    if tools and (not allow_external_tools or offline):
        raise AuditError(
            "TOOL_PERMISSION", "External tools require --allow-external-tools and cannot run with --offline."
        )
    selected_policy = policy(policy_value, level)
    limits = selected_policy["limits"]
    if limits["max_findings"] < len(selected):
        raise AuditError("INVALID_POLICY", "Finding budget must allow at least one result per selected rule.")
    snapshot = discover(path, limits, time.monotonic() + limits["max_seconds"])
    observations = builtins(snapshot, selected, limits["max_findings"])
    tool_records = []
    for name in tools:
        rule = next(rule for rule in selected if rule["id"] == TOOL_RULES[name])
        found, record = scan_adapter(name, rule, snapshot, limits, (tool_paths or {}).get(name))
        observations.extend(found)
        tool_records.append(record)
    if len(observations) > limits["max_findings"]:
        raise AuditError("FINDING_LIMIT", "Combined observations exceed the configured report budget.")
    observations.sort(key=lambda item: (item["rule_id"], item["id"]))
    report = {
        "schema_version": "1.0",
        "tool_version": VERSION,
        "run_id": uuid.uuid4().hex,
        "created_at": utc_now(),
        "scope": SCOPE,
        "selected_modules": modules,
        "selected_tools": tools,
        "selected_rules": sorted(rule["id"] for rule in selected),
        "catalog_digest": digest(resource("rules.json")),
        "profile": snapshot.profile,
        "policy": selected_policy,
        "findings": observations,
        "tools": tool_records,
        "limitations": [
            "Local bounded UTF-8 static snapshot only; excluded directories, binary/non-UTF-8 files and Git history are not assessed.",
            "Syntactic detections are leads. No interprocedural data flow, exploitability, production or concurrent runtime behavior is attested.",
            "OTP, authorization, session and API controls need Agent/human review and separately authorized runtime evidence.",
            "No active network testing or automatic remediation, installation, commit, push or deployment is performed.",
            "External scanners run only when explicitly enabled, on a temporary snapshot with clean environment and trusted configuration.",
            "External-tool flags are not an OS network sandbox; provide independent network isolation when needed.",
            "Reports contain source locations and hashes, not source snippets or raw tool output. Pattern redaction is an additional safeguard, not universal PII detection.",
            "Imported reports are untrusted assertions: schema/consistency checks do not authenticate their author or evidence.",
            "PASS concerns only selected narrow checks under the stated policy and never certifies a website.",
        ],
        "gate": {"status": "INCOMPLETE", "reasons": [], "has_tool_errors": False},
        "coverage": {
            "rules_total": len(rules()),
            "selected": len(selected),
            "applicable": 0,
            "counts": {status: 0 for status in STATUSES},
            "execution_coverage": None,
            "evidence_coverage": None,
            "pass_rate": None,
        },
        "regression": None,
    }
    if time.monotonic() >= snapshot.deadline:
        report["profile"]["complete"] = False
        report["profile"]["skipped"].append({"path": "", "reason": "TIME_LIMIT"})
    apply_exemptions(report)
    report = redact(report)
    report["gate"], report["coverage"] = gate(report), coverage(report)
    if baseline:
        report["regression"] = compare(report, baseline)
    validate_report(report)
    return report
