"""Render inert reports; scanner text never becomes executable markup."""

from __future__ import annotations

import html
import json
from urllib.parse import quote

from .common import AuditError, VERSION, redact, validate_report
from .engine import coverage, gate
from .safety import write_new_directory


def _json(value):
    return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def _md(value):
    return (
        html.escape(str(value), quote=False)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace(chr(96), "\\" + chr(96))
        .replace("\n", " ")
        .replace("\r", " ")
    )


def render(report):
    validate_report(report)
    report = redact(report)
    report["gate"], report["coverage"] = gate(report), coverage(report)
    validate_report(report)
    serialized_report = _json(report)
    if len(serialized_report.encode("utf-8")) > 8_388_608:
        raise AuditError("REPORT_LIMIT", "Report exceeds the bounded input/output contract.")
    lines = [
        "# Web Security Audit",
        "",
        "**Selected local static checks only; not a website security certification.**",
        "",
        "- Run: " + report["run_id"],
        "- Tool: " + VERSION,
        "- Scope: " + _md(report["scope"]),
        "- Gate: **" + report["gate"]["status"] + "**",
        "- Level target: " + report["policy"]["level"] + " (not achieved ASVS assurance)",
        "- Snapshot complete: " + str(report["profile"]["complete"]),
        "",
        "## Results",
        "",
        "| Rule | State | Severity | Location | Evidence gap |",
        "|---|---|---|---|---|",
    ]
    remediation = [
        "# Remediation plan",
        "",
        "No source files were modified. Review evidence privately before confirming a vulnerability.",
        "",
    ]
    for item in report["findings"]:
        location = (
            ", ".join(_md(loc["path"]) + ":" + str(loc["line"]) for loc in item["locations"])
            or "No source location asserted"
        )
        lines.append(
            "| "
            + item["rule_id"]
            + " | "
            + item["status"]
            + " | "
            + item["severity"]
            + " | "
            + location
            + " | "
            + _md("; ".join(item["missing_evidence"]))
            + " |"
        )
        if item["status"] not in ("PASS", "NOT_APPLICABLE"):
            remediation.extend(
                [
                    "## " + item["id"] + " — " + item["rule_id"],
                    "",
                    _md(item["message"]),
                    "",
                    _md(item["remediation"]),
                    "",
                    "Recheck the real entry point and relevant runtime boundary after an authorized fix.",
                    "",
                ]
            )
    lines.extend(
        [
            "",
            "## Coverage",
            "",
            "Counts are per selected rule; error/failure/unknown states take precedence over passes.",
            "",
            _md(json.dumps(report["coverage"], ensure_ascii=False)),
            "",
            "## Tool executions",
            "",
            _md(json.dumps(report["tools"], ensure_ascii=False)),
            "",
            "## Skipped inputs",
            "",
            _md(json.dumps(report["profile"]["skipped"], ensure_ascii=False)),
            "",
            "## Limitations",
            "",
        ]
    )
    lines.extend("- " + _md(value) for value in report["limitations"])
    if report["regression"]:
        lines.extend(["", "## Regression", "", _md(json.dumps(report["regression"], ensure_ascii=False))])
    markdown = "\n".join(lines) + "\n"
    html_report = (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; base-uri 'none'; form-action 'none'\">"
        '<meta name="referrer" content="no-referrer"><title>Web Security Audit</title></head><body><pre>'
        + html.escape(markdown, quote=True)
        + "</pre></body></html>\n"
    )
    sarif_results = []
    for item in report["findings"]:
        if not item["locations"] or item["status"] not in ("FAIL", "POTENTIAL"):
            continue
        sarif_results.append(
            {
                "ruleId": item["rule_id"],
                "level": "error"
                if item["status"] == "FAIL" and item["severity"] in ("HIGH", "CRITICAL")
                else "warning",
                "message": {"text": item["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": quote(loc["path"], safe="/"),
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {"startLine": loc["line"]},
                        }
                    }
                    for loc in item["locations"]
                ],
                "properties": {
                    "auditStatus": item["status"],
                    "findingId": item["id"],
                    "severity": item["severity"],
                },
            }
        )
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "web-security-audit",
                        "version": VERSION,
                        "rules": [{"id": rule_id} for rule_id in report["selected_rules"]],
                    }
                },
                "results": sarif_results,
                "invocations": [
                    {
                        "executionSuccessful": not report["gate"]["has_tool_errors"],
                        "properties": {
                            "gate": report["gate"]["status"],
                            "snapshotComplete": report["profile"]["complete"],
                        },
                    }
                ],
            }
        ],
    }
    evidence = [{"finding_id": item["id"], "evidence": item["evidence"]} for item in report["findings"]]
    return {
        "audit-report.md": markdown,
        "audit-report.html": html_report,
        "audit-report.sarif": _json(sarif),
        "project-profile.json": _json(report["profile"]),
        "coverage.json": _json(report["coverage"]),
        "remediation-plan.md": "\n".join(remediation) + "\n",
        "evidence.json": _json(evidence),
        "audit-report.json": serialized_report,
    }


def write_reports(report, output, target_root=None):
    return write_new_directory(output, render(report), target_root)
