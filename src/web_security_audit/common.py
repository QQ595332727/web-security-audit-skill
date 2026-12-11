"""Trusted contracts, bounded JSON parsing and report consistency checks."""

from __future__ import annotations

import hashlib
import json
import math
import re
from copy import deepcopy
from datetime import datetime, timezone
from importlib.resources import files

from jsonschema import Draft202012Validator, FormatChecker

VERSION = "0.1.0"
SCOPE = "selected local static checks; not a complete Web security assessment"
STATUSES = ("PASS", "FAIL", "POTENTIAL", "UNVERIFIED", "NOT_APPLICABLE", "ERROR", "EXEMPTED")
TOOL_RULES = {"gitleaks": "TOOL-GITLEAKS-001", "semgrep": "TOOL-SEMGREP-001"}


class AuditError(Exception):
    """Only fixed, non-sensitive diagnostic messages may be supplied."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()


def parse_json(data: bytes, limit: int = 8_388_608):
    if len(data) > limit:
        raise AuditError("INPUT_LIMIT", "JSON input exceeds the configured size limit.")

    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = item
        return value

    def no_constant(_):
        raise ValueError("non-finite JSON number")

    try:
        return json.loads(data.decode("utf-8-sig"), object_pairs_hook=pairs, parse_constant=no_constant)
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        raise AuditError("INVALID_JSON", "Input must be bounded UTF-8 JSON without duplicate keys.") from None


def resource(name: str) -> bytes:
    return files("web_security_audit").joinpath("data", name).read_bytes()


def validate(value, name: str):
    schema = parse_json(resource("schemas/" + name + ".schema.json"))
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    try:
        if next(validator.iter_errors(value), None) is not None:
            raise AuditError(
                "INVALID_" + name.upper(), "Input does not satisfy the bundled " + name + " contract."
            )
    except (RecursionError, TypeError, ValueError):
        raise AuditError("INVALID_" + name.upper(), "Input does not satisfy the bundled contract.") from None
    return value


def rules() -> list[dict]:
    result = parse_json(resource("rules.json"))
    for item in result:
        validate(item, "rule")
    if len({r["id"] for r in result}) != len(result):
        raise AuditError("INVALID_CATALOG", "Rule IDs must be unique.")
    return result


def policy(value=None, level=None) -> dict:
    result = deepcopy(parse_json(resource("default-policy.json")) if value is None else value)
    if level:
        result["level"] = level
    validate(result, "policy")
    if not {"CRITICAL", "HIGH"}.issubset(result["block_severities"]):
        raise AuditError("UNSAFE_POLICY", "Policy cannot remove the default HIGH/CRITICAL gate.")
    for exemption in result["exemptions"]:
        try:
            expiry = datetime.fromisoformat(exemption["expires_at"].replace("Z", "+00:00"))
        except ValueError:
            raise AuditError("INVALID_POLICY", "Exemption expiry is not an ISO timestamp.") from None
        if expiry.tzinfo is None:
            raise AuditError("INVALID_POLICY", "Exemption expiry must include a timezone.")
    if len({w["finding_id"] for w in result["exemptions"]}) != len(result["exemptions"]):
        raise AuditError("INVALID_POLICY", "An exemption ID must not be repeated.")
    return result


def select_rules(modules: list[str] | None = None, tools: list[str] | None = None):
    catalog = rules()
    known_modules = {r["module"] for r in catalog}
    modules = sorted(set(modules or known_modules))
    tools = sorted(set(tools or []))
    if not set(modules).issubset(known_modules) or not set(tools).issubset(TOOL_RULES):
        raise AuditError("INVALID_SELECTION", "Unknown module or tool selection.")
    selected = [
        r
        for r in catalog
        if r["module"] in modules and (r["mode"] != "adapter" or r["id"] in {TOOL_RULES[t] for t in tools})
    ]
    if not selected or any(TOOL_RULES[t] not in {r["id"] for r in selected} for t in tools):
        raise AuditError("INVALID_SELECTION", "Selected tools must belong to the selected module scope.")
    return selected, modules, tools


def finding_id(rule_id: str, locations: list[dict], tool=None) -> str:
    return "F-" + digest(canonical([rule_id, locations, tool]))[:20]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def effective_status(item: dict, now=None) -> str:
    if item["status"] != "EXEMPTED":
        return item["status"]
    now = now or datetime.now(timezone.utc)
    expiry = datetime.fromisoformat(item["exemption"]["expires_at"].replace("Z", "+00:00"))
    return "EXEMPTED" if expiry > now else item["original_status"]


def validate_report(value: dict) -> dict:
    validate(value, "report")
    policy(value["policy"])
    try:
        created = datetime.fromisoformat(value["created_at"].replace("Z", "+00:00"))
        if created.tzinfo is None:
            raise ValueError
    except ValueError:
        raise AuditError("INVALID_REPORT", "Report creation time must include an ISO timezone.") from None
    if value["catalog_digest"] != digest(resource("rules.json")):
        raise AuditError("CATALOG_MISMATCH", "Report belongs to a different rule catalog.")
    selected, modules, tools = select_rules(value["selected_modules"], value["selected_tools"])
    if modules != value["selected_modules"] or tools != value["selected_tools"]:
        raise AuditError("INVALID_REPORT", "Selection must be unique and canonical.")
    selected_by_id = {r["id"]: r for r in selected}
    if set(value["selected_rules"]) != set(selected_by_id):
        raise AuditError("INVALID_REPORT", "Report omits or adds selected rules.")
    if {t["name"] for t in value["tools"]} != set(tools) or len(value["tools"]) != len(tools):
        raise AuditError("INVALID_REPORT", "Tool execution records do not match the selected scope.")
    seen, covered = set(), set()
    exemptions = {w["finding_id"]: w for w in value["policy"]["exemptions"]}
    for item in value["findings"]:
        selected_rule = selected_by_id.get(item["rule_id"])
        if not selected_rule or any(item[k] != selected_rule[k] for k in ("title", "module", "severity")):
            raise AuditError("INVALID_REPORT", "Finding metadata differs from its rule.")
        if item["id"] != finding_id(item["rule_id"], item["locations"], item["tool"]) or item["id"] in seen:
            raise AuditError("INVALID_REPORT", "Finding IDs must match unique rule locations.")
        seen.add(item["id"])
        covered.add(item["rule_id"])
        if item["status"] in ("PASS", "FAIL", "POTENTIAL") and not item["evidence"]:
            raise AuditError("INVALID_REPORT", "A conclusion requires traceable evidence.")
        if item["status"] == "UNVERIFIED" and not item["missing_evidence"]:
            raise AuditError("INVALID_REPORT", "An unverified item must explain its evidence gap.")
        if item["status"] == "ERROR" and item["execution"] != "ERROR":
            raise AuditError("INVALID_REPORT", "Errors must remain explicit execution errors.")
        if item["status"] == "EXEMPTED":
            if item["original_status"] not in ("FAIL", "POTENTIAL", "UNVERIFIED") or item[
                "exemption"
            ] != exemptions.get(item["id"]):
                raise AuditError("INVALID_REPORT", "Exemptions must match the operator policy.")
        elif item["original_status"] is not None or item["exemption"] is not None:
            raise AuditError("INVALID_REPORT", "Non-exempted findings cannot carry hidden exemption state.")
        if (
            selected_rule["mode"] == "manual"
            and item["status"] == "NOT_APPLICABLE"
            and (value["profile"]["kind"] != "documentation" or not value["profile"]["complete"])
        ):
            raise AuditError(
                "INVALID_REPORT", "Manual controls are not automatically absent from a source project."
            )
        if value["profile"]["kind"] == "documentation" and value["profile"]["languages"]:
            raise AuditError(
                "INVALID_REPORT", "A document-only profile cannot contain recognized source languages."
            )
        if item["status"] in ("PASS", "FAIL") and item["execution"] != "COMPLETED":
            raise AuditError("INVALID_REPORT", "A completed conclusion cannot hide an execution error.")
        if selected_rule["mode"] == "manual" and item["status"] in ("PASS", "FAIL"):
            raise AuditError("INVALID_REPORT", "This version cannot attest manual or runtime conclusions.")
    if covered != set(selected_by_id):
        raise AuditError("INVALID_REPORT", "Every selected rule needs an explicit result.")
    return value


_SECRET = re.compile(
    r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16})\b"
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")
_AUTH = re.compile(r"(?i)\b(Bearer\s+)[^\s\"'<>]+")
_ASSIGN = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|cookie)\b(\s*[:=]\s*)[^\s,;<>]+"
)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE = re.compile(r"(?<![A-Za-z0-9])\+?\d[\d ()-]{8,18}\d(?![A-Za-z0-9])")


def redact_text(value: str) -> str:
    value = re.sub(r"[\x00-\x08\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "?", value)
    value = re.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
        "[REDACTED PRIVATE KEY]",
        value,
        flags=re.S,
    )
    value = _SECRET.sub("[REDACTED]", value)
    value = _JWT.sub("[REDACTED JWT]", value)
    value = _AUTH.sub(r"\1[REDACTED]", value)
    value = _ASSIGN.sub(r"\1\2[REDACTED]", value)
    value = _EMAIL.sub("[REDACTED EMAIL]", value)
    return _PHONE.sub(
        lambda m: m.group(0) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", m.group(0)) else "[REDACTED PHONE]", value
    )


def display_path(value: str) -> str:
    result = redact_text(value).replace("\n", "?").replace("\r", "?")
    if result != value or len(result) > 900:
        result = result[:850] + "~" + digest(value.encode())[:12]
    return result


def redact(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, dict):
        return {redact_text(str(key)): redact(item) for key, item in value.items()}
    return value


def otp_probability(space: int, accepted: int, attempts: int) -> float:
    if (
        type(space) is not int
        or type(accepted) is not int
        or type(attempts) is not int
        or not 1 <= accepted <= space <= 10**18
        or not 0 <= attempts <= 10**15
    ):
        raise AuditError(
            "INVALID_RISK_INPUT", "Use integer space >= accepted >= 1 and non-negative bounded attempts."
        )
    if attempts == 0:
        return 0.0
    if accepted == space:
        return 1.0
    return -math.expm1(attempts * math.log1p(-accepted / space))
