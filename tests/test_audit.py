"""Isolated behavioral and security-boundary tests; no network targets."""

from __future__ import annotations

import copy
import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from web_security_audit.cli import main
from web_security_audit.common import (
    AuditError,
    effective_status,
    otp_probability,
    parse_json,
    policy,
    redact_text,
    rules,
    validate,
    validate_report,
)
from web_security_audit.engine import audit, coverage, exit_code, gate
from web_security_audit.reporting import render, write_reports
from web_security_audit.runner import clean_environment, executable
from web_security_audit.safety import SafeRoot, deny_dynamic, local_path, write_new_directory


class ProjectCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wsa-test-")
        self.home = Path(self.temp.name).resolve()
        self.project = self.home / "project"
        self.project.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def write(self, name, text):
        target = self.project / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        return target

    def scan(self, modules=None, **kwargs):
        return audit(self.project, modules=modules, **kwargs)

    def command(self, *args):
        output = io.StringIO()
        with redirect_stdout(output):
            code = main(list(args))
        return code, json.loads(output.getvalue())


class DiscoveryTests(ProjectCase):
    def test_readme_keywords_do_not_establish_implemented_capabilities(self):
        self.write("README.md", "Planning authentication login workflow API MFA Redis rateLimit.\n")
        report = self.scan()
        self.assertEqual(report["profile"]["kind"], "documentation")
        self.assertEqual(report["profile"]["frameworks"], [])
        manual = [r for r in report["findings"] if r["rule_id"].startswith(("AUTH", "SESSION", "API"))]
        self.assertTrue(all(r["status"] == "NOT_APPLICABLE" for r in manual))

    def test_empty_directory_does_not_prove_absent_application(self):
        self.assertEqual(self.scan()["profile"]["kind"], "unknown")
        self.assertEqual(self.scan()["gate"]["status"], "INCOMPLETE")

    def test_html_is_not_misclassified_as_documentation(self):
        self.write("index.html", "<script>/* frontend login UI */</script>")
        report = self.scan(["otp"])
        self.assertEqual(report["profile"]["kind"], "source")
        self.assertEqual(report["findings"][0]["status"], "UNVERIFIED")

    def test_comments_and_string_literals_are_not_python_imports_or_calls(self):
        self.write("app.py", '# import flask\ntext = "eval(user); import django"\n')
        report = self.scan(["injection"])
        self.assertFalse(report["profile"]["frameworks"])
        self.assertTrue(all(r["status"] == "PASS" for r in report["findings"]))

    def test_python_import_is_candidate_framework_not_proven_control(self):
        self.write("app.py", "from fastapi import FastAPI\n")
        report = self.scan(["authorization"])
        self.assertEqual(report["profile"]["frameworks"], ["fastapi"])
        self.assertEqual(report["findings"][0]["status"], "UNVERIFIED")

    def test_multiple_languages_and_manifest_dependencies(self):
        self.write("server.go", "package main\n")
        self.write("web/app.ts", "export const value = 1;\n")
        self.write("package.json", '{"dependencies":{"express":"1"}}')
        profile = self.scan(["secrets"])["profile"]
        self.assertEqual(set(profile["languages"]), {"Go", "TypeScript"})
        self.assertIn("express", profile["frameworks"])

    def test_binary_omission_makes_inventory_incomplete(self):
        (self.project / "image.bin").write_bytes(b"\0private")
        report = self.scan(["secrets"])
        self.assertFalse(report["profile"]["complete"])
        self.assertEqual(report["gate"]["status"], "INCOMPLETE")
        self.assertEqual(report["findings"][0]["status"], "UNVERIFIED")

    def test_non_utf8_omission_is_explicit(self):
        (self.project / "legacy.py").write_bytes(b"\xff\xfelegacy")
        self.assertEqual(self.scan(["injection"])["profile"]["skipped"][0]["reason"], "NON_UTF8_EXCLUDED")

    def test_byte_and_entry_limits_cannot_be_reported_as_complete(self):
        self.write("large.py", "x" * 1000)
        p = policy()
        p["limits"]["max_file_bytes"] = 64
        report = self.scan(["secrets"], policy_value=p)
        self.assertFalse(report["profile"]["complete"])
        p = policy()
        p["limits"]["max_entries"] = 1
        self.write("second.py", "x=1")
        self.assertFalse(self.scan(["secrets"], policy_value=p)["profile"]["complete"])

    def test_depth_limit_is_reported(self):
        self.write("a/b/c/app.py", "value=1")
        p = policy()
        p["limits"]["max_depth"] = 1
        self.assertFalse(self.scan(["secrets"], policy_value=p)["profile"]["complete"])

    def test_exclusions_are_explicit_and_never_executed(self):
        self.write("node_modules/postinstall.js", "throw Error('must not execute')")
        self.write("README.md", "documents")
        report = self.scan(["secrets"])
        self.assertEqual(report["profile"]["files_scanned"], 1)
        self.assertIn("node_modules", report["profile"]["exclusions"])


class DetectorTests(ProjectCase):
    def test_python_call_sites_are_potential_not_confirmed_exploits(self):
        self.write(
            "app.py",
            "import subprocess, requests\nsubprocess.run(command, shell=True)\neval(user)\nrequests.get(url, verify=False)\napp.run(debug=True)\n",
        )
        report = self.scan(["injection", "cryptography", "infrastructure"])
        self.assertEqual(
            {r["rule_id"] for r in report["findings"]},
            {"PY-SHELL-001", "PY-EVAL-001", "PY-TLS-001", "PY-DEBUG-001"},
        )
        self.assertTrue(all(r["status"] == "POTENTIAL" and r["evidence"] for r in report["findings"]))
        self.assertEqual(report["gate"]["status"], "INCOMPLETE")

    def test_safe_call_has_narrow_pass(self):
        self.write("app.py", "import subprocess\nsubprocess.run(['echo', 'fixed'], shell=False)\n")
        report = self.scan(["injection"])
        self.assertEqual(report["gate"]["status"], "PASS")
        self.assertIn("not a complete Web", report["scope"])

    def test_otp_function_is_review_lead_even_if_limiter_name_present(self):
        self.write("app.py", "def verify_otp(code):\n    rateLimit()\n    return code == stored\n")
        item = self.scan(["otp"])["findings"][0]
        self.assertEqual(item["status"], "POTENTIAL")
        self.assertIn("control_call_chain", item["missing_evidence"])
        self.assertEqual(item["locations"][0]["line"], 1)

    def test_rate_limit_word_does_not_pass_otp(self):
        self.write("app.py", "# rateLimit Redis throttle middleware\nvalue=1\n")
        self.assertEqual(self.scan(["otp"])["findings"][0]["status"], "UNVERIFIED")

    def test_python_parse_errors_return_error_not_success(self):
        self.write("app.py", "def broken(:\n")
        report = self.scan(["injection"])
        self.assertTrue(all(item["status"] == "ERROR" for item in report["findings"]))
        self.assertEqual(exit_code(report), 4)

    def test_ast_node_budget_is_enforced(self):
        self.write("app.py", "data = [" + ",".join("1" for _ in range(21000)) + "]")
        self.assertEqual(exit_code(self.scan(["injection"])), 4)

    def test_credentials_are_located_without_persisting_value(self):
        token = "ghp_" + "A1b2C3d4" * 5
        self.write("settings.py", "api_key = " + repr(token))
        report = self.scan(["secrets"])
        self.assertEqual(report["findings"][0]["status"], "POTENTIAL")
        for text in render(report).values():
            self.assertNotIn(token, text)
        self.assertEqual(report["findings"][0]["locations"][0]["path"], "settings.py")

    def test_repeated_token_patterns_on_one_line_are_deduplicated(self):
        self.write(
            "settings.py",
            "value=" + repr("ghp_" + "Abcd1234" * 5) + "; another=" + repr("sk-" + "Abcd1234" * 5),
        )
        self.assertEqual(len(self.scan(["secrets"])["findings"]), 1)

    def test_root_lock_presence_does_not_claim_cve_or_integrity_assessment(self):
        self.write("package.json", '{"dependencies":{"some-lib":"1.0.0"}}')
        self.assertEqual(self.scan(["supply-chain"])["findings"][0]["status"], "FAIL")
        self.write("package-lock.json", "{}")
        report = self.scan(["supply-chain"])
        self.assertEqual(report["findings"][0]["status"], "PASS")
        self.assertIn("no version, CVE", report["findings"][0]["message"])

    def test_malformed_node_manifest_is_error(self):
        self.write("package.json", '{"dependencies":false}')
        self.assertEqual(exit_code(self.scan(["supply-chain"])), 4)

    def test_manual_controls_never_auto_pass_on_source_project(self):
        self.write("app.py", "value=1")
        report = self.scan(["otp", "authorization", "session", "api"])
        self.assertEqual({r["status"] for r in report["findings"]}, {"UNVERIFIED"})
        self.assertIsNone(report["coverage"]["pass_rate"])


class SafetyTests(ProjectCase):
    def test_implicit_cwd_tool_lookup_is_rejected(self):
        fake_cwd = self.home / "untrusted-cwd"
        trusted_bin = self.home / "trusted-bin"
        fake_cwd.mkdir()
        trusted_bin.mkdir()
        name = "gitleaks.exe" if os.name == "nt" else "gitleaks"
        (fake_cwd / name).write_text("untrusted")
        expected = trusted_bin / name
        expected.write_text("trusted-placeholder")
        expected.chmod(0o700)
        old_cwd = Path.cwd()
        try:
            os.chdir(fake_cwd)
            with patch.dict(os.environ, {"PATH": "." + os.pathsep + str(trusted_bin)}):
                self.assertEqual(executable("gitleaks", self.project), str(expected.resolve()))
        finally:
            os.chdir(old_cwd)

    def test_safe_root_reads_regular_files(self):
        self.write("a/value.txt", "known")
        with SafeRoot(self.project) as root:
            self.assertEqual(root.read("a/value.txt", 100), b"known")

    def test_traversal_absolute_paths_and_alternate_streams_are_rejected(self):
        self.write("value.txt", "known")
        with SafeRoot(self.project) as root:
            for bad in ("../outside", "/etc/passwd", "a\\outside", "value.txt:stream", "a/../value.txt"):
                with self.subTest(bad=bad), self.assertRaises(AuditError):
                    root.read(bad, 100)

    def test_hardlinks_are_rejected(self):
        original = self.home / "outside.txt"
        original.write_text("outside-private")
        try:
            os.link(original, self.project / "linked.txt")
        except OSError:
            self.skipTest("Hardlinks unavailable on this filesystem.")
        with SafeRoot(self.project) as root, self.assertRaises(AuditError):
            root.read("linked.txt", 100)

    def test_symlink_file_cannot_escape_source(self):
        outside = self.home / "outside.txt"
        outside.write_text("not-an-audit-input")
        try:
            os.symlink(outside, self.project / "linked.txt")
        except OSError:
            self.skipTest("Creating symlinks is not permitted.")
        report = self.scan(["secrets"])
        self.assertFalse(report["profile"]["complete"])
        self.assertEqual(report["profile"]["files_scanned"], 0)

    def test_symlink_root_is_rejected(self):
        link = self.home / "root-link"
        try:
            os.symlink(self.project, link, target_is_directory=True)
        except OSError:
            self.skipTest("Creating symlinks is not permitted.")
        with self.assertRaises(AuditError):
            audit(link)

    @unittest.skipUnless(os.name == "nt", "Windows junction boundary")
    def test_windows_junction_cannot_escape_source(self):
        outside = self.home / "outside"
        outside.mkdir()
        (outside / "private.txt").write_text("outside")
        junction = self.project / "linked-dir"
        made = subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(outside)],
            capture_output=True,
            timeout=5,
            shell=False,
        )
        if made.returncode:
            self.skipTest("Junction creation unavailable.")
        report = self.scan(["secrets"])
        self.assertFalse(report["profile"]["complete"])
        self.assertEqual(report["profile"]["files_scanned"], 0)

    @unittest.skipIf(os.name == "nt", "POSIX special file")
    def test_fifo_is_rejected_without_blocking(self):
        os.mkfifo(self.project / "pipe")
        with SafeRoot(self.project) as root, self.assertRaises(AuditError):
            root.read("pipe", 100)

    def test_source_file_limit(self):
        self.write("large", "x" * 200)
        with SafeRoot(self.project) as root, self.assertRaises(AuditError):
            root.read("large", 64)

    def test_output_never_overwrites_existing_directory(self):
        output = self.home / "existing"
        output.mkdir()
        original = output / "audit-report.json"
        original.write_text("keep")
        with self.assertRaises(AuditError):
            write_new_directory(output, {"audit-report.json": "replace"})
        self.assertEqual(original.read_text(), "keep")

    def test_output_inside_audited_source_is_rejected(self):
        with self.assertRaises(AuditError):
            write_new_directory(self.project / "new", {"result.txt": "content"}, self.project)
        self.assertFalse((self.project / "new").exists())

    def test_output_symlink_parent_is_rejected(self):
        link = self.home / "parent-link"
        try:
            os.symlink(self.home, link, target_is_directory=True)
        except OSError:
            self.skipTest("Creating symlinks is not permitted.")
        with self.assertRaises(AuditError):
            write_new_directory(link / "new-output", {"result.txt": "x"})

    def test_network_paths_and_dynamic_tests_are_rejected(self):
        for bad in ("https://example.invalid", "//remote/share", "\\\\remote\\share"):
            with self.assertRaises(AuditError):
                local_path(bad)
        for kwargs in ({"target": "https://example.invalid"}, {"dynamic": True}):
            with self.assertRaises(AuditError):
                deny_dynamic(**kwargs)

    def test_project_executable_is_not_trusted(self):
        binary = self.write("gitleaks.exe", "not executable")
        with self.assertRaises(AuditError):
            executable("gitleaks", self.project, str(binary))

    def test_clean_environment_drops_tokens_and_python_injection(self):
        with patch.dict(
            os.environ,
            {"GITHUB_TOKEN": "private", "PYTHONPATH": "/untrusted", "SEMGREP_APP_TOKEN": "private"},
        ):
            env = clean_environment(self.home, self.project)
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("PYTHONPATH", env)
        self.assertNotIn("SEMGREP_APP_TOKEN", env)


class ContractAndGateTests(ProjectCase):
    def test_manual_absence_cannot_be_forged_for_source_profile(self):
        self.write("app.py", "value=1")
        report = self.scan(["authorization"])
        report["findings"][0]["status"] = "NOT_APPLICABLE"
        with self.assertRaises(AuditError):
            validate_report(report)

    def test_tool_execution_error_cannot_leave_gate_pass(self):
        report = self.example()
        report["findings"] = [item for item in report["findings"] if item["status"] == "PASS"]
        report["tools"] = [{"state": "ERROR"}]
        self.assertEqual(gate(report)["status"], "INCOMPLETE")

    def example(self):
        self.write("app.py", "eval(value)")
        return self.scan(["injection"])

    def test_duplicate_keys_nan_and_bad_unicode_are_rejected(self):
        for bad in (b'{"a":1,"a":2}', b'{"v":NaN}', b"\xff"):
            with self.assertRaises(AuditError):
                parse_json(bad)

    def test_unknown_policy_fields_and_unsafe_gate_downgrade(self):
        p = policy()
        p["command"] = "execute something"
        with self.assertRaises(AuditError):
            policy(p)
        p = policy()
        p["block_severities"] = ["LOW", "INFO"]
        with self.assertRaises(AuditError):
            policy(p)

    def test_schema_rejects_boolean_numeric_limit(self):
        p = policy()
        p["limits"]["max_files"] = True
        with self.assertRaises(AuditError):
            policy(p)

    def test_catalog_has_valid_unique_rules(self):
        catalog = rules()
        self.assertEqual(len(catalog), 12)
        self.assertEqual(len({r["id"] for r in catalog}), 12)
        for rule in catalog:
            validate(rule, "rule")

    def test_gate_recomputes_despite_stored_fake_pass(self):
        report = self.example()
        report["gate"]["status"] = "PASS"
        report["coverage"]["pass_rate"] = 1.0
        self.assertEqual(gate(report)["status"], "INCOMPLETE")

    def test_high_confirmed_finding_blocks_policy(self):
        report = self.example()
        next(item for item in report["findings"] if item["status"] == "POTENTIAL")["status"] = "FAIL"
        validate_report(report)
        self.assertEqual(gate(report)["status"], "FAIL")
        self.assertEqual(exit_code(report), 1)

    def test_missing_rule_result_and_duplicate_ids_are_rejected(self):
        report = self.example()
        report["findings"].pop()
        with self.assertRaises(AuditError):
            validate_report(report)
        report = self.example()
        report["findings"].append(copy.deepcopy(report["findings"][0]))
        with self.assertRaises(AuditError):
            validate_report(report)

    def test_severity_changes_and_empty_confirmation_evidence_are_rejected(self):
        report = self.example()
        report["findings"][0]["severity"] = "INFO"
        with self.assertRaises(AuditError):
            validate_report(report)
        report = self.example()
        item = next(item for item in report["findings"] if item["status"] == "POTENTIAL")
        item["evidence"] = []
        with self.assertRaises(AuditError):
            validate_report(report)

    def test_forged_manual_pass_is_rejected(self):
        self.write("app.py", "value=1")
        report = self.scan(["authorization"])
        item = report["findings"][0]
        item["status"] = "PASS"
        item["evidence"] = [
            {
                "id": "E-test",
                "kind": "inventory",
                "path": None,
                "line": None,
                "source_sha256": report["profile"]["snapshot_digest"],
            }
        ]
        with self.assertRaises(AuditError):
            validate_report(report)

    def test_expiring_exemption_is_not_a_pass(self):
        report = self.example()
        item = next(item for item in report["findings"] if item["status"] == "POTENTIAL")
        p = policy()
        expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
        p["exemptions"] = [
            {
                "finding_id": item["id"],
                "reason": "synthetic test",
                "approved_by": "test-operator",
                "expires_at": expiry.isoformat(),
                "compensating_controls": "isolated synthetic source",
            }
        ]
        current = self.scan(["injection"], policy_value=p)
        exempt = next(item for item in current["findings"] if item["status"] == "EXEMPTED")
        self.assertEqual(gate(current)["status"], "INCOMPLETE")
        self.assertEqual(effective_status(exempt, expiry + timedelta(seconds=1)), "POTENTIAL")
        self.assertEqual(coverage(current)["counts"]["EXEMPTED"], 1)

    def test_baseline_does_not_hide_persistent_risks(self):
        before = self.example()
        after = self.scan(["injection"], baseline=before)
        self.assertTrue(after["regression"]["persistent"])
        self.assertEqual(after["gate"]["status"], "INCOMPLETE")

    def test_removed_static_pattern_is_not_proof_of_fixed_runtime(self):
        before = self.example()
        self.write("app.py", "value=1")
        after = self.scan(["injection"], baseline=before)
        self.assertTrue(after["regression"]["not_reproduced"])
        self.assertIn("not proven fixed", after["regression"]["notice"])

    def test_incompatible_baseline_scope_is_rejected(self):
        before = self.example()
        with self.assertRaises(AuditError):
            self.scan(["secrets"], baseline=before)

    def test_risk_model_edges_and_numerical_stability(self):
        self.assertEqual(otp_probability(10, 10, 0), 0)
        self.assertEqual(otp_probability(10, 10, 1), 1)
        self.assertAlmostEqual(otp_probability(1_000_000, 1, 100), 0.00009999505, places=10)
        self.assertGreater(otp_probability(10**18, 1, 1), 0)
        for args in ((0, 1, 1), (10, 11, 1), (10, 1, -1), (True, 1, 1)):
            with self.assertRaises(AuditError):
                otp_probability(*args)


class ReportingAndCliTests(ProjectCase):
    def test_json_markdown_html_sarif_and_evidence_are_generated(self):
        self.write("app.py", "eval(value)")
        report = self.scan(["injection"])
        output = self.home / "report"
        write_reports(report, output, self.project)
        self.assertEqual(len(list(output.iterdir())), 8)
        validate_report(parse_json((output / "audit-report.json").read_bytes()))
        sarif = json.loads((output / "audit-report.sarif").read_text())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["properties"]["auditStatus"], "POTENTIAL")

    def test_html_filename_is_inert_and_sarif_uri_is_encoded(self):
        name = "<img src=x onerror=alert(1)>.py" if os.name != "nt" else "report&file.py"
        self.write(name, "eval(value)")
        rendered = render(self.scan(["injection"]))
        self.assertNotIn("<img src=x", rendered["audit-report.html"])
        self.assertIn("default-src", rendered["audit-report.html"])
        self.assertNotIn("<script", rendered["audit-report.html"])
        sarif = json.loads(rendered["audit-report.sarif"])
        uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertNotIn("&", uri)

    def test_redaction_of_credentials_jwt_bearer_email_and_phone(self):
        token = "ghp_" + "aBcD1234" * 5
        jwt = "eyJabcdefghi.abcdefghijk.abcdefghijk"
        values = (
            token
            + " "
            + jwt
            + " Bearer other-private-value person@example.invalid +8613812345678 password=unknown-private"
        )
        redacted = redact_text(values)
        for forbidden in (
            token,
            jwt,
            "other-private-value",
            "person@example.invalid",
            "+8613812345678",
            "unknown-private",
        ):
            self.assertNotIn(forbidden, redacted)

    def test_dates_remain_usable_in_paths(self):
        self.assertIn("2026-12-11", redact_text("work/2026-12-11/report"))

    def test_cli_plan_does_not_write_or_run_tools(self):
        self.write("app.py", "value=1")
        before = sorted(path.name for path in self.home.iterdir())
        code, data = self.command("audit", "--path", str(self.project), "--dry-run")
        self.assertEqual(code, 0)
        self.assertTrue(data["plan_only"])
        self.assertEqual(before, sorted(path.name for path in self.home.iterdir()))

    def test_cli_dynamic_and_tool_permissions_are_denied(self):
        code, data = self.command("audit", "--path", str(self.project), "--dynamic")
        self.assertEqual(code, 3)
        self.assertEqual(data["error"]["code"], "DYNAMIC_UNSUPPORTED")
        code, data = self.command("audit", "--path", str(self.project), "--tool", "gitleaks")
        self.assertEqual(code, 3)
        self.assertEqual(data["error"]["code"], "TOOL_PERMISSION")

    def test_cli_incomplete_exit_and_recomputed_gate(self):
        self.write("app.py", "value=1")
        output = self.home / "reports"
        code, data = self.command("audit", "--path", str(self.project), "--output", str(output), "--offline")
        self.assertEqual(code, 2)
        code, gate_result = self.command("gate", "--input", str(output / "audit-report.json"))
        self.assertEqual(code, 2)
        self.assertEqual(gate_result["gate"]["status"], "INCOMPLETE")

    def test_cli_argument_errors_do_not_echo_sensitive_values(self):
        token = "ghp_" + "Abcd1234" * 5
        code, data = self.command("audit", "--tool", token)
        self.assertEqual(code, 3)
        self.assertNotIn(token, json.dumps(data))


if __name__ == "__main__":
    unittest.main()
