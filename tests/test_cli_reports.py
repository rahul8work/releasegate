"""Tests for report renderers (console/JSON/Markdown/SARIF) and the CLI surface."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from releasegate.engine import run_gate  # noqa: E402
from releasegate.model import STATUS_WAIVED, Waiver  # noqa: E402
from releasegate.policy import Policy, load_policy, render_default_policy  # noqa: E402
from releasegate.report import (  # noqa: E402
    render_console,
    render_json,
    render_markdown,
    render_sarif,
)

FIXTURES = ROOT / "tests" / "fixtures"
ARTIFACTS = ROOT / "examples" / "artifacts"
UPSTREAM = ROOT / "examples" / "upstream-sample"
BAD_PROJECT = FIXTURES / "bad-project"
GOOD_PROJECT = FIXTURES / "good-project"
SIGNED_AAB = ARTIFACTS / "upstream-release-signed.aab"
INSECURE_APK = FIXTURES / "insecure-debug.apk"
NOW = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
LAUNCHER = str(ROOT / "releasegate")


def run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["NO_COLOR"] = "1"
    return subprocess.run(
        [sys.executable, LAUNCHER, *args],
        cwd=str(cwd or ROOT), capture_output=True, text=True, env=env, timeout=120,
    )


class RendererTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with tempfile.TemporaryDirectory() as td:
            cls.report_pass = run_gate(Path(td), Policy(), artifacts=[str(SIGNED_AAB)], now=NOW)
            policy = Policy()
            policy.waivers = [Waiver(rule="RG-SEC-003", reason="third-party library string", owner="security@example.com",
                                     expires="2027-06-30")]
            cls.report_waived = run_gate(Path(td), policy, artifacts=[str(SIGNED_AAB)], now=NOW)
            cls.report_blocked = run_gate(Path(td), Policy(), artifacts=[str(INSECURE_APK)], now=NOW)

    def test_console_pass_and_blocked(self) -> None:
        text = render_console(self.report_pass, verbose=False, color=False)
        self.assertIn("ReleaseGate 1.0.0", text)
        self.assertIn("PASS", text)
        self.assertIn("Project concept", text)
        self.assertIn("Warnings — non-blocking (2)", text)
        self.assertIn("RG-PLAY-002", text)
        self.assertIn("Use --verbose", text)
        self.assertNotIn("\033[", text)
        verbose = render_console(self.report_pass, verbose=True, color=False)
        self.assertIn("Passed (", verbose)
        self.assertIn("Skipped (", verbose)
        self.assertIn("Fix:", verbose)
        colored = render_console(self.report_pass, verbose=False, color=True)
        self.assertIn("\033[", colored)

        blocked = render_console(self.report_blocked, color=False)
        self.assertIn("BLOCKED", blocked)
        self.assertIn("(exit 1)", blocked)
        self.assertIn("Blocking (", blocked)
        self.assertIn("Decision: BLOCKED", blocked)
        self.assertIn("RG-ART-005", blocked)

    def test_json_report_contract(self) -> None:
        data = json.loads(render_json(self.report_pass))
        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["tool"], {"name": "ReleaseGate", "version": "1.0.0"})
        self.assertEqual(data["decision"], "pass")
        self.assertEqual(data["exit_code"], 0)
        self.assertEqual(data["track"], "production")
        self.assertEqual(data["policy"]["pack_version"], "2026.12")
        self.assertEqual(len(data["findings"]), len(self.report_pass.findings))
        self.assertIn("effective", data["policy"])
        self.assertEqual(data["errors"], [])
        self.assertEqual(data["summary"]["blockers"], 0)
        finding = [f for f in data["findings"] if f["rule_id"] == "RG-ART-004"][0]
        for key in ("rule_id", "title", "category", "status", "severity", "blocking", "message",
                    "observed", "expected", "location", "remediation", "details", "artifact",
                    "artifact_sha256", "waiver"):
            self.assertIn(key, finding)

    def test_markdown_report(self) -> None:
        md = render_markdown(self.report_pass)
        self.assertTrue(md.startswith("# ReleaseGate report — PASS"))
        self.assertIn("## Project concept", md)
        self.assertIn("## Summary", md)
        self.assertIn("## Warnings (non-blocking) (2)", md)
        self.assertIn("| `RG-PLAY-002` |", md)
        self.assertIn("| `RG-SEC-003` |", md)
        self.assertIn("<details><summary>Skipped rules (", md)
        self.assertNotIn("<details open>", md)
        md_verbose = render_markdown(self.report_pass, verbose=True)
        self.assertIn("<details open><summary>Passed rules", md_verbose)

        md_blocked = render_markdown(self.report_blocked)
        self.assertTrue(md_blocked.startswith("# ReleaseGate report — BLOCKED"))
        self.assertIn("## Blocking findings (", md_blocked)
        self.assertIn("| `RG-ART-005` |", md_blocked)
        self.assertIn("⛔", md_blocked)

    def test_sarif_report(self) -> None:
        sarif = json.loads(render_sarif(self.report_pass))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("$schema", sarif)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "ReleaseGate")
        self.assertEqual(run["tool"]["driver"]["version"], "1.0.0")
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertIn("RG-SEC-003", rule_ids)
        results = run["results"]
        self.assertTrue(results)
        for res in results:
            self.assertIn(res["ruleId"], rule_ids)
            self.assertEqual(res["ruleIndex"], rule_ids.index(res["ruleId"]))
            self.assertIn(res["level"], ("error", "warning", "note"))
            self.assertTrue(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
            self.assertIn("text", res["message"])
        sec3 = [r for r in results if r["ruleId"] == "RG-SEC-003"][0]
        self.assertEqual(sec3["level"], "warning")
        self.assertNotIn("suppressions", sec3)
        # PASS and SKIP findings are not emitted as SARIF results.
        self.assertNotIn("RG-ART-004", {r["ruleId"] for r in results})
        self.assertNotIn("RG-ART-006", {r["ruleId"] for r in results})

    def test_sarif_waiver_suppressions(self) -> None:
        self.assertEqual(self.report_waived.decision, "pass")
        self.assertEqual([f.status for f in self.report_waived.findings if f.rule_id == "RG-SEC-003"], [STATUS_WAIVED])
        sarif = json.loads(render_sarif(self.report_waived))
        run = sarif["runs"][0]
        sec3 = [r for r in run["results"] if r["ruleId"] == "RG-SEC-003"][0]
        self.assertEqual(sec3["properties"]["status"], STATUS_WAIVED)
        self.assertFalse(sec3["properties"]["blocking"])
        self.assertEqual(len(sec3["suppressions"]), 1)
        sup = sec3["suppressions"][0]
        self.assertEqual(sup["kind"], "external")
        self.assertIn("security@example.com", sup["justification"])
        self.assertIn("2027-06-30", sup["justification"])
        self.assertIn("third-party library string", sup["justification"])


class CliTest(unittest.TestCase):
    def test_version_rules_and_help(self) -> None:
        res = run_cli("--version")
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "ReleaseGate 1.0.0")

        res = run_cli("rules")
        self.assertEqual(res.returncode, 0)
        self.assertIn("RG-PRJ-001", res.stdout)
        self.assertIn("63 rule(s)", res.stdout)

        res = run_cli("rules", "RG-MAN-011")
        self.assertEqual(res.returncode, 0)
        self.assertIn("RG-MAN-011 — Packaged target SDK meets Play/policy minimum", res.stdout)
        self.assertIn("Why it matters:", res.stdout)
        self.assertIn("android.min_target_sdk", res.stdout)

        res = run_cli("rules", "RG-DOES-NOT-EXIST")
        self.assertEqual(res.returncode, 2)
        self.assertIn("Unknown rule ID", res.stderr)

        res = run_cli("rules", "--format", "json")
        data = json.loads(res.stdout)
        self.assertEqual(len(data), 63)
        self.assertEqual(data[0]["id"], "RG-PRJ-001")
        self.assertIn("effective_severity", data[0])

        res = run_cli("rules", "--category", "signing", "--format", "json")
        self.assertTrue(all(r["category"] == "signing" for r in json.loads(res.stdout)))

        res = run_cli("rules", "--format", "markdown")
        self.assertIn("# ReleaseGate rule catalog", res.stdout)
        self.assertIn("### `RG-EVD-006`", res.stdout)

        res = run_cli("--help")
        self.assertEqual(res.returncode, 0)
        self.assertIn("check", res.stdout)
        self.assertIn("inspect", res.stdout)
        res = run_cli("check", "--help")
        self.assertEqual(res.returncode, 0)
        self.assertIn("--artifact", res.stdout)
        self.assertIn("--release-evidence", res.stdout)

    def test_init_creates_loadable_policy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            res = run_cli("init", "--project", str(root))
            self.assertEqual(res.returncode, 0, res.stderr)
            target = root / "releasegate.toml"
            self.assertTrue(target.exists())
            self.assertIn("Created", res.stdout)
            policy = load_policy(target)
            self.assertEqual(policy.summary_dict(), Policy().summary_dict())
            self.assertEqual(target.read_text(encoding="utf-8"), render_default_policy())
            # Second run refuses to overwrite unless --force.
            res2 = run_cli("init", "--project", str(root))
            self.assertEqual(res2.returncode, 2)
            self.assertIn("already exists", res2.stderr)
            res3 = run_cli("init", "--project", str(root), "--force")
            self.assertEqual(res3.returncode, 0)

    def test_check_json_exit_codes_and_output_file(self) -> None:
        res = run_cli("check", "--project", str(GOOD_PROJECT), "--artifact", str(SIGNED_AAB), "--no-policy", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["decision"], "pass")
        self.assertEqual(data["summary"]["rules_evaluated"], 63)
        self.assertEqual(data["project"]["profile"]["name"], "releasegate-good-fixture")

        res = run_cli("check", "--project", str(BAD_PROJECT), "--artifact", str(INSECURE_APK), "--no-policy",
                      "--format", "json")
        self.assertEqual(res.returncode, 1, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["decision"], "blocked")
        self.assertGreater(data["summary"]["blocking"], 0)

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "reports" / "gate.md"
            res = run_cli("check", "--project", str(BAD_PROJECT), "--artifact", str(INSECURE_APK),
                          "--no-policy", "--format", "markdown", "--output", str(out))
            self.assertEqual(res.returncode, 1)
            self.assertEqual(res.stdout, "")
            self.assertIn("BLOCKED (exit 1)", res.stderr)
            self.assertIn("report written to", res.stderr)
            self.assertTrue(out.exists())
            self.assertIn("# ReleaseGate report — BLOCKED", out.read_text(encoding="utf-8"))

            sarif_out = Path(td) / "gate.sarif"
            res = run_cli("check", "--project", str(GOOD_PROJECT), "--artifact", str(SIGNED_AAB), "--no-policy",
                          "--format", "sarif", "--output", str(sarif_out))
            self.assertEqual(res.returncode, 0)
            sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")

    def test_policy_autodiscovery_override_flags_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Auto-discovered policy in project dir overrides defaults; --no-policy ignores it.
            (root / "releasegate.toml").write_text('schema = 1\n[android]\nmin_target_sdk = 99\n', encoding="utf-8")
            res = run_cli("check", "--project", str(root), "--artifact", str(SIGNED_AAB), "--format", "json")
            self.assertEqual(res.returncode, 1, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["policy"]["path"], str(root / "releasegate.toml"))
            self.assertIn("RG-MAN-011", {f["rule_id"] for f in data["findings"] if f["blocking"]})
            res_no = run_cli("check", "--project", str(root), "--artifact", str(SIGNED_AAB), "--no-policy",
                             "--format", "json")
            self.assertEqual(res_no.returncode, 0, res_no.stderr)
            # --track override changes approval track binding and error on incompatible flags.
            res_track = run_cli("check", "--project", str(root), "--artifact", str(SIGNED_AAB), "--no-policy",
                                "--track", "internal", "--format", "json")
            self.assertEqual(res_track.returncode, 0, res_track.stderr)
            self.assertEqual(json.loads(res_track.stdout)["track"], "internal")
            res_bad = run_cli("check", "--project", str(root), "--policy", str(root / "missing.toml"),
                              "--artifact", str(SIGNED_AAB))
            self.assertEqual(res_bad.returncode, 2)
            self.assertIn("error:", res_bad.stderr)
            res_src_conflict = run_cli("check", "--project", str(root), "--source-only", "--artifact", str(SIGNED_AAB))
            self.assertEqual(res_src_conflict.returncode, 2)
            self.assertIn("--source-only cannot be combined", res_src_conflict.stderr)
            bad_policy = root / "bad.toml"
            bad_policy.write_text("schema = 1\n[gate]\ntrack = \"nightly\"\n", encoding="utf-8")
            res_badp = run_cli("check", "--project", str(root), "--policy", str(bad_policy), "--artifact", str(SIGNED_AAB))
            self.assertEqual(res_badp.returncode, 2)
            self.assertIn("gate.track", res_badp.stderr)
            res_badproj = run_cli("check", "--project", str(root / "nope"))
            self.assertEqual(res_badproj.returncode, 2)

    def test_last_published_version_code_cli_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = run_cli("check", "--project", td, "--artifact", str(SIGNED_AAB), "--no-policy",
                          "--last-published-version-code", "1", "--format", "json")
            self.assertEqual(res.returncode, 1, res.stderr)
            data = json.loads(res.stdout)
            art16 = [f for f in data["findings"] if f["rule_id"] == "RG-ART-016"][0]
            self.assertEqual((art16["status"], art16["severity"], art16["blocking"]), ("FAIL", "blocker", True))
            self.assertEqual((art16["observed"], art16["expected"]), (1, "> 1"))
            self.assertEqual(data["policy"]["effective"]["android"]["last_published_version_code"], 1)
            self.assertEqual([f["rule_id"] for f in data["findings"] if f["blocking"]], ["RG-ART-016"])

            res_ok = run_cli("check", "--project", td, "--artifact", str(SIGNED_AAB), "--no-policy",
                             "--last-published-version-code", "0", "--format", "json")
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            art16_ok = [f for f in json.loads(res_ok.stdout)["findings"] if f["rule_id"] == "RG-ART-016"][0]
            self.assertEqual(art16_ok["status"], "PASS")

            res_bad = run_cli("check", "--project", td, "--artifact", str(SIGNED_AAB), "--no-policy",
                              "--last-published-version-code", "-1")
            self.assertEqual(res_bad.returncode, 2)
            self.assertIn("--last-published-version-code", res_bad.stderr)

            # CLI flag overrides a policy value.
            (Path(td) / "releasegate.toml").write_text(
                "schema = 1\n[android]\nlast_published_version_code = 5\n", encoding="utf-8")
            res_override = run_cli("check", "--project", td, "--artifact", str(SIGNED_AAB),
                                   "--last-published-version-code", "0", "--format", "json")
            self.assertEqual(res_override.returncode, 0, res_override.stderr)
            self.assertEqual(json.loads(res_override.stdout)["policy"]["effective"]["android"]["last_published_version_code"], 0)

    def test_play_policy_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = run_cli("check", "--project", td, "--artifact", str(SIGNED_AAB), "--no-policy",
                          "--play-policy", str(ROOT / "examples" / "evidence" / "play-policy.json"),
                          "--format", "json")
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            statuses = {f["rule_id"]: f["status"] for f in data["findings"]}
            for rid in ("RG-PLAY-001", "RG-PLAY-002", "RG-PLAY-004", "RG-PLAY-005", "RG-PLAY-006", "RG-PLAY-007"):
                self.assertEqual(statuses[rid], "PASS", rid)
            self.assertEqual(statuses["RG-PLAY-003"], "SKIP")
            self.assertEqual(data["play_policy"]["requirements"][0]["id"], "target-api-level")
            self.assertEqual(data["evidence_inputs"]["play_policy_evidence"]["valid"], True)

            bad = Path(td) / "bad-play-policy.json"
            bad.write_text("{not json", encoding="utf-8")
            res_bad = run_cli("check", "--project", td, "--artifact", str(SIGNED_AAB), "--no-policy",
                              "--play-policy", str(bad), "--format", "json")
            self.assertEqual(res_bad.returncode, 1, res_bad.stderr)
            bad_statuses = {f["rule_id"]: f["status"] for f in json.loads(res_bad.stdout)["findings"]}
            self.assertEqual(bad_statuses["RG-PLAY-006"], "FAIL")
            self.assertEqual(bad_statuses["RG-PLAY-004"], "FAIL")

    def test_source_only_and_inspect_commands(self) -> None:
        res = run_cli("check", "--project", str(BAD_PROJECT), "--source-only", "--no-policy", "--format", "json")
        # Source-only still has blockers from the bad source project, and artifact rules are skipped.
        self.assertEqual(res.returncode, 1, res.stderr)
        data = json.loads(res.stdout)
        statuses = {f["rule_id"]: f["status"] for f in data["findings"]}
        self.assertEqual(statuses["RG-ART-001"], "SKIP")
        self.assertEqual(statuses["RG-MAN-011"], "SKIP")
        self.assertEqual(statuses["RG-SRC-002"], "FAIL")
        self.assertTrue(data["evidence_inputs"]["source_only"])

        res = run_cli("inspect", "--project", str(BAD_PROJECT), "--artifact", str(INSECURE_APK), "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["project_detected"])
        self.assertEqual(data["project"]["name"], "releasegate-bad-fixture")
        self.assertEqual(data["artifacts"][0]["package"], "com.releasegate.insecure.fixture")
        self.assertEqual(data["artifacts"][0]["secret_count"], 5)
        self.assertIn("applovin", data["artifacts"][0]["trackers"])
        self.assertTrue(data["concept"]["insights"])

        res = run_cli("inspect", "--project", str(BAD_PROJECT), "--artifact", str(INSECURE_APK))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("INSPECT", res.stdout)
        self.assertIn("Project concept", res.stdout)
        self.assertIn("App module :app", res.stdout)
        self.assertIn("Signing:", res.stdout)
        self.assertIn("libold.so", res.stdout)

        # Inspect on an unreadable artifact reports the error but exits 0 (it is not a gate).
        res = run_cli("inspect", "--project", str(BAD_PROJECT), "--artifact", str(FIXTURES / "missing.apk"), "--format", "json")
        self.assertEqual(res.returncode, 0)
        self.assertFalse(json.loads(res.stdout)["artifacts"][0]["readable"])


if __name__ == "__main__":
    unittest.main()
