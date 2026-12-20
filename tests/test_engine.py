"""End-to-end engine tests: rule coverage, decisions, drift, waivers, evidence binding and CLI-facing reports."""

from __future__ import annotations

import copy
import json
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from releasegate.engine import EngineError, run_gate  # noqa: E402
from releasegate.model import SEVERITIES, STATUS_FAIL, STATUS_PASS, STATUS_SKIP, STATUS_WAIVED  # noqa: E402
from releasegate.policy import Policy, load_policy, parse_policy_dict  # noqa: E402
from releasegate.rules import RULES  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
ARTIFACTS = ROOT / "examples" / "artifacts"
UPSTREAM = ROOT / "examples" / "upstream-sample"
BAD_PROJECT = FIXTURES / "bad-project"
GOOD_PROJECT = FIXTURES / "good-project"
INSECURE_APK = FIXTURES / "insecure-debug.apk"
FLUTTER_APK = FIXTURES / "flutter-debug.apk"
V1_ONLY_APK = FIXTURES / "v1-only.apk"
SIGNED_AAB = ARTIFACTS / "upstream-release-signed.aab"
SIGNED_APK = ARTIFACTS / "upstream-release-signed.apk"
UNSIGNED_AAB = ARTIFACTS / "upstream-release-unsigned.aab"
UNSIGNED_APK = ARTIFACTS / "upstream-release-unsigned.apk"
DEBUG_APK = ARTIFACTS / "upstream-debug.apk"

NOW = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
DEMO_SIGNING_DIGEST = "6680b36e3a4a78942cd0e3f872b43b3866c8b6d2ac4cfc5f94ed90f53bca7f0f"

JUNIT_PASS = """<testsuites tests="2"><testsuite name="S" tests="2" failures="0" errors="0" skipped="0">
<testcase classname="S" name="a"/><testcase classname="S" name="b"/></testsuite></testsuites>"""
JUNIT_FAIL = """<testsuite name="S" tests="1" failures="1" errors="0" skipped="0">
<testcase classname="S" name="broken"><failure message="boom">trace</failure></testcase></testsuite>"""
JACOCO_85 = '<report name="app"><counter type="LINE" missed="15" covered="85"/><counter type="BRANCH" missed="5" covered="95"/></report>'
JACOCO_50 = '<report name="app"><counter type="LINE" missed="50" covered="50"/></report>'
MAPPING_VALID = "com.example.MainActivity -> a.b:\n    void onCreate() -> a\ncom.example.Helper -> a.c:\n"


def by_rule(report, rule_id: str, artifact: str | None = None):
    matches = [f for f in report.findings if f.rule_id == rule_id]
    if artifact is not None:
        matches = [f for f in matches if f.artifact == artifact]
    if len(matches) == 1:
        return matches[0]
    raise AssertionError(f"Expected exactly one finding for {rule_id} (artifact={artifact}), got {len(matches)}")


def sha_of(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def assert_all_rules_recorded(test: unittest.TestCase, report) -> None:
    """Every catalog rule must be evaluated (or disabled) — with default policy all 53 appear."""
    evaluated = report.summary["rules_evaluated"] + report.summary["rules_disabled"]
    test.assertEqual(evaluated, len(RULES), f"rules missing from evaluation: "
                     f"{set(r.id for r in RULES) - {f.rule_id for f in report.findings}}")
    test.assertGreaterEqual(report.summary["total"] + report.summary["rules_disabled"], len(RULES))


class EmptyProjectMixin:
    def setUp(self) -> None:  # noqa: D401
        self._tmp = tempfile.TemporaryDirectory()
        self.empty = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)


class BaselineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream_report = run_gate(UPSTREAM, Policy(), artifacts=[str(SIGNED_AAB)], now=NOW)
        cls.good_report = run_gate(GOOD_PROJECT, Policy(), artifacts=[str(SIGNED_AAB)], now=NOW)

    def test_upstream_sample_blocks_on_missing_edge_to_edge_handling(self) -> None:
        rep = self.upstream_report
        self.assertEqual((rep.decision, rep.exit_code), ("blocked", 1))
        self.assertEqual(rep.summary["total"], len(RULES))
        self.assertEqual(rep.summary["rules_evaluated"], len(RULES))
        self.assertEqual(rep.summary["blockers"], 1)
        self.assertEqual(rep.summary["warnings"], 3)
        self.assertEqual(rep.summary["info"], 1)
        self.assertEqual(rep.summary["failed"], 5)
        self.assertEqual(rep.summary["passed"], 37)
        self.assertEqual(rep.summary["skipped"], 21)
        self.assertEqual(rep.summary["waived"], 0)
        self.assertEqual(rep.summary["blocking"], 1)
        self.assertEqual([f.rule_id for f in rep.findings if f.blocking], ["RG-SRC-011"])
        assert_all_rules_recorded(self, rep)

        src11 = by_rule(rep, "RG-SRC-011")
        self.assertEqual((src11.status, src11.severity, src11.blocking), (STATUS_FAIL, "blocker", True))
        self.assertIn("No edge-to-edge/window-insets handling signals found", src11.message)
        self.assertIn("source targetSdk 36", src11.message)
        self.assertIn("scanned 17 Kotlin/Java file(s)", src11.message)
        self.assertEqual(by_rule(rep, "RG-SRC-010").status, STATUS_PASS)
        src1 = by_rule(rep, "RG-SRC-001")
        self.assertEqual((src1.status, src1.severity, src1.blocking), (STATUS_FAIL, "warning", False))
        self.assertIn("minification disabled", src1.message)
        src6 = by_rule(rep, "RG-SRC-006")
        self.assertEqual((src6.status, src6.severity), (STATUS_FAIL, "info"))
        sec3 = by_rule(rep, "RG-SEC-003")
        self.assertEqual((sec3.status, sec3.severity, sec3.blocking), (STATUS_FAIL, "warning", False))
        self.assertIn("localhost", sec3.message)
        self.assertEqual(by_rule(rep, "RG-ART-016").status, STATUS_SKIP)
        # Google Play policy checks: 64-bit passes; DEX size 24.36 MiB exceeds 10 MB with no metrics,
        # reported as an upcoming (warning) failure before 2027-02-15; evidence-based rules skip.
        self.assertEqual(by_rule(rep, "RG-PLAY-001").status, STATUS_PASS)
        play2 = by_rule(rep, "RG-PLAY-002")
        self.assertEqual((play2.status, play2.severity, play2.blocking), (STATUS_FAIL, "warning", False))
        self.assertIn("24.36 MiB", play2.message)
        self.assertIn("upcoming requirement effective 2027-02-15", play2.message)
        self.assertIn("source release minification is disabled in :app", play2.message)
        for rid in ("RG-PLAY-003", "RG-PLAY-004", "RG-PLAY-005", "RG-PLAY-006", "RG-PLAY-007"):
            self.assertEqual(by_rule(rep, rid).status, STATUS_SKIP, rid)

        # Concept / profile of the real upstream project
        profile = rep.project_profile
        self.assertIsNotNone(profile)
        self.assertEqual(profile["name"], "Kotlin Android Tempate")
        self.assertEqual(profile["kind"], "native-android")
        self.assertEqual(profile["app_modules"][0]["path"], ":app")
        self.assertEqual(profile["tests"], {
            "unit_files": 1, "instrumented_files": 1,
            "frameworks": ["JUnit 4", "Espresso", "Compose UI Test"],
        })
        self.assertFalse(profile["baseline_profile_configured"])
        self.assertFalse(profile["uses_webview"])
        self.assertEqual(profile["ci_files"], [".github/workflows/build_apk.yml"])
        self.assertEqual(profile["edge_to_edge"]["signals"], [])
        self.assertEqual(profile["edge_to_edge"]["opt_out"], [])
        self.assertEqual(profile["edge_to_edge"]["main_code_files_scanned"], 17)
        insights = "\n".join(rep.concept_insights)
        self.assertIn("Project concept: Native Android · Kotlin", insights)
        self.assertIn("Jetpack Compose", insights)
        self.assertIn("Test concept: 1 unit test file(s), 1 instrumented test file(s)", insights)
        self.assertIn("Native library concept: all packaged .so files are 16 KB page-size aligned", insights)
        self.assertIn("Performance concept: a baseline profile is packaged", insights)
        self.assertIn("Edge-to-edge concept: no edge-to-edge/window-insets handling signals were found", insights)

    def test_good_project_with_signed_aab_passes(self) -> None:
        rep = self.good_report
        self.assertEqual(rep.decision, "pass")
        self.assertEqual(rep.exit_code, 0)
        self.assertEqual(rep.track, "production")
        self.assertEqual(rep.policy_pack_version, "2026.12")
        self.assertEqual(rep.summary["total"], len(RULES))
        self.assertEqual(rep.summary["rules_evaluated"], len(RULES))
        self.assertEqual(rep.summary["blockers"], 0)
        self.assertEqual(rep.summary["warnings"], 2)
        self.assertEqual(rep.summary["info"], 0)
        self.assertEqual(rep.summary["failed"], 2)
        self.assertEqual(rep.summary["passed"], 40)
        self.assertEqual(rep.summary["skipped"], 21)
        self.assertEqual(rep.summary["waived"], 0)
        self.assertEqual(rep.summary["blocking"], 0)
        self.assertTrue(rep.reasons[0].startswith("No blocking findings"))
        assert_all_rules_recorded(self, rep)

        # Artifact rules
        self.assertEqual(by_rule(rep, "RG-ART-001").status, STATUS_PASS)
        self.assertTrue(by_rule(rep, "RG-ART-001").message.startswith("Valid AAB artifact inspected"))
        for rid in ("RG-ART-002", "RG-ART-003", "RG-ART-004", "RG-ART-005", "RG-ART-011", "RG-ART-012",
                    "RG-ART-013", "RG-ART-014", "RG-ART-015"):
            self.assertEqual(by_rule(rep, rid).status, STATUS_PASS, rid)
        play1 = by_rule(rep, "RG-PLAY-001")
        self.assertEqual((play1.status, play1.severity), (STATUS_PASS, "blocker"))
        play2 = by_rule(rep, "RG-PLAY-002")
        self.assertEqual((play2.status, play2.severity, play2.blocking), (STATUS_FAIL, "warning", False))
        self.assertEqual(play2.details["dex_size_mb"], 24.36)
        self.assertEqual(by_rule(rep, "RG-PLAY-007").status, STATUS_SKIP)
        for rid in ("RG-PLAY-003", "RG-PLAY-004", "RG-PLAY-005", "RG-PLAY-006"):
            self.assertEqual(by_rule(rep, rid).status, STATUS_SKIP, rid)
        for rid in ("RG-ART-006", "RG-ART-007", "RG-ART-008", "RG-ART-009", "RG-ART-010", "RG-ART-016"):
            self.assertEqual(by_rule(rep, rid).status, STATUS_SKIP, rid)
        signing_msg = by_rule(rep, "RG-ART-004").message
        self.assertTrue("verified" in signing_msg.lower() or "structural inspection" in signing_msg.lower())

        # Source rules: every source check passes or is intentionally skipped
        for rid in ("RG-PRJ-001", "RG-PRJ-002", "RG-PRJ-003", "RG-SRC-001", "RG-SRC-002", "RG-SRC-003",
                    "RG-SRC-004", "RG-SRC-005", "RG-SRC-006", "RG-SRC-008", "RG-SRC-009", "RG-SRC-010",
                    "RG-SRC-011"):
            self.assertEqual(by_rule(rep, rid).status, STATUS_PASS, rid)
        self.assertEqual(by_rule(rep, "RG-SRC-007").status, STATUS_SKIP)
        self.assertIn("enableEdgeToEdge", by_rule(rep, "RG-SRC-011").message)
        self.assertIn("windowOptOutEdgeToEdgeEnforcement", by_rule(rep, "RG-SRC-010").message)

        # Drift rules all pass (flavors: single candidate)
        for rid in ("RG-DRF-001", "RG-DRF-002", "RG-DRF-003", "RG-DRF-004"):
            f = by_rule(rep, rid)
            self.assertEqual(f.status, STATUS_PASS, rid)
            self.assertEqual(f.artifact, str(SIGNED_AAB))
        self.assertIn("versionCode 1 matches source", by_rule(rep, "RG-DRF-002").message)

        # Manifest rules
        for rid in ("RG-MAN-001", "RG-MAN-002", "RG-MAN-003", "RG-MAN-004", "RG-MAN-005", "RG-MAN-006",
                    "RG-MAN-010", "RG-MAN-011", "RG-MAN-012"):
            self.assertEqual(by_rule(rep, rid).status, STATUS_PASS, rid)
        for rid in ("RG-MAN-007", "RG-MAN-008", "RG-MAN-009"):
            self.assertEqual(by_rule(rep, rid).status, STATUS_SKIP, rid)
        self.assertIn("targetSdk 36 meets", by_rule(rep, "RG-MAN-011").message)

        # Security rules: only the third-party "http://localhost/" library string warns
        self.assertEqual(by_rule(rep, "RG-SEC-001").status, STATUS_PASS)
        self.assertEqual(by_rule(rep, "RG-SEC-002").status, STATUS_PASS)
        sec3 = by_rule(rep, "RG-SEC-003")
        self.assertEqual((sec3.status, sec3.severity, sec3.blocking), (STATUS_FAIL, "warning", False))
        self.assertIn("localhost", sec3.message)
        self.assertEqual(by_rule(rep, "RG-SEC-004").status, STATUS_SKIP)

        # Evidence rules default to skip; waiver validation passes with no waivers.
        for rid in ("RG-EVD-001", "RG-EVD-002", "RG-EVD-003", "RG-EVD-004", "RG-EVD-005"):
            self.assertEqual(by_rule(rep, rid).status, STATUS_SKIP, rid)
        self.assertEqual(by_rule(rep, "RG-EVD-006").status, STATUS_PASS)

        # Concept / profile
        profile = rep.project_profile
        self.assertIsNotNone(profile)
        self.assertEqual(profile["name"], "releasegate-good-fixture")
        self.assertEqual(profile["kind"], "native-android")
        self.assertEqual(profile["app_modules"][0]["path"], ":app")
        self.assertEqual(profile["tests"], {"unit_files": 1, "instrumented_files": 0, "frameworks": ["JUnit 4"]})
        self.assertTrue(profile["baseline_profile_configured"])
        self.assertEqual([s["signal"] for s in profile["edge_to_edge"]["signals"]][:3],
                         ["enableEdgeToEdge", "WindowInsetsCompat", "setOnApplyWindowInsetsListener"])
        insights = "\n".join(rep.concept_insights)
        self.assertIn("Project concept: Native Android · Kotlin", insights)
        self.assertIn("Native library concept: all packaged .so files are 16 KB page-size aligned", insights)
        self.assertIn("Performance concept: a baseline profile is packaged", insights)
        self.assertIn("Edge-to-edge concept: window-insets handling signals found", insights)
        self.assertEqual(rep.artifacts[0]["type"], "aab")
        self.assertEqual(rep.artifacts[0]["package"], "com.debk007.template")
        self.assertEqual(rep.artifacts[0]["sha256"], sha_of(SIGNED_AAB))
        self.assertTrue(rep.artifacts[0]["readable"])

    def test_report_json_dict_marks_blocking_only_on_blockers(self) -> None:
        rep = self.good_report
        for f in rep.findings:
            if f.status == STATUS_FAIL and f.blocking:
                self.assertEqual(f.severity, "blocker")
            else:
                self.assertFalse(f.blocking)
        data = rep.to_dict()
        self.assertEqual(data["decision"], "pass")
        self.assertEqual(data["tool"]["name"], "ReleaseGate")
        json.dumps(data)  # must be JSON serializable
        self.assertEqual(data["policy"]["effective"]["track"], "production")


class FailureModesTest(unittest.TestCase):
    def test_unsigned_aab_blocks_on_signature(self) -> None:
        rep = run_gate(GOOD_PROJECT, Policy(), artifacts=[str(UNSIGNED_AAB)], now=NOW)
        self.assertEqual((rep.decision, rep.exit_code), ("blocked", 1))
        art4 = by_rule(rep, "RG-ART-004")
        self.assertEqual((art4.status, art4.severity, art4.blocking), (STATUS_FAIL, "blocker", True))
        self.assertIn("unsigned", art4.message.lower())
        self.assertEqual(by_rule(rep, "RG-ART-005").status, STATUS_SKIP)
        self.assertEqual([f.rule_id for f in rep.findings if f.blocking], ["RG-ART-004"])
        self.assertIn("RG-ART-004", rep.reasons[-1])

    def test_debug_apk_blocks_for_debuggable_and_debug_certificate(self) -> None:
        rep = run_gate(GOOD_PROJECT, Policy(), artifacts=[str(DEBUG_APK)], now=NOW)
        self.assertEqual(rep.decision, "blocked")
        man1 = by_rule(rep, "RG-MAN-001")
        self.assertEqual((man1.status, man1.blocking), (STATUS_FAIL, True))
        self.assertIn("debuggable", man1.message)
        art5 = by_rule(rep, "RG-ART-005")
        self.assertEqual((art5.status, art5.blocking), (STATUS_FAIL, True))
        self.assertIn("debug certificate", art5.message)
        self.assertIn("Android Debug", art5.message)
        man5 = by_rule(rep, "RG-MAN-005")
        self.assertEqual((man5.status, man5.severity, man5.blocking), (STATUS_FAIL, "warning", False))
        self.assertIn("PreviewActivity", man5.message)
        self.assertEqual(by_rule(rep, "RG-ART-004").status, STATUS_PASS)
        self.assertEqual(by_rule(rep, "RG-ART-013").status, STATUS_FAIL)  # debug build has no baseline profile
        self.assertEqual({f.rule_id for f in rep.findings if f.blocking}, {"RG-ART-005", "RG-MAN-001"})

    def test_bad_project_with_insecure_apk_full_rule_matrix(self) -> None:
        policy = Policy()
        policy.security.blocked_dependencies = ["com.example:blocked-lib"]
        policy.privacy.blocked_trackers = ["applovin"]
        rep = run_gate(BAD_PROJECT, policy, artifacts=[str(INSECURE_APK)], now=NOW)
        self.assertEqual(rep.decision, "blocked")
        assert_all_rules_recorded(self, rep)

        expected_source = {
            "RG-PRJ-001": STATUS_PASS, "RG-PRJ-002": STATUS_FAIL, "RG-PRJ-003": STATUS_PASS,
            "RG-SRC-001": STATUS_FAIL, "RG-SRC-002": STATUS_FAIL, "RG-SRC-003": STATUS_FAIL,
            "RG-SRC-004": STATUS_FAIL, "RG-SRC-005": STATUS_FAIL, "RG-SRC-006": STATUS_FAIL,
            "RG-SRC-007": STATUS_FAIL, "RG-SRC-008": STATUS_FAIL, "RG-SRC-009": STATUS_FAIL,
            "RG-SRC-010": STATUS_SKIP, "RG-SRC-011": STATUS_SKIP,
        }
        for rid, status in expected_source.items():
            self.assertEqual(by_rule(rep, rid).status, status, rid)
        self.assertEqual(by_rule(rep, "RG-PRJ-002").severity, "warning")
        self.assertIn("snapshot", by_rule(rep, "RG-PRJ-002").message.lower())
        src4 = by_rule(rep, "RG-SRC-004")
        self.assertEqual(src4.severity, "warning")
        dynamic = [d["dependency"] for d in src4.details["dynamic_dependencies"]]
        self.assertEqual(dynamic, ["com.squareup.okhttp3:okhttp:4.+", "org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0-SNAPSHOT"])
        self.assertFalse(any("debug-only" in d for d in dynamic))
        self.assertIn("blocked-lib", by_rule(rep, "RG-SRC-007").message)
        self.assertEqual(by_rule(rep, "RG-SRC-007").blocking, True)
        src8 = by_rule(rep, "RG-SRC-008")
        self.assertEqual(len(src8.observed), 2)  # main manifest only; debug overlay ignored
        self.assertTrue(all("main/AndroidManifest.xml" in item["file"] for item in src8.observed))
        self.assertIn("compileSdk 33 < targetSdk 36", by_rule(rep, "RG-SRC-009").message)

        # Drift rules against the mismatched artifact
        self.assertEqual(by_rule(rep, "RG-DRF-001").status, STATUS_PASS)
        drf2 = by_rule(rep, "RG-DRF-002")
        self.assertEqual((drf2.status, drf2.blocking), (STATUS_FAIL, True))
        self.assertEqual((drf2.observed, drf2.expected), (1, 7))
        self.assertEqual(by_rule(rep, "RG-DRF-003").status, STATUS_FAIL)
        drf4 = by_rule(rep, "RG-DRF-004")
        self.assertEqual(drf4.status, STATUS_FAIL)
        self.assertIn("targetSdk artifact=28 source=[36]", drf4.message)

        expected_artifact = {
            "RG-ART-001": STATUS_PASS, "RG-ART-002": STATUS_PASS, "RG-ART-003": STATUS_PASS,
            "RG-ART-004": STATUS_PASS, "RG-ART-005": STATUS_FAIL, "RG-ART-006": STATUS_SKIP,
            "RG-ART-007": STATUS_SKIP, "RG-ART-008": STATUS_SKIP, "RG-ART-009": STATUS_SKIP,
            "RG-ART-010": STATUS_SKIP, "RG-ART-011": STATUS_PASS, "RG-ART-012": STATUS_FAIL,
            "RG-ART-013": STATUS_FAIL, "RG-ART-014": STATUS_FAIL, "RG-ART-015": STATUS_FAIL,
            "RG-MAN-001": STATUS_FAIL, "RG-MAN-002": STATUS_PASS, "RG-MAN-003": STATUS_FAIL,
            "RG-MAN-004": STATUS_FAIL, "RG-MAN-005": STATUS_FAIL, "RG-MAN-006": STATUS_FAIL,
            "RG-MAN-007": STATUS_SKIP, "RG-MAN-008": STATUS_SKIP, "RG-MAN-009": STATUS_SKIP,
            "RG-MAN-010": STATUS_FAIL, "RG-MAN-011": STATUS_FAIL, "RG-MAN-012": STATUS_FAIL,
            "RG-SEC-001": STATUS_FAIL, "RG-SEC-002": STATUS_FAIL, "RG-SEC-003": STATUS_FAIL,
            "RG-SEC-004": STATUS_FAIL, "RG-ART-016": STATUS_SKIP,
            "RG-PLAY-001": STATUS_PASS, "RG-PLAY-002": STATUS_PASS, "RG-PLAY-007": STATUS_SKIP,
        }
        for rid, status in expected_artifact.items():
            self.assertEqual(by_rule(rep, rid).status, status, rid)
        for rid in ("RG-PLAY-003", "RG-PLAY-004", "RG-PLAY-005", "RG-PLAY-006"):
            self.assertEqual(by_rule(rep, rid).status, STATUS_SKIP, rid)

        # Selected detailed assertions
        self.assertTrue(by_rule(rep, "RG-ART-005").blocking)
        art12 = by_rule(rep, "RG-ART-012")
        self.assertEqual(art12.severity, "warning")
        self.assertEqual(art12.observed["unaligned_libs"], 2)
        self.assertIn("0x1000", art12.message)
        self.assertIn("libold.so", art12.message)
        self.assertEqual(by_rule(rep, "RG-ART-015").observed, ["assets/local.properties"])
        man4 = by_rule(rep, "RG-MAN-004")
        self.assertEqual((man4.status, man4.severity), (STATUS_FAIL, "warning"))
        self.assertIn("allowBackup", man4.message)
        man5 = by_rule(rep, "RG-MAN-005")
        self.assertEqual(len(man5.observed), 2)
        self.assertEqual({c["name"].rsplit(".", 1)[-1] for c in man5.observed}, {"DeepLinkActivity", "ExportedService"})
        man6 = by_rule(rep, "RG-MAN-006")
        self.assertEqual(sorted(man6.observed), ["android.permission.QUERY_ALL_PACKAGES", "android.permission.READ_SMS"])
        self.assertEqual(by_rule(rep, "RG-MAN-010").observed[0]["hosts"], ["insecure.example.org"])
        man11 = by_rule(rep, "RG-MAN-011")
        self.assertEqual((man11.observed, man11.expected), (28, ">= 36"))
        self.assertEqual(by_rule(rep, "RG-MAN-012").observed, 21)

        sec1 = by_rule(rep, "RG-SEC-001")
        self.assertEqual(sec1.details["total"], 5)
        self.assertEqual(len(sec1.observed["matches"]), 5)
        # Raw secrets must never be serialized into the report.
        blob = json.dumps(rep.to_dict())
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", blob)
        self.assertNotIn("sk_live_" + "51AbCdEfGhIjKlMnOpQrStUv", blob)
        self.assertNotIn("AIzayA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7", blob)
        self.assertIn("len=", blob)
        sec2 = by_rule(rep, "RG-SEC-002")
        self.assertEqual(sec2.observed["count"], 2)
        self.assertNotIn("http://localhost", " ".join(u["url"] for u in sec2.observed["urls"]))
        sec3 = by_rule(rep, "RG-SEC-003")
        self.assertEqual({p["pattern"] for p in sec3.observed["matches"]}, {"localhost", "10.0.2.2", "example.org", "your_api_key"})
        sec4 = by_rule(rep, "RG-SEC-004")
        self.assertEqual(sec4.observed["applovin"]["name"], "AppLovin MAX")
        expected_blocking = {
            "RG-SRC-002", "RG-SRC-003", "RG-SRC-007", "RG-SRC-008", "RG-DRF-002",
            "RG-ART-005", "RG-ART-015", "RG-MAN-001", "RG-MAN-003", "RG-MAN-011",
            "RG-SEC-001", "RG-SEC-004",
        }
        self.assertEqual({f.rule_id for f in rep.findings if f.status == STATUS_FAIL and f.blocking}, expected_blocking)
        self.assertEqual(rep.summary["blocking"], len(expected_blocking))
        self.assertEqual(rep.summary["rules_disabled"], 0)

    def test_flutter_v1_and_other_fixture_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty = Path(td)
            rep = run_gate(empty, Policy(), artifacts=[str(FLUTTER_APK)], now=NOW)
            self.assertEqual(rep.decision, "blocked")
            art10 = by_rule(rep, "RG-ART-010")
            self.assertEqual((art10.status, art10.blocking), (STATUS_FAIL, True))
            self.assertIn("kernel_blob.bin", art10.message)
            self.assertIn("Flutter artifact concept", "\n".join(rep.concept_insights))
            self.assertIn("debug/JIT kernel_blob.bin packaged", "\n".join(rep.concept_insights))

            rep_v1 = run_gate(empty, Policy(), artifacts=[str(V1_ONLY_APK)], now=NOW)
            art7 = by_rule(rep_v1, "RG-ART-007")
            self.assertEqual((art7.status, art7.blocking), (STATUS_FAIL, True))
            self.assertIn("v1", art7.message)
            self.assertIn("v2", art7.message)

            # Artifact-only mode: project checks are skipped, artifact checks still run.
            rep_art_only = run_gate(empty, Policy(), artifacts=[str(INSECURE_APK)], now=NOW)
            self.assertEqual(by_rule(rep_art_only, "RG-PRJ-001").status, STATUS_SKIP)
            self.assertEqual(by_rule(rep_art_only, "RG-SRC-001").status, STATUS_SKIP)
            self.assertEqual(by_rule(rep_art_only, "RG-DRF-001").status, STATUS_SKIP)
            self.assertEqual(by_rule(rep_art_only, "RG-MAN-011").status, STATUS_FAIL)
            self.assertIsNone(rep_art_only.project_profile)
            self.assertIn("No supported Android Gradle project was detected", "\n".join(rep_art_only.concept_insights))
            assert_all_rules_recorded(self, rep_art_only)

            # require_project=true turns the missing project into a blocker.
            policy_req = Policy()
            policy_req.gate.require_project = True
            rep_req = run_gate(empty, policy_req, artifacts=[str(SIGNED_AAB)], now=NOW)
            prj1 = by_rule(rep_req, "RG-PRJ-001")
            self.assertEqual((prj1.status, prj1.blocking), (STATUS_FAIL, True))
            self.assertEqual(rep_req.decision, "blocked")

            # A directory with Gradle markers but no app module also fails RG-PRJ-001.
            (empty / "settings.gradle.kts").write_text('include(":lib")\n', encoding="utf-8")
            rep_markers = run_gate(empty, Policy(), artifacts=[str(SIGNED_AAB)], now=NOW)
            self.assertEqual(by_rule(rep_markers, "RG-PRJ-001").status, STATUS_FAIL)
            self.assertTrue(by_rule(rep_markers, "RG-PRJ-001").blocking)


class ArtifactModesTest(unittest.TestCase):
    def test_multiple_artifacts_consistency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty = Path(td)
            rep_ok = run_gate(empty, Policy(), artifacts=[str(SIGNED_AAB), str(SIGNED_APK)], now=NOW)
            art9 = by_rule(rep_ok, "RG-ART-009")
            self.assertEqual(art9.status, STATUS_PASS)
            self.assertEqual(len(art9.details["artifacts"]), 2)
            # Both formats are inspected independently and pass artifact rules.
            self.assertEqual(by_rule(rep_ok, "RG-ART-004", str(SIGNED_APK)).status, STATUS_PASS)
            self.assertEqual(by_rule(rep_ok, "RG-ART-004", str(SIGNED_AAB)).status, STATUS_PASS)
            self.assertEqual(rep_ok.decision, "pass")

            rep_mismatch = run_gate(empty, Policy(), artifacts=[str(SIGNED_AAB), str(INSECURE_APK)], now=NOW)
            art9m = by_rule(rep_mismatch, "RG-ART-009")
            self.assertEqual((art9m.status, art9m.blocking), (STATUS_FAIL, True))
            self.assertIn("different releases", art9m.message)

    def test_no_artifact_required_optional_and_source_only(self) -> None:
        rep = run_gate(GOOD_PROJECT, Policy(), artifacts=[], now=NOW)
        self.assertEqual(rep.decision, "blocked")
        art1 = by_rule(rep, "RG-ART-001")
        self.assertEqual((art1.status, art1.blocking), (STATUS_FAIL, True))
        self.assertIn("No artifact supplied", art1.message)
        self.assertEqual(by_rule(rep, "RG-MAN-011").status, STATUS_SKIP)
        self.assertEqual(by_rule(rep, "RG-DRF-001").status, STATUS_SKIP)
        self.assertEqual(by_rule(rep, "RG-ART-009").status, STATUS_SKIP)
        assert_all_rules_recorded(self, rep)

        policy_optional = Policy()
        policy_optional.gate.require_artifact = False
        rep_optional = run_gate(GOOD_PROJECT, policy_optional, artifacts=[], now=NOW)
        self.assertEqual(by_rule(rep_optional, "RG-ART-001").status, STATUS_SKIP)
        self.assertEqual(rep_optional.decision, "pass")

        policy = Policy()
        policy.security.blocked_dependencies = ["com.example:blocked-lib"]
        rep_src = run_gate(BAD_PROJECT, policy, source_only=True, now=NOW)
        self.assertEqual(rep_src.decision, "blocked")
        self.assertEqual(by_rule(rep_src, "RG-SRC-002").status, STATUS_FAIL)
        self.assertEqual(by_rule(rep_src, "RG-ART-001").status, STATUS_SKIP)
        self.assertEqual(by_rule(rep_src, "RG-MAN-001").status, STATUS_SKIP)
        self.assertEqual(by_rule(rep_src, "RG-DRF-001").status, STATUS_SKIP)
        self.assertEqual(by_rule(rep_src, "RG-ART-004").status, STATUS_SKIP)
        self.assertTrue(all(f.status == STATUS_SKIP for f in rep_src.findings if f.rule_id.startswith(("RG-ART-", "RG-MAN-", "RG-SEC-", "RG-DRF-"))))
        assert_all_rules_recorded(self, rep_src)

        with self.assertRaises(EngineError):
            run_gate(UPSTREAM, Policy(), artifacts=[str(SIGNED_AAB)], source_only=True, now=NOW)
        with self.assertRaises(EngineError):
            run_gate(Path("/definitely/not/a/project/path"), Policy(), now=NOW)

    def test_unreadable_and_missing_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            notes = root / "notes.txt"
            notes.write_text("not an artifact", encoding="utf-8")
            missing = root / "missing.aab"
            rep = run_gate(UPSTREAM, Policy(), artifacts=[str(notes), str(missing)], now=NOW)
            self.assertEqual(rep.decision, "blocked")
            art1s = [f for f in rep.findings if f.rule_id == "RG-ART-001"]
            self.assertEqual(len(art1s), 2)
            self.assertTrue(all(f.status == STATUS_FAIL and f.blocking for f in art1s))
            self.assertTrue(any("not a readable ZIP" in f.message for f in art1s))
            self.assertTrue(any("not found" in f.message.lower() for f in art1s))
            self.assertEqual(by_rule(rep, "RG-ART-009").status, STATUS_SKIP)
            self.assertEqual(rep.artifacts[0]["readable"], False)
            self.assertEqual(rep.artifacts[1]["readable"], False)
            # Rules skipped per unreadable artifact carry its path.
            man11 = [f for f in rep.findings if f.rule_id == "RG-MAN-011"]
            self.assertEqual(len(man11), 2)
            self.assertTrue(all(f.status == STATUS_SKIP for f in man11))
            assert_all_rules_recorded(self, rep)

            rep_one = run_gate(UPSTREAM, Policy(), artifacts=[str(notes)], now=NOW)
            self.assertEqual(len([f for f in rep_one.findings if f.rule_id == "RG-ART-001"]), 1)
            self.assertEqual(by_rule(rep_one, "RG-MAN-011").status, STATUS_SKIP)
            assert_all_rules_recorded(self, rep_one)


class PolicyEffectTest(EmptyProjectMixin, unittest.TestCase):
    def run_signed(self, policy: Policy, **kwargs):
        return run_gate(self.empty, policy, artifacts=[str(SIGNED_AAB)], now=NOW, **kwargs)

    def test_allowlists_and_signing_digests(self) -> None:
        p = Policy()
        p.android.allowed_application_ids = ["com.other.app"]
        rep = self.run_signed(p)
        self.assertEqual(by_rule(rep, "RG-ART-002").status, STATUS_FAIL)
        self.assertTrue(by_rule(rep, "RG-ART-002").blocking)
        p.android.allowed_application_ids = ["com.debk007.template"]
        rep2 = self.run_signed(p)
        self.assertEqual(by_rule(rep2, "RG-ART-002").status, STATUS_PASS)
        self.assertIn("matches android.allowed_application_ids", by_rule(rep2, "RG-ART-002").message)

        p = Policy()
        p.android.allowed_signing_digests = ["00" * 32]
        rep = self.run_signed(p)
        art6 = by_rule(rep, "RG-ART-006")
        self.assertEqual((art6.status, art6.blocking), (STATUS_FAIL, True))
        p.android.allowed_signing_digests = [DEMO_SIGNING_DIGEST]
        rep2 = self.run_signed(p)
        self.assertEqual(by_rule(rep2, "RG-ART-006").status, STATUS_PASS)

    def test_thresholds_size_target_and_backup_policy(self) -> None:
        p = Policy()
        p.android.min_target_sdk = 37
        rep = self.run_signed(p)
        man11 = by_rule(rep, "RG-MAN-011")
        self.assertEqual((man11.status, man11.blocking, man11.observed), (STATUS_FAIL, True, 36))
        p = Policy()
        p.size.max_aab_mb = 1.0
        rep = self.run_signed(p)
        self.assertEqual(by_rule(rep, "RG-ART-011").status, STATUS_FAIL)
        self.assertTrue(by_rule(rep, "RG-ART-011").blocking)

        p = Policy()
        p.manifest.backup_policy = "block"
        rep = self.run_signed(p)
        man4 = by_rule(rep, "RG-MAN-004")
        self.assertEqual((man4.status, man4.severity, man4.blocking), (STATUS_FAIL, "blocker", True))
        self.assertIn("backup_policy='block'", man4.message)
        p.manifest.backup_policy = "allow"
        rep = self.run_signed(p)
        self.assertEqual(by_rule(rep, "RG-MAN-004").status, STATUS_PASS)
        self.assertIn("'allow'", by_rule(rep, "RG-MAN-004").message)

        p = Policy()
        p.manifest.require_network_security_config = True
        rep = self.run_signed(p)
        self.assertEqual(by_rule(rep, "RG-MAN-009").status, STATUS_FAIL)
        self.assertTrue(by_rule(rep, "RG-MAN-009").blocking)

    def test_aab_only_track_override_and_size_for_apk(self) -> None:
        p = Policy()
        p.gate.play_aab_only = True
        p.gate.track = "internal"
        rep = run_gate(self.empty, p, artifacts=[str(SIGNED_APK)], now=NOW)
        self.assertEqual(by_rule(rep, "RG-ART-008").status, STATUS_SKIP)
        p.gate.track = "production"
        rep2 = run_gate(self.empty, p, artifacts=[str(SIGNED_APK)], now=NOW)
        art8 = by_rule(rep2, "RG-ART-008")
        self.assertEqual((art8.status, art8.blocking), (STATUS_FAIL, True))
        self.assertIn("APK was supplied", art8.message)
        rep3 = self.run_signed(p)
        self.assertEqual(by_rule(rep3, "RG-ART-008").status, STATUS_PASS)

    def test_rule_overrides_and_disabling(self) -> None:
        p = parse_policy_dict({"schema": 1, "rules": {"RG-SRC-001": "blocker", "RG-SEC-003": "off"}})
        rep = run_gate(UPSTREAM, p, artifacts=[str(SIGNED_AAB)], now=NOW)
        src1 = by_rule(rep, "RG-SRC-001")
        self.assertEqual((src1.status, src1.severity, src1.blocking), (STATUS_FAIL, "blocker", True))
        self.assertNotIn("RG-SEC-003", {f.rule_id for f in rep.findings})
        self.assertEqual(rep.disabled_rules, ["RG-SEC-003"])
        self.assertEqual(rep.summary["rules_disabled"], 1)
        self.assertEqual(rep.summary["rules_evaluated"], len(RULES) - 1)
        self.assertEqual(rep.summary["total"], len(RULES) - 1)
        self.assertEqual(rep.decision, "blocked")

    def test_fail_on_warnings(self) -> None:
        from releasegate.model import Waiver

        p = Policy()
        p.gate.fail_on_warnings = True
        p.waivers = [Waiver(rule="RG-SRC-011", reason="edge migration pending", owner="test",
                            expires="2030-01-01")]
        rep = run_gate(UPSTREAM, p, artifacts=[str(SIGNED_AAB)], now=NOW)
        self.assertEqual(rep.decision, "blocked")
        self.assertTrue(by_rule(rep, "RG-SRC-001").blocking)
        self.assertTrue(by_rule(rep, "RG-SEC-003").blocking)
        self.assertFalse(by_rule(rep, "RG-SRC-006").blocking)  # info still non-blocking
        self.assertEqual(by_rule(rep, "RG-SRC-011").status, STATUS_WAIVED)
        self.assertFalse(by_rule(rep, "RG-SRC-011").blocking)
        self.assertTrue(by_rule(rep, "RG-PLAY-002").blocking)  # upcoming warning elevated by fail_on_warnings
        self.assertEqual(rep.summary["blocking"], 3)
        self.assertTrue(any("fail_on_warnings" in r for r in rep.reasons))

    def test_permissions_and_trackers_on_fixture(self) -> None:
        p = Policy()
        p.permissions.deny = ["android.permission.QUERY_ALL_PACKAGES"]
        p.permissions.allow_only = ["android.permission.INTERNET", "android.permission.QUERY_ALL_PACKAGES",
                                    "android.permission.READ_SMS"]
        p.permissions.review_allow = ["android.permission.QUERY_ALL_PACKAGES", "android.permission.READ_SMS"]
        p.privacy.blocked_trackers = ["applovin", "admob"]
        rep = run_gate(self.empty, p, artifacts=[str(INSECURE_APK)], now=NOW)
        man7 = by_rule(rep, "RG-MAN-007")
        self.assertEqual((man7.status, man7.blocking), (STATUS_FAIL, True))
        self.assertEqual(man7.observed, ["android.permission.QUERY_ALL_PACKAGES"])
        # All permissions are in allow_only (fixture declares 3) -> pass
        self.assertEqual(by_rule(rep, "RG-MAN-008").status, STATUS_PASS)
        # Both restricted permissions are explicitly reviewed -> pass
        man6 = by_rule(rep, "RG-MAN-006")
        self.assertEqual(man6.status, STATUS_PASS)
        self.assertEqual(set(man6.details["reviewed_allowed"]), {"android.permission.QUERY_ALL_PACKAGES", "android.permission.READ_SMS"})
        sec4 = by_rule(rep, "RG-SEC-004")
        self.assertEqual(sec4.observed["applovin"]["name"], "AppLovin MAX")
        self.assertNotIn("admob", sec4.observed)
        # Removing one permission from allow_only produces an outside-allowlist failure.
        p.permissions.allow_only = ["android.permission.INTERNET"]
        rep2 = run_gate(self.empty, p, artifacts=[str(INSECURE_APK)], now=NOW)
        outside = by_rule(rep2, "RG-MAN-008").observed
        self.assertEqual(set(outside), {"android.permission.QUERY_ALL_PACKAGES", "android.permission.READ_SMS"})
        self.assertEqual(by_rule(rep2, "RG-MAN-008").status, STATUS_FAIL)

    def test_blocked_dependencies_with_globs_and_ksp(self) -> None:
        p = Policy()
        p.security.blocked_dependencies = ["com.example:*", "org.jetbrains.kotlinx:kotlinx-coroutines-core"]
        rep = run_gate(BAD_PROJECT, p, artifacts=[str(INSECURE_APK)], now=NOW)
        src7 = by_rule(rep, "RG-SRC-007")
        self.assertEqual(src7.status, STATUS_FAIL)
        matched = sorted(h["dependency"] for h in src7.details["matches"])
        self.assertEqual(matched, [
            "com.example:blocked-lib:1.0.0",
            "com.example:debug-only-tool:2.+",
            "org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0-SNAPSHOT",
        ])


class EvidenceTest(EmptyProjectMixin, unittest.TestCase):
    def test_test_report_evidence(self) -> None:
        rep_xml = self.empty / "tests.xml"
        rep_xml.write_text(JUNIT_PASS, encoding="utf-8")
        fail_xml = self.empty / "fail.xml"
        fail_xml.write_text(JUNIT_FAIL, encoding="utf-8")
        art = [str(INSECURE_APK)]
        # optional + absent -> skip
        r0 = run_gate(self.empty, Policy(), artifacts=art, now=NOW)
        self.assertEqual(by_rule(r0, "RG-EVD-001").status, STATUS_SKIP)
        # optional + provided pass -> pass
        r1 = run_gate(self.empty, Policy(), artifacts=art, test_reports=[str(rep_xml)], now=NOW)
        ev1 = by_rule(r1, "RG-EVD-001")
        self.assertEqual(ev1.status, STATUS_PASS)
        self.assertIn("2 test(s)", ev1.message)
        # optional + provided failing -> fails (evidence was supplied)
        r2 = run_gate(self.empty, Policy(), artifacts=art, test_reports=[str(fail_xml)], now=NOW)
        ev2 = by_rule(r2, "RG-EVD-001")
        self.assertEqual((ev2.status, ev2.blocking), (STATUS_FAIL, True))
        self.assertIn("S.broken [failure]: boom", ev2.observed["failed_cases"][0])
        # required + missing -> fails
        p = Policy()
        p.evidence.require_test_report = True
        r3 = run_gate(self.empty, p, artifacts=art, now=NOW)
        ev3 = by_rule(r3, "RG-EVD-001")
        self.assertEqual((ev3.status, ev3.blocking), (STATUS_FAIL, True))
        self.assertIn("no JUnit XML report", ev3.message)
        # required + satisfied -> pass
        r4 = run_gate(self.empty, p, artifacts=art, test_reports=[str(rep_xml)], now=NOW)
        self.assertEqual(by_rule(r4, "RG-EVD-001").status, STATUS_PASS)

    def test_coverage_evidence(self) -> None:
        cov85 = self.empty / "jacoco85.xml"
        cov85.write_text(JACOCO_85, encoding="utf-8")
        cov50 = self.empty / "jacoco50.xml"
        cov50.write_text(JACOCO_50, encoding="utf-8")
        art = [str(INSECURE_APK)]
        p = Policy()
        p.evidence.require_coverage = True
        p.evidence.min_coverage_percent = 80.0
        missing = run_gate(self.empty, p, artifacts=art, now=NOW)
        self.assertEqual(by_rule(missing, "RG-EVD-002").status, STATUS_FAIL)
        passed = run_gate(self.empty, p, artifacts=art, coverage_reports=[str(cov85)], now=NOW)
        ev = by_rule(passed, "RG-EVD-002")
        self.assertEqual(ev.status, STATUS_PASS)
        self.assertEqual(ev.observed, 85.0)
        low = run_gate(self.empty, p, artifacts=art, coverage_reports=[str(cov50)], now=NOW)
        ev_low = by_rule(low, "RG-EVD-002")
        self.assertEqual((ev_low.status, ev_low.blocking, ev_low.observed), (STATUS_FAIL, True, 50.0))
        # Optional coverage absent -> skip; optional threshold can be customised.
        p2 = Policy()
        r_opt = run_gate(self.empty, p2, artifacts=art, now=NOW)
        self.assertEqual(by_rule(r_opt, "RG-EVD-002").status, STATUS_SKIP)
        p2.evidence.min_coverage_percent = 95.0
        r_high = run_gate(self.empty, p2, artifacts=art, coverage_reports=[str(cov85)], now=NOW)
        self.assertEqual(by_rule(r_high, "RG-EVD-002").status, STATUS_FAIL)

    def test_mapping_evidence(self) -> None:
        art = [str(INSECURE_APK)]
        good = self.empty / "mapping.txt"
        good.write_text(MAPPING_VALID, encoding="utf-8")
        p = Policy()
        p.evidence.require_mapping = True
        missing = run_gate(self.empty, p, artifacts=art, now=NOW)
        ev_missing = by_rule(missing, "RG-EVD-003")
        self.assertEqual((ev_missing.status, ev_missing.blocking), (STATUS_FAIL, True))
        passed = run_gate(self.empty, p, artifacts=art, mapping=str(good), now=NOW)
        ev_pass = by_rule(passed, "RG-EVD-003")
        self.assertEqual(ev_pass.status, STATUS_PASS)
        self.assertEqual(ev_pass.observed["class_mappings"], 2)
        # optional + absent -> skip; explicit invalid path fails even when optional.
        r_opt = run_gate(self.empty, Policy(), artifacts=art, now=NOW)
        self.assertEqual(by_rule(r_opt, "RG-EVD-003").status, STATUS_SKIP)
        r_bad = run_gate(self.empty, Policy(), artifacts=art, mapping=str(self.empty / "nope.txt"), now=NOW)
        self.assertEqual(by_rule(r_bad, "RG-EVD-003").status, STATUS_FAIL)
        bad_content = self.empty / "bad-mapping.txt"
        bad_content.write_text("garbage\n", encoding="utf-8")
        r_bad2 = run_gate(self.empty, Policy(), artifacts=art, mapping=str(bad_content), now=NOW)
        self.assertEqual(by_rule(r_bad2, "RG-EVD-003").status, STATUS_FAIL)

    def _approval(self, **overrides):
        base = {
            "schema": 1,
            "approver": "release-manager@example.com",
            "approved_at": (NOW - timedelta(hours=4)).isoformat().replace("+00:00", "Z"),
            "track": "production",
            "artifact_sha256": [sha_of(INSECURE_APK)],
            "smoke_tests": {
                "passed": True,
                "performed_at": (NOW - timedelta(hours=5)).isoformat().replace("+00:00", "Z"),
                "by": "qa-oncall@example.com",
            },
            "rollback_plan": "Halt staged rollout in Play Console and re-promote the previous production release.",
        }
        base.update(overrides)
        self._approval_seq = getattr(self, "_approval_seq", 0) + 1
        path = self.empty / f"release-evidence-{self._approval_seq}.json"
        path.write_text(json.dumps(base), encoding="utf-8")
        return path

    def test_release_approval_and_smoke_rollback(self) -> None:
        art = [str(INSECURE_APK)]
        p = Policy()
        p.evidence.require_release_approval = True
        # Required + missing
        r_missing = run_gate(self.empty, p, artifacts=art, now=NOW)
        ev4 = by_rule(r_missing, "RG-EVD-004")
        self.assertEqual((ev4.status, ev4.blocking), (STATUS_FAIL, True))
        self.assertEqual(by_rule(r_missing, "RG-EVD-005").status, STATUS_SKIP)
        # Valid evidence
        ev_path = self._approval()
        r_ok = run_gate(self.empty, p, artifacts=art, release_evidence=str(ev_path), now=NOW)
        ev4_ok = by_rule(r_ok, "RG-EVD-004")
        self.assertEqual(ev4_ok.status, STATUS_PASS)
        self.assertIn("release-manager@example.com", ev4_ok.message)
        ev5_ok = by_rule(r_ok, "RG-EVD-005")
        self.assertEqual(ev5_ok.status, STATUS_PASS)
        self.assertIn("qa-oncall@example.com", ev5_ok.message)
        # Stale approval + wrong track + uncovered digest
        stale = self._approval(
            approved_at=(NOW - timedelta(hours=100)).isoformat().replace("+00:00", "Z"),
            track="beta",
            artifact_sha256=["00" * 32],
        )
        r_bad = run_gate(self.empty, p, artifacts=art, release_evidence=str(stale), now=NOW)
        ev4_bad = by_rule(r_bad, "RG-EVD-004")
        self.assertEqual((ev4_bad.status, ev4_bad.blocking), (STATUS_FAIL, True))
        issues = " | ".join(ev4_bad.observed["issues"])
        self.assertIn("stale", issues)
        self.assertIn("track must match gate.track 'production'", issues)
        self.assertIn("does not cover supplied artifact digest", issues)
        # Future approval
        future = self._approval(approved_at=(NOW + timedelta(hours=2)).isoformat().replace("+00:00", "Z"))
        r_future = run_gate(self.empty, p, artifacts=art, release_evidence=str(future), now=NOW)
        self.assertIn("future", " ".join(by_rule(r_future, "RG-EVD-004").observed["issues"]))
        # Bad smoke tests and rollback
        bad_smoke = self._approval(
            smoke_tests={"passed": False, "performed_at": "not-a-date", "by": ""},
            rollback_plan="",
        )
        r_smoke = run_gate(self.empty, p, artifacts=art, release_evidence=str(bad_smoke), now=NOW)
        self.assertEqual(by_rule(r_smoke, "RG-EVD-004").status, STATUS_PASS)  # approval itself was valid
        ev5_bad = by_rule(r_smoke, "RG-EVD-005")
        self.assertEqual((ev5_bad.status, ev5_bad.blocking), (STATUS_FAIL, True))
        self.assertEqual(len(ev5_bad.observed["issues"]), 4)
        # Bad JSON with required flag
        bad_json = self.empty / "bad-evidence.json"
        bad_json.write_text("{broken", encoding="utf-8")
        r_badjson = run_gate(self.empty, p, artifacts=art, release_evidence=str(bad_json), now=NOW)
        self.assertEqual(by_rule(r_badjson, "RG-EVD-004").status, STATUS_FAIL)
        self.assertEqual(by_rule(r_badjson, "RG-EVD-005").status, STATUS_SKIP)
        # Optional flag + no evidence -> skip; optional + supplied invalid evidence -> fails.
        r_opt = run_gate(self.empty, Policy(), artifacts=art, now=NOW)
        self.assertEqual(by_rule(r_opt, "RG-EVD-004").status, STATUS_SKIP)
        self.assertEqual(by_rule(r_opt, "RG-EVD-005").status, STATUS_SKIP)
        r_invalid_opt = run_gate(self.empty, Policy(), artifacts=art, release_evidence=str(stale), now=NOW)
        self.assertEqual(by_rule(r_invalid_opt, "RG-EVD-004").status, STATUS_FAIL)
        # Schema wrong
        wrong_schema = self._approval(schema=2)
        r_schema = run_gate(self.empty, p, artifacts=art, release_evidence=str(wrong_schema), now=NOW)
        self.assertIn("schema must be 1", " ".join(by_rule(r_schema, "RG-EVD-004").observed["issues"]))


class WaiverTest(unittest.TestCase):
    def test_valid_waiver_suppresses_finding(self) -> None:
        from releasegate.model import Waiver

        p = Policy()
        p.waivers = [
            Waiver(rule="RG-SRC-001", reason="R8 rollout tracked APP-123", owner="release-captain@example.com",
                   expires="2027-01-31"),
            Waiver(rule="RG-SRC-011", reason="Edge-to-edge migration tracked UI-77", owner="release-captain@example.com",
                   expires="2027-03-31"),
        ]
        rep = run_gate(UPSTREAM, p, artifacts=[str(SIGNED_AAB)], now=NOW)
        src1 = by_rule(rep, "RG-SRC-001")
        self.assertEqual(src1.status, STATUS_WAIVED)
        self.assertFalse(src1.blocking)
        self.assertEqual(src1.waiver["owner"], "release-captain@example.com")
        self.assertEqual(src1.waiver["expires"], "2027-01-31")
        self.assertIn("R8 rollout tracked APP-123", src1.waiver["reason"])
        self.assertEqual(by_rule(rep, "RG-SRC-011").status, STATUS_WAIVED)
        self.assertEqual(by_rule(rep, "RG-EVD-006").status, STATUS_PASS)
        self.assertEqual(rep.summary["waived"], 2)
        self.assertEqual(rep.decision, "pass")
        self.assertEqual(rep.waivers[0]["rule"], "RG-SRC-001")

    def test_expired_and_malformed_waivers_fail_even_when_rule_passes(self) -> None:
        from releasegate.model import Waiver

        p = Policy()
        p.waivers = [Waiver(rule="RG-SRC-001", reason="expired test", owner="owner", expires="2026-12-18")]
        rep = run_gate(UPSTREAM, p, artifacts=[str(SIGNED_AAB)], now=NOW)
        ev6 = by_rule(rep, "RG-EVD-006")
        self.assertEqual((ev6.status, ev6.blocking), (STATUS_FAIL, True))
        self.assertIn("expired on 2026-12-18", ev6.message)
        self.assertEqual(by_rule(rep, "RG-SRC-001").status, STATUS_FAIL)  # invalid waiver did not apply
        self.assertEqual(rep.decision, "blocked")

        p = Policy()
        p.waivers = [
            Waiver(rule="RG-NOPE-999", reason="", owner="", expires="31/12/2026"),
            Waiver(rule="RG-SRC-003", reason="trying to waive hard blocker", owner="owner", expires="2030-01-01"),
            Waiver(rule="RG-SRC-001", reason="bad digest", owner="owner", expires="2030-01-01", artifact_sha256="xyz"),
            Waiver(rule="", reason="", owner="", expires=""),
        ]
        rep_bad = run_gate(UPSTREAM, p, artifacts=[str(SIGNED_AAB)], now=NOW)
        ev6_bad = by_rule(rep_bad, "RG-EVD-006")
        self.assertEqual(ev6_bad.status, STATUS_FAIL)
        joined = " | ".join(ev6_bad.observed["issues"])
        self.assertIn("unknown rule ID 'RG-NOPE-999'", joined)
        self.assertIn("unwaivable_rules", joined)
        self.assertIn("artifact_sha256 must be a 64-character", joined)
        self.assertIn("missing 'rule'", joined)
        self.assertEqual(len(ev6_bad.observed["issues"]), 4)
        # No waiver is valid, so warnings stay warnings and EVD-006 blocks.
        self.assertEqual(by_rule(rep_bad, "RG-SRC-001").status, STATUS_FAIL)
        self.assertTrue(ev6_bad.blocking)

    def test_digest_scoped_waiver(self) -> None:
        from releasegate.model import Waiver

        with tempfile.TemporaryDirectory() as td:
            empty = Path(td)
            digest = sha_of(SIGNED_AAB)
            p = Policy()
            p.waivers = [Waiver(rule="RG-SEC-003", reason="localhost string in third-party library", owner="security@example.com",
                                expires="2027-06-30", artifact_sha256=digest)]
            rep = run_gate(empty, p, artifacts=[str(SIGNED_AAB)], now=NOW)
            sec3 = by_rule(rep, "RG-SEC-003")
            self.assertEqual(sec3.status, STATUS_WAIVED)
            self.assertEqual(by_rule(rep, "RG-EVD-006").status, STATUS_PASS)
            self.assertEqual(rep.decision, "pass")

            p.waivers = [Waiver(rule="RG-SEC-003", reason="wrong artifact digest", owner="security@example.com",
                                expires="2027-06-30", artifact_sha256="00" * 32)]
            rep2 = run_gate(empty, p, artifacts=[str(SIGNED_AAB)], now=NOW)
            self.assertEqual(by_rule(rep2, "RG-SEC-003").status, STATUS_FAIL)
            # The waiver itself is well-formed and unexpired, so EVD-006 passes but nothing was waived.
            self.assertEqual(by_rule(rep2, "RG-EVD-006").status, STATUS_PASS)
            self.assertEqual(rep2.summary["waived"], 0)

    def test_unwaivable_list_is_configurable(self) -> None:
        from releasegate.model import Waiver

        with tempfile.TemporaryDirectory() as td:
            empty = Path(td)
            p = Policy()
            p.gate.unwaivable_rules = []
            p.waivers = [Waiver(rule="RG-ART-004", reason="temporary signing bootstrap", owner="release-captain@example.com",
                                expires="2027-01-15")]
            rep = run_gate(empty, p, artifacts=[str(UNSIGNED_AAB)], now=NOW)
            art4 = by_rule(rep, "RG-ART-004")
            self.assertEqual(art4.status, STATUS_WAIVED)
            self.assertEqual(by_rule(rep, "RG-EVD-006").status, STATUS_PASS)
            self.assertEqual(rep.decision, "pass")


class ScenarioRegressionTest(unittest.TestCase):
    """Regression tests for real-world release scenarios: version code reuse vs Play and edge-to-edge."""

    def _copy_good(self, tmp: str) -> Path:
        dest = Path(tmp) / "good-copy"
        shutil.copytree(GOOD_PROJECT, dest)
        return dest

    def test_version_code_must_be_newer_than_last_published(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty = Path(td)
            # Scenario 1: Play already has versionCode 1 (or 408); branch/artifact still has the same code.
            policy = Policy()
            policy.android.last_published_version_code = 1
            rep_equal = run_gate(empty, policy, artifacts=[str(SIGNED_AAB)], now=NOW)
            self.assertEqual((rep_equal.decision, rep_equal.exit_code), ("blocked", 1))
            art16 = by_rule(rep_equal, "RG-ART-016")
            self.assertEqual((art16.status, art16.severity, art16.blocking), (STATUS_FAIL, "blocker", True))
            self.assertIn("Packaged versionCode 1 is not greater than the last published versionCode 1", art16.message)
            self.assertIn("at least 2", art16.message)
            self.assertEqual((art16.observed, art16.expected), (1, "> 1"))
            self.assertEqual({f.rule_id for f in rep_equal.findings if f.blocking}, {"RG-ART-016"})
            self.assertEqual(rep_equal.summary["blockers"], 1, "source/artifact rules are skipped in artifact-only mode")

            policy.android.last_published_version_code = 408
            rep_408 = run_gate(empty, policy, artifacts=[str(SIGNED_AAB)], now=NOW)
            art16b = by_rule(rep_408, "RG-ART-016")
            self.assertEqual(art16b.status, STATUS_FAIL)
            self.assertIn("not greater than the last published versionCode 408", art16b.message)
            self.assertIn("at least 409", art16b.message)
            self.assertEqual(art16b.details["minimum_next_version_code"], 409)

            policy.android.last_published_version_code = 0
            rep_ok = run_gate(empty, policy, artifacts=[str(SIGNED_AAB)], now=NOW)
            art16c = by_rule(rep_ok, "RG-ART-016")
            self.assertEqual(art16c.status, STATUS_PASS)
            self.assertIn("versionCode 1 is newer than the last published versionCode 0", art16c.message)
            self.assertEqual(rep_ok.decision, "pass")

            # Fixture artifact versionCode 1 also fails against a simulated live 408.
            policy.android.last_published_version_code = 408
            rep_fixture = run_gate(empty, policy, artifacts=[str(INSECURE_APK)], now=NOW)
            self.assertEqual(by_rule(rep_fixture, "RG-ART-016").status, STATUS_FAIL)

    def test_edge_to_edge_opt_out_blocks_and_debug_overlay_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = self._copy_good(td)
            themes = proj / "app/src/main/res/values/themes.xml"
            themes.write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                "<resources>\n"
                '    <style name="Theme.ReleaseGateGood" parent="android:Theme.Material.Light.NoActionBar">\n'
                '        <item name="android:windowOptOutEdgeToEdgeEnforcement">true</item>\n'
                "    </style>\n"
                "</resources>\n",
                encoding="utf-8",
            )
            rep = run_gate(proj, Policy(), source_only=True, now=NOW)
            self.assertEqual(rep.decision, "blocked")
            src10 = by_rule(rep, "RG-SRC-010")
            self.assertEqual((src10.status, src10.severity, src10.blocking), (STATUS_FAIL, "blocker", True))
            self.assertIn("windowOptOutEdgeToEdgeEnforcement=true", src10.message)
            self.assertIn("Theme.ReleaseGateGood", src10.message)
            self.assertEqual(len(src10.observed), 1)
            self.assertEqual(src10.observed[0]["style"], "Theme.ReleaseGateGood")
            self.assertEqual(by_rule(rep, "RG-SRC-011").status, STATUS_PASS)
            self.assertEqual({f.rule_id for f in rep.findings if f.blocking}, {"RG-SRC-010"})
            self.assertIn("Edge-to-edge concept: release theme opts out via", "\n".join(rep.concept_insights))
            self.assertEqual(len(rep.project_profile["edge_to_edge"]["opt_out"]), 1)
            assert_all_rules_recorded(self, rep)

            # An opt-out in a debug-only overlay must not fail the release rule.
            themes.write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n'
                '    <style name="Theme.ReleaseGateGood" parent="android:Theme.Material.Light.NoActionBar" />\n'
                "</resources>\n", encoding="utf-8",
            )
            debug_themes = proj / "app/src/debug/res/values/themes.xml"
            debug_themes.parent.mkdir(parents=True)
            debug_themes.write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n'
                '    <style name="Theme.ReleaseGateGood" parent="android:Theme.Material.Light.NoActionBar">\n'
                '        <item name="android:windowOptOutEdgeToEdgeEnforcement">true</item>\n'
                "    </style>\n</resources>\n", encoding="utf-8",
            )
            rep2 = run_gate(proj, Policy(), source_only=True, now=NOW)
            self.assertEqual(by_rule(rep2, "RG-SRC-010").status, STATUS_PASS)
            self.assertEqual(rep2.project_profile["edge_to_edge"]["values_xml_scanned"], 1)
            self.assertEqual(rep2.decision, "pass")

    def test_missing_edge_to_edge_handling_blocks_and_target_sdk_cross_platform_skips(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = self._copy_good(td)
            activity = proj / "app/src/main/java/com/debk007/template/MainActivity.kt"
            activity.write_text(
                "package com.debk007.template\n\n"
                "import android.os.Bundle\n"
                "import androidx.activity.ComponentActivity\n\n"
                "class MainActivity : ComponentActivity() {\n"
                "    override fun onCreate(savedInstanceState: Bundle?) {\n"
                "        super.onCreate(savedInstanceState)\n"
                "        setContentView(android.R.layout.simple_list_item_1)\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            rep = run_gate(proj, Policy(), source_only=True, now=NOW)
            self.assertEqual(rep.decision, "blocked")
            src11 = by_rule(rep, "RG-SRC-011")
            self.assertEqual((src11.status, src11.severity, src11.blocking), (STATUS_FAIL, "blocker", True))
            self.assertIn("No edge-to-edge/window-insets handling signals found", src11.message)
            self.assertIn("source targetSdk 36", src11.message)
            self.assertIn("scanned 1 Kotlin/Java file(s)", src11.message)
            self.assertEqual({f.rule_id for f in rep.findings if f.blocking}, {"RG-SRC-011"})
            self.assertEqual(by_rule(rep, "RG-SRC-010").status, STATUS_PASS)
            self.assertIn("Edge-to-edge concept: no edge-to-edge/window-insets handling signals were found",
                          "\n".join(rep.concept_insights))
            assert_all_rules_recorded(self, rep)

            # Adding an insets-handling signal (Modifier.systemBarsPadding / enableEdgeToEdge / Scaffold) resolves it.
            activity.write_text(
                "package com.debk007.template\n\n"
                "import android.os.Bundle\n"
                "import androidx.activity.ComponentActivity\n"
                "import androidx.activity.enableEdgeToEdge\n\n"
                "class MainActivity : ComponentActivity() {\n"
                "    override fun onCreate(savedInstanceState: Bundle?) {\n"
                "        super.onCreate(savedInstanceState)\n"
                "        enableEdgeToEdge()\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            rep_fixed = run_gate(proj, Policy(), source_only=True, now=NOW)
            self.assertEqual(by_rule(rep_fixed, "RG-SRC-011").status, STATUS_PASS)
            self.assertEqual(rep_fixed.decision, "pass")

            # targetSdk below 35 (before Android 15 enforcement) skips the insets-handling rule.
            gradle = proj / "app/build.gradle.kts"
            gradle.write_text(gradle.read_text(encoding="utf-8").replace("targetSdk = 36", "targetSdk = 34"), encoding="utf-8")
            activity.write_text(
                "package com.debk007.template\n"
                "import androidx.activity.ComponentActivity\n"
                "class MainActivity : ComponentActivity()\n",
                encoding="utf-8",
            )
            rep_34 = run_gate(proj, Policy(), source_only=True, now=NOW)
            src11_34 = by_rule(rep_34, "RG-SRC-011")
            self.assertEqual(src11_34.status, STATUS_SKIP)
            self.assertIn("below 35", src11_34.message)
            self.assertEqual(rep_34.decision, "pass")

            # Flutter/cross-platform projects are skipped for the native insets rule.
            (proj / "pubspec.yaml").write_text("name: fixture\nflutter:\n  sdk: flutter\n", encoding="utf-8")
            (proj / "android").mkdir()
            rep_flutter = run_gate(proj, Policy(), source_only=True, now=NOW)
            src11_flutter = by_rule(rep_flutter, "RG-SRC-011")
            self.assertEqual(src11_flutter.status, STATUS_SKIP)
            self.assertIn("Cross-platform project (Flutter", src11_flutter.message)

    def test_checked_in_demo_policies_waive_edge_to_edge_for_upstream_artifact(self) -> None:
        policy = load_policy(ROOT / "examples" / "releasegate.toml")
        rep = run_gate(UPSTREAM, policy, artifacts=[str(SIGNED_AAB)], now=NOW)
        self.assertEqual(rep.decision, "pass")
        src11 = by_rule(rep, "RG-SRC-011")
        self.assertEqual(src11.status, STATUS_WAIVED)
        self.assertEqual(src11.waiver["owner"], "release-captain@example.com")
        self.assertEqual(rep.summary["waived"], 1)
        self.assertEqual(by_rule(rep, "RG-EVD-006").status, STATUS_PASS)
        self.assertEqual(rep.summary["blockers"], 0)


if __name__ == "__main__":
    unittest.main()
