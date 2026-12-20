"""Tests for the Google Play policy / technical quality checks (RG-PLAY-001..007)."""

from __future__ import annotations

import copy
import json
import shutil
import sys
import tempfile
import unittest
import zipfile
from datetime import date, datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from releasegate.engine import run_gate  # noqa: E402
from releasegate.model import STATUS_FAIL, STATUS_PASS, STATUS_SKIP  # noqa: E402
from releasegate.play_policy import (  # noqa: E402
    ATTESTATION_AREAS,
    BLOCK_STORE_INTEGRATION_CUTOFF,
    DEX_OPTIMIZATION_EFFECTIVE_DATE,
    MEMORY_OPTIMIZATION_EFFECTIVE_DATE,
    PLAY_DEVELOPER_POLICY_URL,
    PLAY_POLICY_REQUIREMENTS,
    PLAY_TECH_QUALITY_URL,
    ZERO_TAP_SIGN_IN_EFFECTIVE_DATE,
    memory_bitmap_limit_mb,
    memory_rss_limit_mb,
    required_attestation_areas,
)
from releasegate.policy import Policy, load_policy  # noqa: E402
from releasegate.rules import RULES_BY_ID  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
ARTIFACTS = ROOT / "examples" / "artifacts"
GOOD_PROJECT = FIXTURES / "good-project"
INSECURE_APK = FIXTURES / "insecure-debug.apk"
SIGNED_AAB = ARTIFACTS / "upstream-release-signed.aab"
PLAY_POLICY_EXAMPLE = ROOT / "examples" / "evidence" / "play-policy.json"

NOW = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)  # before all upcoming dates
AFTER_DEX_MEMORY = datetime(2027, 2, 16, 12, 0, 0, tzinfo=timezone.utc)
AFTER_ZERO_TAP = datetime(2027, 4, 2, 12, 0, 0, tzinfo=timezone.utc)


def by_rule(report, rule_id: str):
    matches = [f for f in report.findings if f.rule_id == rule_id]
    if len(matches) != 1:
        raise AssertionError(f"Expected one finding for {rule_id}, got {len(matches)}")
    return matches[0]


def example_policy_data() -> dict:
    return json.loads(PLAY_POLICY_EXAMPLE.read_text(encoding="utf-8"))


class PlayBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.empty = self.tmp / "empty-project"
        self.empty.mkdir()
        self.addCleanup(self._tmp.cleanup)
        self._seq = 0

    def write_json(self, data) -> str:
        self._seq += 1
        path = self.tmp / f"evidence-{self._seq}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def gate(self, *, policy: Policy | None = None, artifacts: list[str] | None = None,
             project: Path | None = None, play_policy: str | None = None,
             now: datetime = NOW, source_only: bool = False):
        return run_gate(
            project or self.empty, policy or Policy(), artifacts=artifacts or [], source_only=source_only,
            play_policy=play_policy, now=now,
        )


class PlayMetadataTest(unittest.TestCase):
    def test_metadata_and_threshold_tables(self) -> None:
        self.assertEqual(DEX_OPTIMIZATION_EFFECTIVE_DATE, date(2027, 2, 15))
        self.assertEqual(MEMORY_OPTIMIZATION_EFFECTIVE_DATE, date(2027, 2, 15))
        self.assertEqual(ZERO_TAP_SIGN_IN_EFFECTIVE_DATE, date(2027, 4, 1))
        self.assertEqual(BLOCK_STORE_INTEGRATION_CUTOFF, date(2026, 9, 30))

        # Apps vs games memory thresholds (MiB) from the Product Requirements page.
        self.assertEqual(memory_rss_limit_mb("app", "foreground", 4), 2048.0)
        self.assertEqual(memory_rss_limit_mb("app", "foreground", 6), 2304.0)
        self.assertEqual(memory_rss_limit_mb("app", "foreground", 16), 4352.0)
        self.assertEqual(memory_rss_limit_mb("app", "user_perceived_service", 4), 1024.0)
        self.assertEqual(memory_rss_limit_mb("app", "background", 12), 1792.0)
        self.assertEqual(memory_rss_limit_mb("game", "foreground", 4), 2304.0)
        self.assertEqual(memory_rss_limit_mb("game", "foreground", 16), 5120.0)
        self.assertEqual(memory_rss_limit_mb("game", "background", 12), 3.2 * 1024.0)
        self.assertEqual(memory_rss_limit_mb("app", "background", 16), 2048.0)
        self.assertIsNone(memory_rss_limit_mb("app", "cached", 8))
        self.assertIsNone(memory_rss_limit_mb("app", "foreground", 2))
        self.assertIsNone(memory_bitmap_limit_mb("foreground"))
        self.assertEqual(memory_bitmap_limit_mb("user_perceived_service"), 200.0)
        self.assertEqual(memory_bitmap_limit_mb("background"), 200.0)
        self.assertEqual(memory_bitmap_limit_mb("cached"), 400.0)

        self.assertEqual(len(ATTESTATION_AREAS), 14)
        self.assertEqual(len(required_attestation_areas(["ads"], "general")), 1)
        self.assertEqual(required_attestation_areas(["ads"], "children"), ["ads", "families"])
        self.assertEqual(required_attestation_areas(["ads", "families"], "mixed"), ["ads", "families"])
        for requirement in PLAY_POLICY_REQUIREMENTS:
            for rule_id in requirement["rules"]:
                self.assertIn(rule_id, RULES_BY_ID, requirement["id"])
        self.assertTrue(any(r["id"] == "dex-code-optimization" for r in PLAY_POLICY_REQUIREMENTS))
        play_rules = [r for r in RULES_BY_ID.values() if r.id.startswith("RG-PLAY-")]
        self.assertEqual(len(play_rules), 7)
        self.assertTrue(all(r.category == "play-policy" for r in play_rules))

    def test_report_includes_play_policy_overview(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rep = run_gate(Path(td), Policy(), artifacts=[str(INSECURE_APK)], now=NOW)
            data = rep.to_dict()
            overview = data["play_policy"]
            self.assertEqual(len(overview["sources"]), 4)
            self.assertIn(PLAY_TECH_QUALITY_URL, [s["url"] for s in overview["sources"]])
            self.assertIn(PLAY_DEVELOPER_POLICY_URL, [s["url"] for s in overview["sources"]])
            req_ids = {r["id"] for r in overview["requirements"]}
            self.assertIn("64-bit", req_ids)
            self.assertIn("memory-usage-optimization", req_ids)
            self.assertIn("zero-tap-sign-in", req_ids)
            self.assertEqual(data["policy"]["effective"]["play_policy"]["app_type"], "app")
            # policy metadata present on findings
            art2 = [f for f in rep.findings if f.rule_id == "RG-PLAY-002"][0]
            self.assertIn("policy", art2.details)
            self.assertEqual(art2.details["policy"]["url"], "https://support.google.com/googleplay/android-developer/answer/18852573?hl=en")


class Play64BitTest(PlayBase):
    def _apk_with_libs(self, lib_entries: list[str]) -> str:
        """Copy the fixture APK but replace lib/ entries with the requested ABI paths."""
        dest = self.tmp / f"variant-{self._seq}.apk"
        self._seq += 1
        with zipfile.ZipFile(INSECURE_APK) as zin, zipfile.ZipFile(dest, "w") as zout:
            payload = b""
            for info in zin.infolist():
                if info.filename.startswith("lib/"):
                    payload = zin.read(info)
            for info in zin.infolist():
                if info.filename.startswith("lib/"):
                    continue
                zi = zipfile.ZipInfo(info.filename, date_time=(1981, 1, 1, 0, 0, 0))
                zi.compress_type = info.compress_type
                zout.writestr(zi, zin.read(info))
            for entry in lib_entries:
                zi = zipfile.ZipInfo(entry, date_time=(1981, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED
                zout.writestr(zi, payload)
        return str(dest)

    def test_32bit_without_64bit_fails(self) -> None:
        apk = self._apk_with_libs(["lib/armeabi-v7a/libold.so"])
        rep = self.gate(artifacts=[apk])
        f = by_rule(rep, "RG-PLAY-001")
        self.assertEqual((f.status, f.severity, f.blocking), (STATUS_FAIL, "blocker", True))
        self.assertIn("arm64-v8a (required alongside armeabi-v7a)", f.message)
        self.assertEqual(f.observed["abis"], ["armeabi-v7a"])
        self.assertEqual(f.details["policy"]["url"], PLAY_TECH_QUALITY_URL)

        apk_x86 = self._apk_with_libs(["lib/x86/libold.so"])
        f2 = by_rule(self.gate(artifacts=[apk_x86]), "RG-PLAY-001")
        self.assertEqual(f2.status, STATUS_FAIL)
        self.assertIn("x86_64 (required alongside x86)", f2.message)

        both_32 = self._apk_with_libs(["lib/armeabi-v7a/libold.so", "lib/x86/libold.so"])
        f3 = by_rule(self.gate(artifacts=[both_32]), "RG-PLAY-001")
        self.assertEqual(f3.status, STATUS_FAIL)
        self.assertIn("arm64-v8a", f3.message)
        self.assertIn("x86_64", f3.message)

    def test_64bit_counterpart_passes(self) -> None:
        apk = self._apk_with_libs(["lib/armeabi-v7a/libold.so", "lib/arm64-v8a/libold.so"])
        f = by_rule(self.gate(artifacts=[apk]), "RG-PLAY-001")
        self.assertEqual((f.status, f.blocking), (STATUS_PASS, False))
        self.assertIn("arm64-v8a, armeabi-v7a", f.message)

        apk_64 = self._apk_with_libs(["lib/arm64-v8a/libold.so", "lib/x86_64/libold.so"])
        f2 = by_rule(self.gate(artifacts=[apk_64]), "RG-PLAY-001")
        self.assertEqual(f2.status, STATUS_PASS)

        apk_both = self._apk_with_libs(["lib/armeabi-v7a/libold.so", "lib/arm64-v8a/libold.so",
                                        "lib/x86/libold.so", "lib/x86_64/libold.so"])
        self.assertEqual(by_rule(self.gate(artifacts=[apk_both]), "RG-PLAY-001").status, STATUS_PASS)

    def test_no_native_libraries_passes_as_not_applicable(self) -> None:
        apk = self._apk_with_libs([])
        f = by_rule(self.gate(artifacts=[apk]), "RG-PLAY-001")
        self.assertEqual(f.status, STATUS_PASS)
        self.assertIn("No native libraries", f.message)


class PlayDexOptimizationTest(PlayBase):
    def test_small_dex_below_threshold_passes(self) -> None:
        policy = Policy()
        policy.play_policy.enforce_upcoming = True
        f = by_rule(self.gate(policy=policy, artifacts=[str(INSECURE_APK)]), "RG-PLAY-002")
        self.assertEqual(f.status, STATUS_PASS)
        self.assertIn("within the 10 MB threshold for apps", f.message)

    def test_large_dex_without_metrics_is_upcoming_warning_then_blocker(self) -> None:
        # 24.36 MiB uncompressed DEX > 10 MB app threshold, no dex_optimization metrics.
        rep = self.gate(artifacts=[str(SIGNED_AAB)])
        f = by_rule(rep, "RG-PLAY-002")
        self.assertEqual((f.status, f.severity, f.blocking), (STATUS_FAIL, "warning", False))
        self.assertEqual((f.observed["dex_size_mb"], f.observed["metrics"]), (24.36, None))
        self.assertIn("exceeds the 10 MB threshold for apps", f.message)
        self.assertIn("upcoming requirement effective 2027-02-15", f.message)
        self.assertEqual(rep.decision, "pass")  # warning-only before the enforcement date

        policy = Policy()
        policy.play_policy.enforce_upcoming = True
        rep2 = self.gate(policy=policy, artifacts=[str(SIGNED_AAB)])
        f2 = by_rule(rep2, "RG-PLAY-002")
        self.assertEqual((f2.status, f2.severity, f2.blocking), (STATUS_FAIL, "blocker", True))
        self.assertEqual([x.rule_id for x in rep2.findings if x.blocking], ["RG-PLAY-002"])
        self.assertEqual(rep2.decision, "blocked")

        rep3 = self.gate(artifacts=[str(SIGNED_AAB)], now=AFTER_DEX_MEMORY)
        f3 = by_rule(rep3, "RG-PLAY-002")
        self.assertEqual((f3.status, f3.severity, f3.blocking), (STATUS_FAIL, "blocker", True))
        self.assertIn("enforced since 2027-02-15", f3.message)

    def test_metrics_pass_and_fail(self) -> None:
        good_metrics = {"obfuscation_percent": 30.0, "optimization_percent": 26.5, "shrinking_percent": 25.0}
        policy = Policy()
        policy.play_policy.enforce_upcoming = True
        rep = self.gate(policy=policy, artifacts=[str(SIGNED_AAB)],
                        play_policy=self.write_json({"schema": 1, "dex_optimization": good_metrics}))
        f = by_rule(rep, "RG-PLAY-002")
        self.assertEqual(f.status, STATUS_PASS)
        self.assertEqual(f.observed["metrics"], good_metrics)
        self.assertIn("obfuscation_percent=30%", f.message)

        bad_metrics = {"obfuscation_percent": 12.0, "optimization_percent": 30.0, "shrinking_percent": None}
        rep_warn = self.gate(artifacts=[str(SIGNED_AAB)],
                             play_policy=self.write_json({"schema": 1, "dex_optimization": bad_metrics}))
        fw = by_rule(rep_warn, "RG-PLAY-002")
        self.assertEqual((fw.status, fw.severity, fw.blocking), (STATUS_FAIL, "warning", False))
        self.assertIn("obfuscation_percent=12% (<25%)", fw.message)
        self.assertEqual(fw.observed["failing"], {"obfuscation_percent": 12.0})

        rep_block = self.gate(policy=policy, artifacts=[str(SIGNED_AAB)],
                              play_policy=self.write_json({"schema": 1, "dex_optimization": bad_metrics}))
        self.assertEqual((by_rule(rep_block, "RG-PLAY-002").status, by_rule(rep_block, "RG-PLAY-002").blocking),
                         (STATUS_FAIL, True))

        # Explicit rule override always wins over upcoming-date logic.
        policy_override = Policy()
        policy_override.play_policy.enforce_upcoming = True
        policy_override.rule_overrides["RG-PLAY-002"] = "warning"
        rep_ov = self.gate(policy=policy_override, artifacts=[str(SIGNED_AAB)], now=AFTER_DEX_MEMORY)
        fo = by_rule(rep_ov, "RG-PLAY-002")
        self.assertEqual((fo.status, fo.severity, fo.blocking), (STATUS_FAIL, "warning", False))

    def test_invalid_metrics_and_app_type(self) -> None:
        rep_bad = self.gate(artifacts=[str(SIGNED_AAB)],
                            play_policy=self.write_json({"schema": 1, "dex_optimization": {
                                "obfuscation_percent": "lots", "optimization_percent": -1, "shrinking_percent": 140}}))
        fb = by_rule(rep_bad, "RG-PLAY-002")
        self.assertEqual(fb.status, STATUS_FAIL)
        self.assertIn("must be a number between 0 and 100", fb.message)

        rep_empty = self.gate(artifacts=[str(SIGNED_AAB)],
                              play_policy=self.write_json({"schema": 1, "dex_optimization": {}}))
        self.assertIn("no obfuscation_percent, optimization_percent or shrinking_percent values", by_rule(rep_empty, "RG-PLAY-002").message)

        # Evidence app_type game -> 50 MB threshold; 24.36 MiB passes.
        rep_game = self.gate(artifacts=[str(SIGNED_AAB)], play_policy=self.write_json({"schema": 1, "app_type": "game"}))
        fg = by_rule(rep_game, "RG-PLAY-002")
        self.assertEqual(fg.status, STATUS_PASS)
        self.assertIn("within the 50 MB threshold for games", fg.message)

        # Policy app_type + custom threshold.
        policy = Policy()
        policy.play_policy.app_type = "game"
        policy.play_policy.dex_threshold_mb_game = 20.0
        fchain = by_rule(self.gate(policy=policy, artifacts=[str(SIGNED_AAB)]), "RG-PLAY-002")
        self.assertEqual(fchain.status, STATUS_FAIL)
        self.assertIn("20 MB threshold for games", fchain.message)

        rep_badtype = self.gate(artifacts=[str(SIGNED_AAB)], play_policy=self.write_json({"schema": 1, "app_type": "watch"}))
        self.assertIn("Invalid play-policy evidence", by_rule(rep_badtype, "RG-PLAY-002").message)

        # Malformed JSON / wrong schema
        bad = self.tmp / "bad.json"
        bad.write_text("{oops", encoding="utf-8")
        fa = by_rule(self.gate(artifacts=[str(SIGNED_AAB)], play_policy=str(bad)), "RG-PLAY-002")
        self.assertEqual(fa.status, STATUS_FAIL)
        self.assertIn("play-policy evidence is unreadable", fa.message)
        wrong_schema = by_rule(self.gate(artifacts=[str(SIGNED_AAB)], play_policy=self.write_json({"schema": 2})), "RG-PLAY-002")
        self.assertIn("schema = 1", wrong_schema.message)


class PlayZeroTapSignInTest(PlayBase):
    def make_project(self, *, auth: bool = True, restore: bool = False, block_store: bool = False) -> Path:
        dest = self.tmp / f"auth-project-{self._seq}"
        self._seq += 1
        shutil.copytree(GOOD_PROJECT, dest)
        lines: list[str] = ["package com.debk007.template", ""]
        if auth:
            lines += [
                "import com.google.firebase.auth.FirebaseAuth",
                "class LoginActivity {",
                "    fun currentUser() = FirebaseAuth.getInstance().currentUser",
                "}",
            ]
        if restore:
            lines += [
                "class RestoreHelper {",
                "    // RestoreCredential / CreateRestoreCredentialRequest integration fixture",
                "    val token = \"RestoreCredential\"",
                "}",
            ]
        if block_store:
            lines += ["class BlockstoreHelper { val name = \"Blockstore\" }"]
        if len(lines) > 2:
            (dest / "app/src/main/java/com/debk007/template/AuthFixture.kt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return dest

    def test_no_sign_in_skips(self) -> None:
        rep = self.gate(project=self.make_project(auth=False), source_only=True)
        f = by_rule(rep, "RG-PLAY-003")
        self.assertEqual(f.status, STATUS_SKIP)
        self.assertIn("No user sign-in detected or declared", f.message)
        self.assertEqual(rep.decision, "pass")

    def test_sign_in_without_restore_credentials_warns_then_blocks(self) -> None:
        proj = self.make_project(auth=True)
        rep = self.gate(project=proj, source_only=True)
        f = by_rule(rep, "RG-PLAY-003")
        self.assertEqual((f.status, f.severity, f.blocking), (STATUS_FAIL, "warning", False))
        self.assertIn("no Restore Credentials API integration was detected", f.message)
        self.assertIn("2027-04-01", f.message)
        self.assertEqual(f.observed["basis"], "source/dependency sign-in signals")
        self.assertTrue(rep.project_profile["sign_in"]["auth_signals"])
        self.assertIn("Sign-in concept: authentication signals detected", "\n".join(rep.concept_insights))
        self.assertEqual(rep.decision, "pass")  # upcoming warning before April 2027

        policy = Policy()
        policy.play_policy.enforce_upcoming = True
        rep2 = self.gate(policy=policy, project=proj, source_only=True)
        f2 = by_rule(rep2, "RG-PLAY-003")
        self.assertEqual((f2.status, f2.severity, f2.blocking), (STATUS_FAIL, "blocker", True))
        self.assertEqual(rep2.decision, "blocked")

        rep3 = self.gate(project=proj, source_only=True, now=AFTER_ZERO_TAP)
        f3 = by_rule(rep3, "RG-PLAY-003")
        self.assertEqual((f3.status, f3.severity, f3.blocking), (STATUS_FAIL, "blocker", True))
        self.assertIn("enforced since 2027-04-01", f3.message)

    def test_restore_credentials_signals_pass(self) -> None:
        proj = self.make_project(auth=True, restore=True)
        rep = self.gate(project=proj, source_only=True)
        f = by_rule(rep, "RG-PLAY-003")
        self.assertEqual(f.status, STATUS_PASS)
        self.assertIn("Restore Credentials integration detected", f.message)
        self.assertTrue(rep.project_profile["sign_in"]["restore_credentials_signals"])
        self.assertIn("Restore Credentials API usage found", "\n".join(rep.concept_insights))

    def test_evidence_overrides_and_exemptions(self) -> None:
        no_auth = self.make_project(auth=False)
        # Evidence can declare sign-in/integration for cross-platform or external auth.
        ev = self.write_json({"schema": 1, "has_user_sign_in": True, "restore_credentials_integrated": True})
        f = by_rule(self.gate(project=no_auth, source_only=True, play_policy=ev), "RG-PLAY-003")
        self.assertEqual(f.status, STATUS_PASS)
        self.assertIn("restore_credentials_integrated=true", f.message)

        # Evidence can declare no sign-in and override weak source signals.
        auth = self.make_project(auth=True)
        ev_no = self.write_json({"schema": 1, "has_user_sign_in": False})
        f_no = by_rule(self.gate(project=auth, source_only=True, play_policy=ev_no), "RG-PLAY-003")
        self.assertEqual(f_no.status, STATUS_SKIP)

        # Games are out of scope.
        ev_game = self.write_json({"schema": 1, "app_type": "game", "has_user_sign_in": True})
        f_game = by_rule(self.gate(project=auth, source_only=True, play_policy=ev_game), "RG-PLAY-003")
        self.assertEqual(f_game.status, STATUS_SKIP)
        self.assertIn("Games are currently out of scope", f_game.message)

        # Regulatory exemption with reason.
        ev_reg = self.write_json({"schema": 1, "restore_credentials_exemption": {
            "type": "regulatory", "reason": "Financial regulation requires fresh in-app re-authentication"}})
        f_reg = by_rule(self.gate(project=auth, source_only=True, play_policy=ev_reg), "RG-PLAY-003")
        self.assertEqual(f_reg.status, STATUS_PASS)
        self.assertIn("exempted (regulatory)", f_reg.message)

        # Block Store exemption: requires integrated_at <= 2026-09-30 and Block Store signals.
        bs_proj = self.make_project(auth=True, block_store=True)
        ev_bs = self.write_json({"schema": 1, "restore_credentials_exemption": {
            "type": "block_store", "reason": "In production with Block Store before cutoff", "integrated_at": "2026-09-01"}})
        f_bs = by_rule(self.gate(project=bs_proj, source_only=True, play_policy=ev_bs), "RG-PLAY-003")
        self.assertEqual(f_bs.status, STATUS_PASS)
        self.assertIn("exempted (block_store)", f_bs.message)

        ev_bs_late = self.write_json({"schema": 1, "restore_credentials_exemption": {
            "type": "block_store", "reason": "too late", "integrated_at": "2026-10-01"}})
        f_late = by_rule(self.gate(project=bs_proj, source_only=True, play_policy=ev_bs_late), "RG-PLAY-003")
        self.assertEqual(f_late.status, STATUS_FAIL)
        self.assertIn("after the 2026-09-30 cutoff", f_late.message)

        f_nosig = by_rule(self.gate(project=auth, source_only=True, play_policy=ev_bs), "RG-PLAY-003")
        self.assertEqual(f_nosig.status, STATUS_FAIL)
        self.assertIn("no Block Store integration signals", f_nosig.message)

        ev_bad = self.write_json({"schema": 1, "restore_credentials_exemption": {"type": "regulatory", "reason": ""}})
        f_bad = by_rule(self.gate(project=auth, source_only=True, play_policy=ev_bad), "RG-PLAY-003")
        self.assertEqual(f_bad.status, STATUS_FAIL)
        self.assertIn("reason must explain the exemption", f_bad.message)

        ev_badtype = self.write_json({"schema": 1, "has_user_sign_in": "yes"})
        f_badtype = by_rule(self.gate(project=auth, source_only=True, play_policy=ev_badtype), "RG-PLAY-003")
        self.assertEqual(f_badtype.status, STATUS_FAIL)
        self.assertIn("has_user_sign_in must be true or false", f_badtype.message)


class PlayVitalsTest(PlayBase):
    ART = [str(INSECURE_APK)]

    def test_missing_vitals_skip_or_fail_when_required(self) -> None:
        f = by_rule(self.gate(artifacts=self.ART), "RG-PLAY-004")
        self.assertEqual(f.status, STATUS_SKIP)
        self.assertIn("No Play Android vitals metrics supplied", f.message)

        policy = Policy()
        policy.play_policy.require_vitals = True
        f_req = by_rule(self.gate(policy=policy, artifacts=self.ART), "RG-PLAY-004")
        self.assertEqual((f_req.status, f_req.blocking), (STATUS_FAIL, True))
        self.assertIn("require_vitals is true", f_req.message)

        # Evidence with other sections but no vitals.
        ev_other = self.write_json({"schema": 1, "has_user_sign_in": False})
        self.assertEqual(by_rule(self.gate(artifacts=self.ART, play_policy=ev_other), "RG-PLAY-004").status, STATUS_SKIP)
        f_req2 = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=ev_other), "RG-PLAY-004")
        self.assertEqual(f_req2.status, STATUS_FAIL)
        self.assertIn("has no vitals metrics", f_req2.message)

    def test_vitals_within_and_above_thresholds(self) -> None:
        ev_ok = self.write_json({"schema": 1, "vitals": {
            "user_perceived_crash_rate_percent": 0.41,
            "user_perceived_anr_rate_percent": 0.09,
            "excessive_partial_wake_lock_rate_percent": 1.6,
            "observed_over_days": 7,
        }})
        f = by_rule(self.gate(artifacts=self.ART, play_policy=ev_ok), "RG-PLAY-004")
        self.assertEqual(f.status, STATUS_PASS)
        self.assertIn("user-perceived crash rate 0.41% <= 1.09%", f.message)
        self.assertIn("user-perceived ANR rate 0.09% <= 0.47%", f.message)

        ev_bad = self.write_json({"schema": 1, "vitals": {
            "user_perceived_crash_rate_percent": 1.5,
            "user_perceived_anr_rate_percent": 0.6,
            "excessive_partial_wake_lock_rate_percent": 5.4,
        }})
        f2 = by_rule(self.gate(artifacts=self.ART, play_policy=ev_bad), "RG-PLAY-004")
        self.assertEqual((f2.status, f2.severity, f2.blocking), (STATUS_FAIL, "blocker", True))
        self.assertIn("user-perceived crash rate 1.5% exceeds threshold 1.09%", f2.message)
        self.assertIn("user-perceived ANR rate 0.6% exceeds threshold 0.47%", f2.message)
        self.assertIn("excessive partial wake lock rate 5.4% exceeds threshold 5%", f2.message)

        policy = Policy()
        policy.play_policy.max_user_perceived_crash_rate = 0.3
        ev_custom = self.write_json({"schema": 1, "vitals": {"user_perceived_crash_rate_percent": 0.4}})
        f3 = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=ev_custom), "RG-PLAY-004")
        self.assertEqual(f3.status, STATUS_FAIL)
        self.assertIn("0.4% exceeds threshold 0.3%", f3.message)

    def test_invalid_vitals_evidence(self) -> None:
        ev_bad_value = self.write_json({"schema": 1, "vitals": {"user_perceived_crash_rate_percent": "low", "user_perceived_anr_rate_percent": 120}})
        f = by_rule(self.gate(artifacts=self.ART, play_policy=ev_bad_value), "RG-PLAY-004")
        self.assertEqual(f.status, STATUS_FAIL)
        self.assertIn("must be a number between 0 and 100", f.message)

        ev_empty = self.write_json({"schema": 1, "vitals": {}})
        self.assertEqual(by_rule(self.gate(artifacts=self.ART, play_policy=ev_empty), "RG-PLAY-004").status, STATUS_FAIL)
        ev_not_obj = self.write_json({"schema": 1, "vitals": [1, 2]})
        self.assertIn("must be an object", by_rule(self.gate(artifacts=self.ART, play_policy=ev_not_obj), "RG-PLAY-004").message)


class PlayMemoryTest(PlayBase):
    ART = [str(INSECURE_APK)]

    def test_missing_memory_metrics_skip_or_fail(self) -> None:
        f = by_rule(self.gate(artifacts=self.ART), "RG-PLAY-005")
        self.assertEqual(f.status, STATUS_SKIP)
        policy = Policy()
        policy.play_policy.require_memory_metrics = True
        f2 = by_rule(self.gate(policy=policy, artifacts=self.ART), "RG-PLAY-005")
        self.assertEqual((f2.status, f2.blocking), (STATUS_FAIL, True))
        self.assertIn("require_memory_metrics is true", f2.message)

    def test_memory_thresholds_pass_and_fail(self) -> None:
        valid = {"schema": 1, "memory_usage": [
            {"app_state": "foreground", "ram_tier_gb": 4, "anonymous_rss_plus_swap_p90_mb": 2000.0},
            {"app_state": "background", "ram_tier_gb": 6, "anonymous_rss_plus_swap_p90_mb": 1200.0, "bitmap_p90_mb": 180.0},
            {"app_state": "cached", "bitmap_p90_mb": 350.0},
        ]}
        f = by_rule(self.gate(artifacts=self.ART, play_policy=self.write_json(valid)), "RG-PLAY-005")
        self.assertEqual(f.status, STATUS_PASS)
        self.assertEqual(len(f.observed["observations"]), 4)
        self.assertIn("foreground anonymous_rss_plus_swap_p90_mb 2000 <= 2048 MB", f.message)

        # 4 GB foreground app limit is 2048 MB.
        exceed = {"schema": 1, "memory_usage": [
            {"app_state": "foreground", "ram_tier_gb": 4, "anonymous_rss_plus_swap_p90_mb": 2200.0},
        ]}
        rep_warn = self.gate(artifacts=self.ART, play_policy=self.write_json(exceed))
        fw = by_rule(rep_warn, "RG-PLAY-005")
        self.assertEqual((fw.status, fw.severity, fw.blocking), (STATUS_FAIL, "warning", False))
        self.assertIn("Anonymous RSS+Swap 2200 MB > 2048 MB limit", fw.message)
        self.assertIn("upcoming requirement effective 2027-02-15", fw.message)

        policy = Policy()
        policy.play_policy.enforce_upcoming = True
        fb = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=self.write_json(exceed)), "RG-PLAY-005")
        self.assertEqual((fb.status, fb.severity, fb.blocking), (STATUS_FAIL, "blocker", True))
        fa = by_rule(self.gate(artifacts=self.ART, play_policy=self.write_json(exceed), now=AFTER_DEX_MEMORY), "RG-PLAY-005")
        self.assertEqual((fa.status, fa.blocking), (STATUS_FAIL, True))

        # Same observation passes for games (4 GB foreground game limit 2304 MB).
        game_exceed = {**exceed, "app_type": "game"}
        fg = by_rule(self.gate(artifacts=self.ART, play_policy=self.write_json(game_exceed)), "RG-PLAY-005")
        self.assertEqual(fg.status, STATUS_PASS)
        self.assertIn("for games", fg.message)

        # Bitmap limits: background 200 MB, cached 400 MB; service 4GB limit 1024 MB.
        bitmap_fail = {"schema": 1, "memory_usage": [
            {"app_state": "background", "bitmap_p90_mb": 250.0},
            {"app_state": "cached", "bitmap_p90_mb": 401.0},
            {"app_state": "user_perceived_service", "ram_tier_gb": 4, "anonymous_rss_plus_swap_p90_mb": 1100.0},
        ]}
        fbf = by_rule(self.gate(artifacts=self.ART, play_policy=self.write_json(bitmap_fail)), "RG-PLAY-005")
        self.assertEqual(fbf.status, STATUS_FAIL)
        self.assertIn("background bitmap 250 MB > 200 MB limit", fbf.message)
        self.assertIn("cached bitmap 401 MB > 400 MB limit", fbf.message)
        self.assertIn("4GB Anonymous RSS+Swap 1100 MB > 1024 MB limit", fbf.message)

    def test_invalid_memory_evidence(self) -> None:
        def status_and_msg(data: dict):
            f = by_rule(self.gate(artifacts=self.ART, play_policy=self.write_json(data)), "RG-PLAY-005")
            return f.status, f.message

        self.assertEqual(status_and_msg({"schema": 1, "memory_usage": []})[0], STATUS_FAIL)
        status, msg = status_and_msg({"schema": 1, "memory_usage": [{"app_state": "running", "bitmap_p90_mb": 10}]})
        self.assertEqual(status, STATUS_FAIL)
        self.assertIn("app_state must be one of", msg)
        status, msg = status_and_msg({"schema": 1, "memory_usage": [{"app_state": "foreground", "ram_tier_gb": 3, "anonymous_rss_plus_swap_p90_mb": 500}]})
        self.assertEqual(status, STATUS_FAIL)
        self.assertIn("ram_tier_gb must be one of", msg)
        status, msg = status_and_msg({"schema": 1, "memory_usage": [{"app_state": "foreground", "ram_tier_gb": 4, "bitmap_p90_mb": 50}]})
        self.assertEqual(status, STATUS_FAIL)
        self.assertIn("No applicable Google Play memory threshold", msg)
        status, msg = status_and_msg({"schema": 1, "memory_usage": [{"app_state": "cached", "ram_tier_gb": 4, "anonymous_rss_plus_swap_p90_mb": 10}]})
        self.assertEqual(status, STATUS_FAIL)
        self.assertIn("No applicable Google Play memory threshold", msg)


class PlayAttestationsTest(PlayBase):
    ART = [str(INSECURE_APK)]

    def full_attestations(self, **overrides) -> dict:
        att = {area: {"compliant": True, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"}
               for area in ATTESTATION_AREAS if area != "families"}
        att.update(overrides)
        return att

    def test_missing_attestations_skip_or_fail_when_required(self) -> None:
        f = by_rule(self.gate(artifacts=self.ART), "RG-PLAY-006")
        self.assertEqual(f.status, STATUS_SKIP)
        policy = Policy()
        policy.play_policy.require_policy_attestations = True
        f2 = by_rule(self.gate(policy=policy, artifacts=self.ART), "RG-PLAY-006")
        self.assertEqual((f2.status, f2.blocking), (STATUS_FAIL, True))
        self.assertIn("no play-policy.json was supplied", f2.message)

        ev_no_att = self.write_json({"schema": 1, "has_user_sign_in": False})
        self.assertEqual(by_rule(self.gate(artifacts=self.ART, play_policy=ev_no_att), "RG-PLAY-006").status, STATUS_SKIP)
        f3 = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=ev_no_att), "RG-PLAY-006")
        self.assertEqual(f3.status, STATUS_FAIL)
        self.assertIn("has no attestations object", f3.message)

    def test_valid_attestations_and_families(self) -> None:
        policy = Policy()
        policy.play_policy.require_policy_attestations = True
        ev = self.write_json({"schema": 1, "target_audience": "general", "attestations": self.full_attestations()})
        f = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=ev), "RG-PLAY-006")
        self.assertEqual(f.status, STATUS_PASS)
        self.assertIn("All 13 required Google Play Developer Policy attestations", f.message)
        self.assertEqual(f.observed["areas"], list(Policy().play_policy.required_attestation_areas))

        # children audience requires the conditional families attestation.
        ev_children = self.write_json({"schema": 1, "target_audience": "children", "attestations": self.full_attestations()})
        fc = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=ev_children), "RG-PLAY-006")
        self.assertEqual(fc.status, STATUS_FAIL)
        self.assertIn("missing attestation for 'families'", fc.message)
        ev_with_families = self.write_json({"schema": 1, "target_audience": "children", "attestations": self.full_attestations(
            families={"compliant": True, "owner": "families-lead@example.com", "reviewed_at": "2026-12-01"})})
        fcf = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=ev_with_families), "RG-PLAY-006")
        self.assertEqual(fcf.status, STATUS_PASS)
        self.assertIn("families included for target_audience=children", fcf.message)

        # Configurable required areas.
        policy.play_policy.required_attestation_areas = ["ads", "user_data_privacy"]
        ev_subset = self.write_json({"schema": 1, "attestations": {
            "ads": {"compliant": True, "owner": "o", "reviewed_at": "2026-12-15"},
            "user_data_privacy": {"compliant": True, "owner": "o", "reviewed_at": "2026-12-15"},
        }})
        fs = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=ev_subset), "RG-PLAY-006")
        self.assertEqual(fs.status, STATUS_PASS)
        self.assertIn("All 2 required", fs.message)

    def test_invalid_attestations(self) -> None:
        policy = Policy()
        policy.play_policy.require_policy_attestations = True

        att = self.full_attestations()
        del att["ads"]
        f = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=self.write_json({"schema": 1, "attestations": att})), "RG-PLAY-006")
        self.assertEqual(f.status, STATUS_FAIL)
        self.assertIn("missing attestation for 'ads'", f.message)

        att = self.full_attestations(ads={"compliant": False, "owner": "o", "reviewed_at": "2026-12-01"})
        f2 = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=self.write_json({"schema": 1, "attestations": att})), "RG-PLAY-006")
        self.assertIn("attestation 'ads' is not compliant=true", f2.message)

        att = self.full_attestations(ads={"compliant": True, "owner": "", "reviewed_at": "not-a-date"})
        f3 = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=self.write_json({"schema": 1, "attestations": att})), "RG-PLAY-006")
        self.assertIn("attestation 'ads' is missing an owner", f3.message)
        self.assertIn("attestation 'ads' has invalid reviewed_at", f3.message)

        att = self.full_attestations(ads={"compliant": True, "owner": "o", "reviewed_at": "2026-12-25"})
        f4 = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=self.write_json({"schema": 1, "attestations": att})), "RG-PLAY-006")
        self.assertIn("is in the future", f4.message)

        # Stale after the configured max age: only the ads attestation is old.
        att = self.full_attestations(ads={"compliant": True, "owner": "o", "reviewed_at": "2026-11-01"})
        for area in att:
            if area != "ads":
                att[area] = {"compliant": True, "owner": "o", "reviewed_at": "2026-12-15"}
        policy.play_policy.attestation_max_age_days = 10
        f5 = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=self.write_json({"schema": 1, "attestations": att})), "RG-PLAY-006")
        self.assertEqual(f5.status, STATUS_FAIL)
        self.assertIn("attestation 'ads' is stale: reviewed_at 2026-11-01 is older than 10 days", f5.message)

        # Invalid target audience and non-object attestations
        f6 = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=self.write_json(
            {"schema": 1, "target_audience": "teens", "attestations": self.full_attestations()})), "RG-PLAY-006")
        self.assertEqual(f6.status, STATUS_FAIL)
        self.assertIn("target_audience must be", f6.message)
        f7 = by_rule(self.gate(policy=policy, artifacts=self.ART, play_policy=self.write_json({"schema": 1, "attestations": ["ads"]})), "RG-PLAY-006")
        self.assertIn("must be an object keyed by policy area", f7.message)

    def test_example_play_policy_evidence_passes(self) -> None:
        policy = load_policy(ROOT / "examples" / "releasegate-strict.toml")
        rep = run_gate(self.empty, policy, artifacts=[str(SIGNED_AAB)], play_policy=str(PLAY_POLICY_EXAMPLE), now=NOW)
        for rid in ("RG-PLAY-001", "RG-PLAY-002", "RG-PLAY-004", "RG-PLAY-005", "RG-PLAY-006", "RG-PLAY-007"):
            self.assertEqual(by_rule(rep, rid).status, STATUS_PASS, rid)
        self.assertEqual(by_rule(rep, "RG-PLAY-003").status, STATUS_SKIP)
        # Only the evidence rules requiring test/coverage/mapping/approval inputs block here.
        self.assertEqual({f.rule_id for f in rep.findings if f.blocking},
                         {"RG-EVD-001", "RG-EVD-002", "RG-EVD-003", "RG-EVD-004"})


class PlayDataSafetyTest(PlayBase):
    def ds_evidence(self, **ds_overrides):
        ds = {
            "completed": True,
            "privacy_policy_url": "https://example.com/privacy",
            "contains_ads": False,
        }
        ds.update(ds_overrides)
        return {"schema": 1, "data_safety": ds}

    def test_missing_data_safety_skip_or_fail_when_required(self) -> None:
        f = by_rule(self.gate(artifacts=[str(SIGNED_AAB)]), "RG-PLAY-007")
        self.assertEqual(f.status, STATUS_SKIP)
        policy = Policy()
        policy.play_policy.require_data_safety = True
        f2 = by_rule(self.gate(policy=policy, artifacts=[str(SIGNED_AAB)]), "RG-PLAY-007")
        self.assertEqual((f2.status, f2.blocking), (STATUS_FAIL, True))
        self.assertIn("require_data_safety is true", f2.message)

        ev_no_ds = self.write_json({"schema": 1, "vitals": {}})
        self.assertEqual(by_rule(self.gate(artifacts=[str(SIGNED_AAB)], play_policy=ev_no_ds), "RG-PLAY-007").status, STATUS_SKIP)
        f3 = by_rule(self.gate(policy=policy, artifacts=[str(SIGNED_AAB)], play_policy=ev_no_ds), "RG-PLAY-007")
        self.assertEqual(f3.status, STATUS_FAIL)
        self.assertIn("has no data_safety object", f3.message)

    def test_valid_and_invalid_declarations(self) -> None:
        policy = Policy()
        policy.play_policy.require_data_safety = True
        f = by_rule(self.gate(policy=policy, artifacts=[str(SIGNED_AAB)], play_policy=self.write_json(self.ds_evidence())), "RG-PLAY-007")
        self.assertEqual(f.status, STATUS_PASS)
        self.assertIn("contains_ads=false (ad SDKs detected: none)", f.message)

        def check(evidence: dict, art: Path = SIGNED_AAB):
            return by_rule(self.gate(artifacts=[str(art)], play_policy=self.write_json(evidence)), "RG-PLAY-007")

        fb = check(self.ds_evidence(completed=False))
        self.assertEqual(fb.status, STATUS_FAIL)
        self.assertIn("data_safety.completed must be true", fb.message)

        for bad_url in ("http://example.com/privacy", "https://localhost/privacy", "", "not a url"):
            fu = check(self.ds_evidence(privacy_policy_url=bad_url))
            self.assertEqual(fu.status, STATUS_FAIL, bad_url)
            self.assertIn("privacy_policy_url must be a valid https:// URL", fu.message)

        # Ad SDK mismatch: INSECURE_APK embeds AppLovin.
        fa = check(self.ds_evidence(contains_ads=False), art=INSECURE_APK)
        self.assertEqual(fa.status, STATUS_FAIL)
        self.assertIn("ad SDKs detected (applovin) but data_safety.contains_ads is not true", fa.message)
        fa_ok = check(self.ds_evidence(contains_ads=True), art=INSECURE_APK)
        self.assertEqual(fa_ok.status, STATUS_PASS)
        self.assertIn("ad SDKs detected: applovin", fa_ok.message)

        ftype = check(self.ds_evidence(contains_ads="no"))
        self.assertEqual(ftype.status, STATUS_FAIL)
        self.assertIn("contains_ads must be true or false", ftype.message)

    def test_sign_in_account_deletion_and_target_audience(self) -> None:
        # has_user_sign_in=true requires both in-app and web account deletion declarations.
        ev = self.ds_evidence()
        ev["has_user_sign_in"] = True
        f = by_rule(self.gate(artifacts=[str(SIGNED_AAB)], play_policy=self.write_json(ev)), "RG-PLAY-007")
        self.assertEqual(f.status, STATUS_FAIL)
        self.assertIn("account_deletion_in_app is not true", f.message)
        self.assertIn("account_deletion_web_url is not a valid https:// URL", f.message)

        ev["data_safety"].update({"account_deletion_in_app": True, "account_deletion_web_url": "https://example.com/delete-account"})
        f2 = by_rule(self.gate(artifacts=[str(SIGNED_AAB)], play_policy=self.write_json(ev)), "RG-PLAY-007")
        self.assertEqual(f2.status, STATUS_PASS)
        self.assertIn("account deletion in-app + web declared", f2.message)

        ev_bad_aud = self.ds_evidence()
        ev_bad_aud["target_audience"] = "teens"
        f3 = by_rule(self.gate(artifacts=[str(SIGNED_AAB)], play_policy=self.write_json(ev_bad_aud)), "RG-PLAY-007")
        self.assertEqual(f3.status, STATUS_FAIL)
        self.assertIn("target_audience must be", f3.message)

        ev_not_obj = {"schema": 1, "data_safety": ["nope"]}
        f4 = by_rule(self.gate(artifacts=[str(SIGNED_AAB)], play_policy=self.write_json(ev_not_obj)), "RG-PLAY-007")
        self.assertEqual(f4.status, STATUS_FAIL)
        self.assertIn("must be an object", f4.message)

    def test_malformed_play_policy_evidence_fails_evidence_rules(self) -> None:
        bad = self.tmp / "broken.json"
        bad.write_text("{not json", encoding="utf-8")
        for rid in ("RG-PLAY-003", "RG-PLAY-004", "RG-PLAY-005", "RG-PLAY-006", "RG-PLAY-007"):
            f = by_rule(self.gate(artifacts=[str(SIGNED_AAB)], play_policy=str(bad)), rid)
            self.assertEqual(f.status, STATUS_FAIL, rid)
            self.assertIn("could not be parsed", f.message, rid)
        # PLAY-002 gets past DEX threshold check with an unreadable-evidence blocker.
        f2 = by_rule(self.gate(artifacts=[str(SIGNED_AAB)], play_policy=str(bad)), "RG-PLAY-002")
        self.assertEqual(f2.status, STATUS_FAIL)
        self.assertIn("play-policy evidence is unreadable", f2.message)


if __name__ == "__main__":
    unittest.main()
