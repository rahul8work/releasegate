"""Tests for policy loading/validation, rule catalog integrity and the generated template."""

from __future__ import annotations

import json
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from releasegate.model import SEVERITIES, Waiver  # noqa: E402
from releasegate.policy import (  # noqa: E402
    DEFAULT_UNWAIVABLE_RULES,
    Policy,
    PolicyError,
    load_policy,
    parse_policy_dict,
    render_default_policy,
)
from releasegate.rules import RULE_IDS, RULES, RULES_BY_ID, rules_markdown  # noqa: E402


class RuleCatalogTest(unittest.TestCase):
    def test_rule_ids_unique_and_well_formed(self) -> None:
        self.assertEqual(len(RULE_IDS), len(set(RULE_IDS)), "duplicate rule IDs in catalog")
        self.assertEqual(len(RULES), 63)
        for rule in RULES:
            self.assertRegex(rule.id, r"^RG-[A-Z]+-\d{3}$")
            self.assertIn(rule.default_severity, SEVERITIES, rule.id)
            self.assertIn(rule.applies, ("source", "artifact", "evidence"), rule.id)
            self.assertTrue(rule.title and rule.summary and rule.rationale and rule.remediation, rule.id)

    def test_default_unwaivable_rules_exist(self) -> None:
        for rid in DEFAULT_UNWAIVABLE_RULES:
            self.assertIn(rid, RULES_BY_ID)

    def test_rules_markdown_lists_every_rule(self) -> None:
        md = rules_markdown()
        for rule in RULES:
            self.assertIn(f"### `{rule.id}` — {rule.title}", md)
        self.assertIn("RG-MAN-011", md)
        self.assertIn("RG-SEC-004", md)

    def test_expected_rule_groups_exist(self) -> None:
        prefixes = {rid.split("-")[1] for rid in RULE_IDS}
        self.assertEqual(prefixes, {"PRJ", "SRC", "DRF", "ART", "MAN", "SEC", "EVD", "PLAY"})
        self.assertEqual(len([r for r in RULES if r.applies == "source"]), 15)
        self.assertEqual(len([r for r in RULES if r.applies == "evidence"]), 9)
        self.assertEqual(len([r for r in RULES if r.applies == "artifact"]), 39)

    def test_generated_rules_doc_is_up_to_date(self) -> None:
        doc = ROOT / "docs" / "rules.md"
        self.assertTrue(doc.exists(), "docs/rules.md is missing; run scripts/generate_rules_doc.py")
        self.assertEqual(doc.read_text(encoding="utf-8"), rules_markdown().rstrip() + "\n",
                         "docs/rules.md is stale; run scripts/generate_rules_doc.py")


class PolicyDefaultsTest(unittest.TestCase):
    def test_builtin_defaults(self) -> None:
        p = Policy()
        self.assertEqual(p.pack_version, "2026.12")
        self.assertEqual(p.gate.track, "production")
        self.assertFalse(p.gate.fail_on_warnings)
        self.assertTrue(p.gate.require_artifact)
        self.assertFalse(p.gate.play_aab_only)
        self.assertEqual(p.android.min_target_sdk, 36)
        self.assertEqual(p.android.min_supported_sdk, 23)
        self.assertEqual(p.android.max_version_code, 2_100_000_000)
        self.assertTrue(p.android.require_16kb_alignment)
        self.assertEqual(p.manifest.backup_policy, "warn")
        self.assertEqual(p.evidence.min_coverage_percent, 80.0)
        self.assertFalse(p.evidence.require_release_approval)
        self.assertIsNone(p.android.last_published_version_code)
        self.assertFalse(p.play_policy.enforce_upcoming)
        self.assertEqual(p.play_policy.app_type, "app")
        self.assertEqual(p.play_policy.max_user_perceived_crash_rate, 1.09)
        self.assertEqual(p.play_policy.max_user_perceived_anr_rate, 0.47)
        self.assertEqual(p.play_policy.max_excessive_partial_wake_lock_rate, 5.0)
        self.assertEqual(p.play_policy.dex_threshold_mb_app, 10.0)
        self.assertEqual(p.play_policy.dex_threshold_mb_game, 50.0)
        self.assertEqual(p.play_policy.dex_min_metric_percent, 25.0)
        self.assertEqual(len(p.play_policy.required_attestation_areas), 13)
        self.assertNotIn("families", p.play_policy.required_attestation_areas)
        self.assertEqual(p.effective_severity("RG-SRC-001"), "warning")
        self.assertFalse(p.is_disabled("RG-SRC-001"))

    def test_template_roundtrip_matches_defaults(self) -> None:
        text = render_default_policy()
        raw = tomllib.loads(text)  # must be valid TOML
        loaded = parse_policy_dict(raw, path="releasegate.toml")
        self.assertEqual(loaded.summary_dict(), Policy().summary_dict())
        self.assertEqual(loaded.path, "releasegate.toml")
        # Template documents all key sections and includes examples as comments only.
        for header in ("[gate]", "[android]", "[manifest]", "[permissions]", "[security]", "[privacy]",
                       "[size]", "[evidence]", "[rules]"):
            self.assertIn(header, text)
        self.assertEqual(loaded.rule_overrides, {})
        self.assertEqual(loaded.waivers, [])

    def test_load_toml_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            digest = "66:80:" + ":".join(["AB"] * 30)
            (root / "releasegate.toml").write_text(
                'schema = 1\n[gate]\ntrack = "beta"\nfail_on_warnings = true\n'
                '[android]\nmin_target_sdk = 35\nallowed_signing_digests = ["' + digest + '"]\n'
                '[rules]\n"RG-SRC-001" = "blocker"\n"RG-SRC-006" = "off"\n'
                '[[waivers]]\nrule = "RG-SRC-004"\nreason = "test"\nowner = "owner@example.com"\nexpires = "2030-01-01"\n',
                encoding="utf-8",
            )
            p = load_policy(root / "releasegate.toml")
            self.assertEqual(p.gate.track, "beta")
            self.assertTrue(p.gate.fail_on_warnings)
            self.assertEqual(p.android.min_target_sdk, 35)
            self.assertEqual(p.android.allowed_signing_digests, ["6680" + "ab" * 30])
            self.assertEqual(p.effective_severity("RG-SRC-001"), "blocker")
            self.assertTrue(p.is_disabled("RG-SRC-006"))
            self.assertEqual(len(p.waivers), 1)
            self.assertEqual(p.waivers[0].owner, "owner@example.com")

            (root / "releasegate.json").write_text(json.dumps({
                "schema": 1,
                "gate": {"track": "internal"},
                "size": {"max_apk_mb": 50},
                "rules": {"RG-ART-011": "warning"},
            }), encoding="utf-8")
            pj = load_policy(root / "releasegate.json")
            self.assertEqual(pj.gate.track, "internal")
            self.assertEqual(pj.size.max_apk_mb, 50.0)
            self.assertEqual(pj.effective_severity("RG-ART-011"), "warning")
            self.assertEqual(pj.path, str(root / "releasegate.json"))

            (root / "baseline.toml").write_text("schema = 1\n[android]\nlast_published_version_code = 408\n", encoding="utf-8")
            pb = load_policy(root / "baseline.toml")
            self.assertEqual(pb.android.last_published_version_code, 408)
            self.assertEqual(pb.summary_dict()["android"]["last_published_version_code"], 408)


class PolicyValidationTest(unittest.TestCase):
    def expect_error(self, raw: dict, needle: str) -> None:
        with self.assertRaises(PolicyError) as ctx:
            parse_policy_dict(raw)
        self.assertIn(needle, str(ctx.exception))

    def test_unknown_keys_rejected(self) -> None:
        self.expect_error({"gate": {"unknown": True}}, "Unknown key")
        self.expect_error({"nope": 1}, "Unknown top-level key")
        self.expect_error({"android": {"min_target_sdk": 36, "bogus": 1}}, "Unknown key")
        self.expect_error({"waivers": [{"rule": "RG-SRC-001", "bad": "x"}]}, "Unknown key")

    def test_type_and_value_errors(self) -> None:
        self.expect_error({"schema": 2}, "Unsupported schema")
        self.expect_error({"gate": {"track": "nightly"}}, "gate.track")
        self.expect_error({"gate": {"fail_on_warnings": "yes"}}, "must be true or false")
        self.expect_error({"gate": {"unwaivable_rules": ["RG-NOPE-001"]}}, "unknown rule ID")
        self.expect_error({"android": {"min_target_sdk": "36"}}, "must be an integer")
        self.expect_error({"android": {"min_target_sdk": 1.5}}, "must be an integer")
        self.expect_error({"android": {"min_version_code": 10, "max_version_code": 5}}, "min_version_code")
        self.expect_error({"android": {"allowed_application_ids": ["not valid"]}}, "invalid application ID")
        self.expect_error({"android": {"allowed_signing_digests": ["abc123"]}}, "SHA-256 hex digest")
        self.expect_error({"android": {"last_published_version_code": "408"}}, "must be an integer")
        self.expect_error({"android": {"last_published_version_code": -1}}, "must be >=")
        self.expect_error({"android": {"last_published_version_code": 2_100_000_001}}, "must be <=")
        self.expect_error({"manifest": {"backup_policy": "maybe"}}, "backup_policy")
        self.expect_error({"permissions": {"deny": "android.permission.CAMERA"}}, "array of strings")
        self.expect_error({"security": {"extra_secret_patterns": ["("]}}, "invalid regex")
        self.expect_error({"privacy": {"blocked_trackers": ["unknown_tracker"]}}, "unknown tracker")
        self.expect_error({"size": {"max_apk_mb": -1}}, "must be >=")
        self.expect_error({"evidence": {"min_coverage_percent": 150}}, "must be <=")
        self.expect_error({"evidence": {"require_test_report": 1}}, "must be true or false")
        self.expect_error({"play_policy": {"app_type": "watch"}}, "app_type")
        self.expect_error({"play_policy": {"enforce_upcoming": "yes"}}, "must be true or false")
        self.expect_error({"play_policy": {"require_policy_attestations": 1}}, "must be true or false")
        self.expect_error({"play_policy": {"attestation_max_age_days": 0}}, "must be >=")
        self.expect_error({"play_policy": {"max_user_perceived_crash_rate": 101}}, "must be <=")
        self.expect_error({"play_policy": {"dex_threshold_mb_app": 0}}, "must be >=")
        self.expect_error({"play_policy": {"dex_min_metric_percent": 120}}, "must be <=")
        self.expect_error({"play_policy": {"required_attestation_areas": []}}, "at least one")
        self.expect_error({"play_policy": {"required_attestation_areas": ["ads", "unknown_area"]}}, "unknown attestation area")
        self.expect_error({"rules": {"RG-NOPE-001": "blocker"}}, "unknown rule ID")
        self.expect_error({"rules": {"RG-SRC-001": "fatal"}}, "blocker|warning|info|off")
        self.expect_error({"rules": {"RG-SRC-001": True}}, "blocker|warning|info|off")

    def test_missing_or_malformed_policy_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(PolicyError) as ctx:
                load_policy(Path(td) / "missing.toml")
            self.assertIn("not found", str(ctx.exception))
            bad = Path(td) / "bad.toml"
            bad.write_text("this is = not [ valid toml", encoding="utf-8")
            with self.assertRaises(PolicyError):
                load_policy(bad)

    def test_waiver_raw_parsing_and_digest_normalization(self) -> None:
        digest = "AB:" * 31 + "CD"
        p = parse_policy_dict({"waivers": [{
            "rule": "RG-SRC-001", "reason": "tracked", "owner": "a@b.c", "expires": "2030-01-01",
            "artifact_sha256": digest,
        }]})
        w = p.waivers[0]
        self.assertEqual(w.artifact_sha256, "ab" * 31 + "cd")
        self.assertEqual(w.rule, "RG-SRC-001")
        self.assertIsInstance(w, Waiver)

    def test_default_policy_summary_serializable(self) -> None:
        summary = Policy().summary_dict()
        json.dumps(summary)  # must not raise
        self.assertEqual(summary["track"], "production")
        self.assertEqual(summary["android"]["min_target_sdk"], 36)


if __name__ == "__main__":
    unittest.main()
