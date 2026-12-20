"""Tests for ArtifactInfo inspection and the bulk string scanner."""

from __future__ import annotations

import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from releasegate.artifact import (  # noqa: E402
    ArtifactError,
    ScanConfig,
    _ScanState,
    inspect_artifact,
    sha256_file,
)
from releasegate.policy import (  # noqa: E402
    DEFAULT_HTTP_URL_ALLOWLIST,
    DEFAULT_PLACEHOLDER_PATTERNS,
)

FIXTURES = ROOT / "tests" / "fixtures"
ARTIFACTS = ROOT / "examples" / "artifacts"
INSECURE_APK = FIXTURES / "insecure-debug.apk"
V1_ONLY_APK = FIXTURES / "v1-only.apk"
FLUTTER_APK = FIXTURES / "flutter-debug.apk"
SIGNED_AAB = ARTIFACTS / "upstream-release-signed.aab"
UNSIGNED_AAB = ARTIFACTS / "upstream-release-unsigned.aab"
UNSIGNED_APK = ARTIFACTS / "upstream-release-unsigned.apk"
DEBUG_APK = ARTIFACTS / "upstream-debug.apk"


def default_scan_config() -> ScanConfig:
    return ScanConfig(
        placeholder_patterns=list(DEFAULT_PLACEHOLDER_PATTERNS),
        http_url_allowlist=list(DEFAULT_HTTP_URL_ALLOWLIST),
        extra_secret_patterns=[],
    )


class ScanStateTest(unittest.TestCase):
    def test_builtin_secret_patterns_and_boundaries(self) -> None:
        st = _ScanState(ScanConfig(extra_secret_patterns=[r"fixture_[a-z0-9]{8}"]))
        blob = " ".join([
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "AIzayA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7",
            "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUv",
            "xoxb-1234567890-abcdefghij",
            "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            "GOCSPX-abcdefghijklmnopqrstuvwxyz",
            "-----BEGIN EC PRIVATE KEY-----",
            "fixture_ab12cd34",
            # boundaries that must NOT match:
            "xAKIAIOSFODNN7EXAMPLE",
            "AKIAIOSFODNN7EXAMPLEX",
            "zzzzAIzayA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7",
        ])
        st.scan(blob, "blob")
        names = {m["pattern"] for m in st.secrets}
        self.assertEqual(names, {
            "aws_access_key_id", "google_api_key", "stripe_live_secret_key", "slack_token",
            "github_token", "google_oauth_client_secret", "private_key_block", "extra_1",
        })
        # ASIA and AKIA both match aws; the two bad-boundary AKIA copies must not add matches.
        self.assertEqual(st.secret_count, 9)
        # Secrets are redacted in reported output, never stored raw.
        for m in st.secrets:
            self.assertNotIn("IOSFODNN7EXAMPLE", m["value"])
            self.assertIn("len=", m["value"])

    def test_regex_extra_pattern_with_inner_named_group(self) -> None:
        st = _ScanState(ScanConfig(extra_secret_patterns=[r"tok_(?P<id>[A-Z]{6})"]))
        st.scan("xx tok_ABCDEF yy", "blob")
        self.assertEqual([(m["pattern"], m["value"]) for m in st.secrets],
                         [("extra_1", "tok_…EF (len=10)")])

    def test_placeholder_boundaries_and_http_allowlist(self) -> None:
        cfg = ScanConfig(
            placeholder_patterns=["localhost", "10.0.2.2", "example.com", "YOUR_API_KEY", "changeme"],
            http_url_allowlist=["http://schemas.android.com", "http://www.w3.org"],
        )
        st = _ScanState(cfg)
        st.scan(
            "LocalHostDefaultProvider\n"
            "url=http://localhost:8080/debug\n"
            "http://10.0.2.2:9000/api\n"
            "https://example.com/path\n"
            "please set YOUR_API_KEY here\n"
            "changeme_in_identifier\n"
            "http://schemas.android.com/apk/res/android\n"
            "http://www.w3.org/2000/svg\n"
            "http://api.real-service.dev/v1\n"
            "http://localhost/x http://10.0.0.1/x http://sub.localhost:1234/x\n",
            "blob",
        )
        self.assertEqual([u["url"] for u in st.http_urls],
                         ["http://api.real-service.dev/v1", "http://10.0.0.1/x", "http://sub.localhost:1234/x"])
        self.assertEqual(st.http_url_count, 3)
        # "LocalHostDefaultProvider" and "changeme_in_identifier" are identifier collisions, not hits.
        self.assertEqual({p["pattern"] for p in st.placeholders}, {"localhost", "10.0.2.2", "example.com", "YOUR_API_KEY"})
        # localhost appears three times: localhost:8080, http://localhost/x and sub.localhost.
        self.assertEqual(st.placeholder_count, 6)

    def test_duplicate_secret_and_url_deduped_across_scans(self) -> None:
        st = _ScanState(ScanConfig())
        st.scan("http://api.real-service.dev/v1", "a")
        st.scan("http://api.real-service.dev/v1", "b")
        self.assertEqual(st.http_url_count, 1)
        self.assertEqual(st.secrets, [])
        self.assertEqual(st.placeholders, [])  # no placeholder patterns configured


class FixtureArtifactTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cfg = default_scan_config()
        cls.insecure = inspect_artifact(INSECURE_APK, cls.cfg)
        cls.flutter = inspect_artifact(FLUTTER_APK, cls.cfg)
        cls.v1 = inspect_artifact(V1_ONLY_APK, cls.cfg)

    def test_insecure_fixture_metadata(self) -> None:
        a = self.insecure
        self.assertEqual(a.type, "apk")
        self.assertEqual(a.app_id, "com.releasegate.insecure.fixture")
        self.assertEqual((a.version_code, a.version_name), (1, "1.0-bad"))
        self.assertEqual((a.min_sdk, a.target_sdk), (21, 28))
        self.assertEqual(a.sha256, sha256_file(INSECURE_APK))
        self.assertEqual(a.framework, "native-android")
        self.assertFalse(a.is_flutter)
        self.assertFalse(a.compose)
        self.assertEqual(a.class_count, 3)
        self.assertEqual(a.app_class_count, 1)
        self.assertIn("Lcom/releasegate/insecure/fixture/MainActivity;", a.app_class_samples)

    def test_insecure_fixture_findings_data(self) -> None:
        a = self.insecure
        self.assertEqual(
            {m["pattern"] for m in a.secrets},
            {"aws_access_key_id", "google_api_key", "stripe_live_secret_key", "github_token", "private_key_block"},
        )
        self.assertEqual(a.secret_count, 5)
        self.assertEqual(
            sorted(u["url"] for u in a.http_urls),
            ["http://example.org/portal", "http://insecure-endpoint.example.net/api/v1"],
        )
        self.assertEqual(a.http_url_count, 2)
        patterns = {p["pattern"] for p in a.placeholders}
        self.assertEqual(patterns, {"localhost", "10.0.2.2", "example.org", "your_api_key"})
        sources = {p["source"] for p in a.placeholders}
        self.assertIn("AndroidManifest.xml", sources)
        self.assertIn("classes.dex", sources)
        self.assertIn("assets/config.json", sources)
        self.assertEqual(set(a.trackers), {"applovin"})
        self.assertEqual(a.trackers["applovin"]["category"], "ads")
        self.assertEqual(set(a.debug_libs), {"JUnit"})
        self.assertEqual(a.prohibited_files, ["assets/local.properties"])
        self.assertFalse(a.baseline_profile_packaged)
        self.assertEqual(a.abis, ["arm64-v8a", "armeabi-v7a"])
        self.assertEqual(len(a.native_libs), 2)
        for lib in a.native_libs:
            self.assertFalse(lib.aligned)
            self.assertEqual(lib.min_load_align, 0x1000)
            self.assertEqual(lib.elf_class, 2)

    def test_flutter_fixture_detected(self) -> None:
        a = self.flutter
        self.assertEqual(a.framework, "flutter")
        self.assertTrue(a.is_flutter)
        self.assertTrue(a.flutter_debug_kernel_blob)

    def test_v1_only_fixture(self) -> None:
        self.assertEqual(self.v1.target_sdk, 36)
        self.assertEqual(self.v1.app_id, "com.releasegate.insecure.fixture")


class RealArtifactTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cfg = default_scan_config()
        cls.signed = inspect_artifact(SIGNED_AAB, cls.cfg)
        cls.unsigned = inspect_artifact(UNSIGNED_AAB, cls.cfg)
        cls.unsigned_apk = inspect_artifact(UNSIGNED_APK, cls.cfg)
        cls.debug = inspect_artifact(DEBUG_APK, cls.cfg)

    def test_signed_aab_inspection(self) -> None:
        a = self.signed
        self.assertEqual(a.type, "aab")
        self.assertEqual(a.app_id, "com.debk007.template")
        self.assertEqual((a.version_code, a.version_name), (1, "1.0"))
        self.assertEqual((a.min_sdk, a.target_sdk, a.compile_sdk), (24, 36, 37))
        self.assertEqual(a.framework, "native-android")
        self.assertTrue(a.compose)
        self.assertEqual(a.abis, ["arm64-v8a", "armeabi-v7a", "x86", "x86_64"])
        self.assertEqual(a.modules, ["base"])
        self.assertEqual(a.feature_modules, [])
        self.assertGreater(a.class_count, 15000)
        self.assertGreater(a.method_count, 100000)
        self.assertEqual(a.dex_files, ["base/dex/classes.dex", "base/dex/classes2.dex"])
        self.assertEqual(a.dex_parse_errors, [])
        self.assertTrue(a.native_libs)
        self.assertTrue(all(lib.aligned for lib in a.native_libs))
        self.assertTrue(all(lib.min_load_align >= 0x4000 for lib in a.native_libs))
        self.assertTrue(a.baseline_profile_packaged)
        self.assertTrue(any("baseline.prof" in e for e in a.baseline_profile_entries))
        self.assertEqual(a.trackers, {})
        self.assertEqual(a.debug_libs, {})
        self.assertEqual(a.prohibited_files, [])
        self.assertEqual(a.secret_count, 0)
        self.assertEqual(a.http_url_count, 0)
        # Library code includes the literal "http://localhost/" placeholder URL.
        self.assertEqual({p["pattern"] for p in a.placeholders}, {"localhost"})
        self.assertIn("base/dex/classes2.dex", {p["source"] for p in a.placeholders})
        self.assertGreater(a.scanned_text_files, 0)
        # Signing details (works via jarsigner or structural fallback).
        self.assertTrue(a.signing.present)
        self.assertEqual(len(a.signing.certs), 1)
        self.assertFalse(a.signing.certs[0].is_debug)
        self.assertIn("ReleaseGate Demo", a.signing.certs[0].subject)

    def test_unsigned_artifacts(self) -> None:
        for a in (self.unsigned, self.unsigned_apk):
            self.assertFalse(a.signing.present)
            self.assertEqual(a.signing.certs, [])
            self.assertIn(a.signing.verified, (False, None))

    def test_debug_apk_inspection(self) -> None:
        a = self.debug
        self.assertEqual(a.type, "apk")
        self.assertEqual(a.app_id, "com.debk007.template")
        self.assertTrue(a.signing.present)
        self.assertEqual(len(a.signing.certs), 1)
        self.assertTrue(a.signing.certs[0].is_debug)
        self.assertFalse(a.baseline_profile_packaged)
        self.assertTrue(a.compose)
        self.assertEqual(a.abis, ["arm64-v8a", "armeabi-v7a", "x86", "x86_64"])

    def test_summary_and_detail_serializable(self) -> None:
        import json

        summary = self.signed.to_summary_dict()
        detail = self.signed.to_detail_dict()
        self.assertEqual(summary["package"], "com.debk007.template")
        self.assertTrue(summary["signing"]["present"])
        self.assertEqual(detail["modules"], ["base"])
        self.assertIn("native_libs", detail)
        json.dumps(summary)
        json.dumps(detail)


class ArtifactErrorTest(unittest.TestCase):
    def test_missing_empty_and_non_zip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaises(ArtifactError) as ctx:
                inspect_artifact(root / "nope.apk")
            self.assertIn("not found", str(ctx.exception).lower())
            empty = root / "empty.apk"
            empty.write_bytes(b"")
            with self.assertRaises(ArtifactError):
                inspect_artifact(empty)
            text = root / "notes.txt"
            text.write_text("hello", encoding="utf-8")
            with self.assertRaises(ArtifactError):
                inspect_artifact(text)
            not_android = root / "not-android.zip"
            with zipfile.ZipFile(not_android, "w") as zf:
                zf.writestr("hello.txt", "world")
            with self.assertRaises(ArtifactError) as ctx:
                inspect_artifact(not_android)
            self.assertIn("Unsupported archive", str(ctx.exception))
            directory = root / "dir.apk"
            directory.mkdir()
            with self.assertRaises(ArtifactError):
                inspect_artifact(directory)

    def test_bad_apk_manifest_raises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad = root / "bad.apk"
            with zipfile.ZipFile(bad, "w") as zf:
                zf.writestr("AndroidManifest.xml", "this is not binary AXML")
            with self.assertRaises(ArtifactError) as ctx:
                inspect_artifact(bad)
            self.assertIn("manifest", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main()
