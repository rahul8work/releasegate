"""Unit tests for binary parsers: AXML, AAB proto XML, DEX, ELF alignment, DER/signing, manifests."""

from __future__ import annotations

import struct
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from releasegate.artifact import elf_load_alignments  # noqa: E402
from releasegate.axml import AxmlError, parse_axml  # noqa: E402
from releasegate.dex import DexError, parse_dex  # noqa: E402
from releasegate.manifest import (  # noqa: E402
    SourceManifestError,
    collect_string_values,
    get_app_id,
    get_cleartext_http_deeplinks,
    get_components,
    get_permissions,
    get_sdk_info,
    get_unprotected_exported_components,
    get_version_code,
    get_version_name,
    parse_source_manifest,
)
from releasegate.policy import (  # noqa: E402
    DEFAULT_PLACEHOLDER_PATTERNS,
    DEFAULT_HTTP_URL_ALLOWLIST,
)
from releasegate.protoxml import ProtoXmlError, parse_proto_xml  # noqa: E402
from releasegate.signing import (  # noqa: E402
    DEBUG_SUBJECT_RE,
    _structural_apk,
    parse_pkcs7_certificates,
    parse_x509_certificate,
    read_apk_signing_block_pairs,
)
from releasegate.xmlmodel import ANDROID_NS, to_bool, to_int  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
ARTIFACTS = ROOT / "examples" / "artifacts"
DEBUG_APK = ARTIFACTS / "upstream-debug.apk"
SIGNED_AAB = ARTIFACTS / "upstream-release-signed.aab"
UNSIGNED_APK = ARTIFACTS / "upstream-release-unsigned.apk"
INSECURE_APK = FIXTURES / "insecure-debug.apk"
V1_ONLY_APK = FIXTURES / "v1-only.apk"
FLUTTER_APK = FIXTURES / "flutter-debug.apk"


class AXMLTest(unittest.TestCase):
    def test_parse_upstream_debug_manifest(self) -> None:
        with zipfile.ZipFile(DEBUG_APK) as zf:
            root = parse_axml(zf.read("AndroidManifest.xml"))
        self.assertEqual(root.tag, "manifest")
        self.assertEqual(root.get("package", namespace=""), "com.debk007.template")
        self.assertEqual(root.get("versionCode"), 1)
        self.assertEqual(root.get("versionName"), "1.0")
        app = root.child("application")
        self.assertIsNotNone(app)
        self.assertEqual(app.get("name"), "com.debk007.template.MyApplication")
        self.assertIs(app.get("debuggable"), True)
        self.assertIs(app.get("allowBackup"), True)
        sdk = get_sdk_info(root)
        self.assertEqual((sdk["min_sdk"], sdk["target_sdk"]), (24, 36))
        self.assertEqual(get_permissions(root), [
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.POST_NOTIFICATIONS",
            "com.debk007.template.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
        ])
        # Debug APK leaks Compose tooling activities as exported components.
        unprotected = get_unprotected_exported_components(root)
        names = [c["name"] for c in unprotected]
        self.assertTrue(any("PreviewActivity" in n for n in names))
        # Launcher activity is never reported as unprotected.
        self.assertFalse(any(n.endswith("MainActivity") for n in names))

    def test_parse_fixture_debug_manifest(self) -> None:
        with zipfile.ZipFile(INSECURE_APK) as zf:
            root = parse_axml(zf.read("AndroidManifest.xml"))
        self.assertEqual(get_app_id(root), "com.releasegate.insecure.fixture")
        self.assertEqual(get_version_code(root), 1)
        self.assertEqual(get_version_name(root), "1.0-bad")
        self.assertEqual(root.attr("package", namespace="").prefix, "")
        app = root.child("application")
        self.assertIs(to_bool(app.get("debuggable")), True)
        self.assertIs(to_bool(app.get("usesCleartextTraffic")), True)
        sdk = get_sdk_info(root)
        self.assertEqual((sdk["min_sdk"], sdk["target_sdk"]), (21, 28))
        links = get_cleartext_http_deeplinks(root)
        self.assertEqual(len(links), 1)
        self.assertTrue(links[0]["component"].endswith("DeepLinkActivity"))
        self.assertEqual(links[0]["hosts"], ["insecure.example.org"])
        comps = {c["name"].rsplit(".", 1)[-1]: c for c in get_components(root)}
        self.assertTrue(comps["ProtectedReceiver"]["protected"])
        self.assertTrue(comps["ProtectedReceiver"]["exported"])
        self.assertFalse(comps["ExportedService"]["protected"])
        self.assertEqual(comps["MainActivity"]["launcher"], True)
        self.assertIn("android.permission.QUERY_ALL_PACKAGES", get_permissions(root))

    def test_axml_rejects_garbage(self) -> None:
        with self.assertRaises(AxmlError):
            parse_axml(b"")
        with self.assertRaises(AxmlError):
            parse_axml(b"\x01\x00\x08\x00" + b"\x00" * 32)
        with self.assertRaises(AxmlError):
            parse_axml(b"not xml at all, definitely not a binary manifest")

    def test_value_coercion(self) -> None:
        self.assertIs(to_bool("true"), True)
        self.assertIs(to_bool("false"), False)
        self.assertIsNone(to_bool("yes"))
        self.assertEqual(to_int("0x10"), 16)
        self.assertEqual(to_int("42"), 42)
        self.assertIsNone(to_int("42x"))


class ProtoXmlTest(unittest.TestCase):
    def test_parse_upstream_aab_manifest(self) -> None:
        with zipfile.ZipFile(SIGNED_AAB) as zf:
            root = parse_proto_xml(zf.read("base/manifest/AndroidManifest.xml"))
        self.assertEqual(root.tag, "manifest")
        self.assertEqual(get_app_id(root), "com.debk007.template")
        self.assertEqual(get_version_code(root), 1)
        self.assertEqual(get_version_name(root), "1.0")
        sdk = get_sdk_info(root)
        self.assertEqual((sdk["min_sdk"], sdk["target_sdk"]), (24, 36))
        app = root.child("application")
        self.assertEqual(app.get("name"), "com.debk007.template.MyApplication")
        self.assertIsNone(app.get("debuggable"))
        self.assertEqual(app.get("dataExtractionRules"), "@xml/data_extraction_rules")
        self.assertEqual(app.attr("theme", ANDROID_NS).namespace, ANDROID_NS)
        self.assertEqual(app.attr("theme", ANDROID_NS).prefix, "android")
        self.assertIn("android.permission.INTERNET", get_permissions(root))
        self.assertEqual(get_unprotected_exported_components(root), [])
        self.assertIn("com.debk007.template.MyApplication", collect_string_values(root))

    def test_proto_rejects_garbage(self) -> None:
        with self.assertRaises(ProtoXmlError):
            parse_proto_xml(b"")
        with self.assertRaises((ProtoXmlError, ValueError)):
            parse_proto_xml(b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff")


class DexTest(unittest.TestCase):
    def test_parse_fixture_dex(self) -> None:
        with zipfile.ZipFile(INSECURE_APK) as zf:
            dex = parse_dex(zf.read("classes.dex"), "classes.dex")
        self.assertEqual(dex.version, "035")
        self.assertGreaterEqual(dex.string_count, 10)
        self.assertIn("Lcom/releasegate/insecure/fixture/MainActivity;", dex.class_names)
        self.assertIn("Lcom/applovin/sdk/Ad;", dex.class_names)
        self.assertIn("Lorg/junit/Test;", dex.class_names)
        self.assertGreaterEqual(dex.method_count, 3)
        joined = "\n".join(dex.strings)
        self.assertIn("http://insecure-endpoint.example.net/api/v1", joined)
        self.assertIn("AIzayA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7", joined)

    def test_upstream_multidex_parse(self) -> None:
        with zipfile.ZipFile(SIGNED_AAB) as zf:
            names = [n for n in zf.namelist() if n.endswith(".dex")]
            self.assertEqual(names, ["base/dex/classes.dex", "base/dex/classes2.dex"])
            total_classes = 0
            strings = []
            for n in names:
                dex = parse_dex(zf.read(n), n)
                total_classes += len(dex.class_names)
                strings.append(dex.strings)
            self.assertGreater(total_classes, 15000)
            self.assertTrue(any("androidx.compose" in s for s in strings[0]))

    def test_dex_rejects_garbage(self) -> None:
        with self.assertRaises(DexError):
            parse_dex(b"", "empty.dex")
        with self.assertRaises(DexError):
            parse_dex(b"dex\n035\x00" + b"\x00" * 200, "bad.dex")


class ElfTest(unittest.TestCase):
    def test_aligned_real_library(self) -> None:
        with zipfile.ZipFile(SIGNED_AAB) as zf:
            name = [n for n in zf.namelist() if n.endswith(".so")][0]
            data = zf.read(name)
        elf_class, aligns = elf_load_alignments(data)
        self.assertIn(elf_class, (1, 2))
        self.assertTrue(aligns)
        self.assertTrue(all(a >= 0x4000 for a in aligns))

    def test_unaligned_fixture_library(self) -> None:
        with zipfile.ZipFile(INSECURE_APK) as zf:
            data = zf.read("lib/arm64-v8a/libold.so")
        elf_class, aligns = elf_load_alignments(data)
        self.assertEqual(elf_class, 2)
        self.assertEqual(aligns, [0x1000])
        self.assertFalse(all(a >= 0x4000 for a in aligns))

    def test_garbage_or_truncated_elf(self) -> None:
        self.assertEqual(elf_load_alignments(b""), (None, []))
        self.assertEqual(elf_load_alignments(b"not an elf file"), (None, []))
        elf_class, aligns = elf_load_alignments(b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 60)
        self.assertEqual((elf_class, aligns), (2, []))
        self.assertEqual(elf_load_alignments(b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 10), (None, []))


class SigningTest(unittest.TestCase):
    def test_fixture_structural_signing(self) -> None:
        info = _structural_apk(INSECURE_APK)
        self.assertTrue(info.present)
        self.assertIsNone(info.verified)  # structural only
        self.assertIn("v2", info.schemes)
        self.assertEqual(len(info.certs), 1)
        cert = info.certs[0]
        self.assertTrue(cert.is_debug)
        self.assertIn("CN=Android Debug", cert.subject)
        self.assertRegex(cert.sha256, r"^[0-9a-f]{64}$")
        self.assertTrue(cert.sha1)
        self.assertTrue(cert.not_before and cert.not_after)
        self.assertTrue(DEBUG_SUBJECT_RE.search(cert.subject))
        self.assertFalse(DEBUG_SUBJECT_RE.search("C=US, O=ReleaseGate, CN=ReleaseGate Demo"))
        # Signing block pairs should contain the v2 scheme id.
        pairs = read_apk_signing_block_pairs(INSECURE_APK)
        self.assertIn(0x7109871A, pairs)

    def test_unsigned_has_no_signing(self) -> None:
        info = _structural_apk(UNSIGNED_APK)
        self.assertFalse(info.present)
        self.assertEqual(info.certs, [])
        self.assertEqual(info.schemes, [])
        self.assertEqual(read_apk_signing_block_pairs(UNSIGNED_APK), {})

    def test_v1_only_fixture(self) -> None:
        info = _structural_apk(V1_ONLY_APK)
        self.assertTrue(info.present)
        self.assertEqual(info.schemes, ["v1"])
        self.assertTrue(info.v1_entries)
        self.assertEqual(len(info.certs), 1)
        self.assertFalse(info.certs[0].is_debug)
        # PKCS#7 extraction works directly as well
        with zipfile.ZipFile(V1_ONLY_APK) as zf:
            entry = [n for n in zf.namelist() if n.startswith("META-INF/") and n.endswith(".RSA")][0]
            certs = parse_pkcs7_certificates(zf.read(entry))
        self.assertEqual(len(certs), 1)
        self.assertEqual(certs[0].sha256, info.certs[0].sha256)

    def test_parse_x509_rejects_garbage(self) -> None:
        with self.assertRaises(ValueError):
            parse_x509_certificate(b"\x30\x03\x02\x01\x01")

    def test_signed_aab_fixture_has_jar_signature(self) -> None:
        with zipfile.ZipFile(SIGNED_AAB) as zf:
            entries = [n for n in zf.namelist() if n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC"))]
            self.assertTrue(entries)
            certs = parse_pkcs7_certificates(zf.read(entries[0]))
        self.assertEqual(len(certs), 1)
        self.assertFalse(certs[0].is_debug)
        self.assertIn("ReleaseGate Demo", certs[0].subject)
        self.assertEqual(certs[0].sha256, "6680b36e3a4a78942cd0e3f872b43b3866c8b6d2ac4cfc5f94ed90f53bca7f0f")


class SourceManifestTest(unittest.TestCase):
    def test_parse_bad_project_manifest(self) -> None:
        manifest = parse_source_manifest(FIXTURES / "bad-project/app/src/main/AndroidManifest.xml")
        self.assertEqual(manifest.tag, "manifest")
        self.assertIn("android.permission.READ_SMS", get_permissions(manifest))
        app = manifest.child("application")
        self.assertEqual(to_bool(app.get("debuggable")), True)
        self.assertEqual(app.get("allowBackup"), "true")
        self.assertEqual(len(get_unprotected_exported_components(manifest)), 0)  # launcher activity only

    def test_parse_invalid_manifest_raises(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "AndroidManifest.xml"
            bad.write_text("<manifest><application></manifest>", encoding="utf-8")
            with self.assertRaises(SourceManifestError):
                parse_source_manifest(bad)
            with self.assertRaises(SourceManifestError):
                parse_source_manifest(Path(td) / "missing.xml")


if __name__ == "__main__":
    unittest.main()
