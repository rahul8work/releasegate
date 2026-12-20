#!/usr/bin/env python3
"""Build small intentionally-insecure APK fixtures for ReleaseGate's test-suite.

This is a maintainer tool, not required to use ReleaseGate. It uses Android
SDK build-tools (aapt2, d8, zipalign, apksigner) and a JDK (javac, keytool).
The generated APKs are committed under tests/fixtures so the test-suite runs
without the Android SDK or a JVM.

Usage:
    JAVA_HOME=/path/to/jdk ANDROID_HOME=/path/to/android-sdk python3 scripts/build_test_fixtures.py
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "tests" / "fixtures"

SECRET_STRINGS = [
    "AIzayA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7",           # google_api_key (35 chars after AIza)
    "AKIAIOSFODNN7EXAMPLE",                                 # aws_access_key_id
    "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUv",                 # stripe_live_secret_key
    "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",             # github_token
    "-----BEGIN RSA PRIVATE KEY-----",                     # private_key_block
]
URL_STRINGS = [
    "http://insecure-endpoint.example.net/api/v1",
    "https://api.real-service.dev/v1",
    "http://localhost:8080/debug",
]
PLACEHOLDER_STRINGS = ["http://10.0.2.2:9000", "YOUR_API_KEY", "http://example.org/portal"]

MAIN_JAVA = """package com.releasegate.insecure.fixture;

public final class MainActivity {
    public static final String[] CONFIG = new String[] {
%s
    };
    public MainActivity() {}
}
""" % ",\n".join(f'        "{s}"' for s in SECRET_STRINGS + URL_STRINGS + PLACEHOLDER_STRINGS)

APPLOVIN_JAVA = """package com.applovin.sdk;
public final class Ad { public static final String TAG = "applovin-fixture"; public Ad() {} }
"""
JUNIT_JAVA = """package org.junit;
public final class Test { public static final String TAG = "junit-fixture"; public Test() {} }
"""

MANIFEST_TEMPLATE = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.releasegate.insecure.fixture"
    android:versionCode="1"
    android:versionName="1.0-bad">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="{target_sdk}" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.QUERY_ALL_PACKAGES" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <application
        android:name=".FixtureApp"
        android:label="ReleaseGate Insecure Fixture"
        android:debuggable="{debuggable}"
        android:allowBackup="true"
        android:usesCleartextTraffic="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <activity android:name=".DeepLinkActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="http" android:host="insecure.example.org" />
            </intent-filter>
        </activity>
        <service android:name=".ExportedService" android:exported="true" />
        <receiver android:name=".ProtectedReceiver" android:exported="true" android:permission="android.permission.DUMP">
            <intent-filter><action android:name="android.intent.action.BOOT_COMPLETED" /></intent-filter>
        </receiver>
        <meta-data android:name="com.releasegate.fixture.API_BASE" android:value="http://localhost:8080/api" />
    </application>
</manifest>
"""


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    print("+", " ".join(cmd))
    proc = subprocess.run(cmd, env=env, text=True, capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"Command failed ({proc.returncode}): {' '.join(cmd)}")


def find_sdk_root() -> Path:
    for env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(env):
            return Path(os.environ[env]).expanduser()
    for candidate in (Path.home() / "Library/Android/sdk", Path.home() / "Android/Sdk"):
        if candidate.exists():
            return candidate
    raise SystemExit("Android SDK not found; set ANDROID_HOME")


def newest_dir(parent: Path) -> Path:
    def key(p: Path):
        return tuple(int(x) for x in __import__("re").findall(r"\d+", p.name)) or (0,)
    return sorted([p for p in parent.iterdir() if p.is_dir()], key=key, reverse=True)[0]


def build_classes(work: Path, javac: str, d8: str, android_jar: Path) -> Path:
    src = work / "src"
    files = []
    for rel, content in (
        ("com/releasegate/insecure/fixture/MainActivity.java", MAIN_JAVA),
        ("com/applovin/sdk/Ad.java", APPLOVIN_JAVA),
        ("org/junit/Test.java", JUNIT_JAVA),
    ):
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        files.append(str(p))
    classes_dir = work / "classes"
    classes_dir.mkdir()
    run([javac, "-source", "11", "-target", "11", "-cp", str(android_jar), "-d", str(classes_dir), *files])
    dex_dir = work / "dex"
    dex_dir.mkdir()
    inputs = [str(p) for p in classes_dir.rglob("*.class")]
    run([d8, "--lib", str(android_jar), "--min-api", "21", "--output", str(dex_dir), *inputs])
    dex_dir.joinpath("classes.dex").rename(work / "classes.dex")
    return work / "classes.dex"


def make_unaligned_elf() -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    phoff = 64
    header = struct.pack("<HHIQQQIHHHHHH", 3, 0xB7, 1, 0, phoff, 0, 0, 64, 56, 1, 0, 0, 0)
    total = 4096
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)  # PT_LOAD, p_align 4 KB
    return ident + header + b"\x00" * (phoff - 64) + phdr + b"\x00" * (total - phoff - 56)


def add_entries(src_apk: Path, dest_zip: Path, extra: dict[str, bytes]) -> None:
    with zipfile.ZipFile(src_apk) as zin, zipfile.ZipFile(dest_zip, "w") as zout:
        names = set()
        for info in zin.infolist():
            data = zin.read(info)
            zi = zipfile.ZipInfo(info.filename, date_time=(1981, 1, 1, 0, 0, 0))
            zi.compress_type = info.compress_type
            zout.writestr(zi, data)
            names.add(info.filename)
        for name, data in extra.items():
            if name in names:
                continue
            zi = zipfile.ZipInfo(name, date_time=(1981, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_STORED if name.endswith(".so") else zipfile.ZIP_DEFLATED
            zout.writestr(zi, data)


def build_base_apk(work: Path, tag: str, target_sdk: int, debuggable: str, manifest_tpl: str,
                   aapt2: str, android_jar: Path, extra: dict[str, bytes]) -> Path:
    manifest = work / f"AndroidManifest-{tag}.xml"
    manifest.write_text(manifest_tpl.format(target_sdk=target_sdk, debuggable=debuggable), encoding="utf-8")
    link_out = work / f"linked-{tag}.apk"
    run([aapt2, "link", "-o", str(link_out), "--manifest", str(manifest), "-I", str(android_jar)])
    merged = work / f"merged-{tag}.apk"
    entries = {
        "classes.dex": (work / "classes.dex").read_bytes(),
        "assets/config.json": (
            '{"api_base":"http://10.0.2.2:9000","docs":"https://developer.android.com","key":"YOUR_API_KEY"}\n'
        ).encode(),
        "assets/local.properties": b"sdk.dir=/Users/developer/Android/sdk\n",
        **extra,
    }
    add_entries(link_out, merged, entries)
    return merged


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT))
    args = ap.parse_args()
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    sdk = find_sdk_root()
    build_tools = newest_dir(sdk / "build-tools")
    platform_root = newest_dir(sdk / "platforms")
    android_jar = platform_root / "android.jar"
    aapt2 = str(build_tools / "aapt2")
    d8 = str(build_tools / "d8")
    zipalign = str(build_tools / "zipalign")
    apksigner = str(build_tools / "apksigner")
    java_home = os.environ.get("JAVA_HOME")
    java_bin = Path(java_home) / "bin" if java_home else None
    javac = str(java_bin / "javac") if java_bin and (java_bin / "javac").exists() else shutil.which("javac")
    keytool = str(java_bin / "keytool") if java_bin and (java_bin / "keytool").exists() else shutil.which("keytool")
    if not javac or not keytool:
        raise SystemExit("javac/keytool not found; set JAVA_HOME to a JDK 17+")
    if not os.access(d8, os.X_OK) or not os.access(apksigner, os.X_OK):
        raise SystemExit("d8/apksigner not executable; build-tools shell scripts need JAVA_HOME on PATH")

    env = dict(os.environ)
    if java_home:
        env["PATH"] = str(Path(java_home) / "bin") + os.pathsep + env.get("PATH", "")

    def run_env(cmd: list[str], **kw) -> None:
        print("+", " ".join(cmd))
        proc = subprocess.run(cmd, env=env, text=True, capture_output=True, **kw)
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout)
            sys.stderr.write(proc.stderr)
            raise SystemExit(f"Command failed ({proc.returncode}): {' '.join(cmd)}")

    run = run_env  # use JAVA_HOME-aware environment for all tools

    with tempfile.TemporaryDirectory(prefix="rg-fixtures-") as td:
        work = Path(td)
        build_classes(work, javac, d8, android_jar)

        # Debug keystore and a separate non-debug fixture key.
        debug_ks = work / "debug.jks"
        release_ks = work / "fixture-release.jks"
        run([keytool, "-genkeypair", "-keystore", str(debug_ks), "-alias", "androiddebugkey", "-keyalg", "RSA",
             "-keysize", "2048", "-validity", "10000", "-storepass", "android", "-keypass", "android",
             "-dname", "CN=Android Debug, O=Android, C=US"])
        run([keytool, "-genkeypair", "-keystore", str(release_ks), "-alias", "fixture", "-keyalg", "RSA",
             "-keysize", "2048", "-validity", "10000", "-storepass", "fixturepass", "-keypass", "fixturepass",
             "-dname", "CN=ReleaseGate Fixture, O=ReleaseGate, C=US"])

        extra_common = {
            "lib/arm64-v8a/libold.so": make_unaligned_elf(),
            "lib/armeabi-v7a/libold.so": make_unaligned_elf(),
        }
        base_debug = build_base_apk(work, "debug", 28, "true", MANIFEST_TEMPLATE, aapt2, android_jar, extra_common)
        aligned_debug = work / "aligned-debug.apk"
        run([zipalign, "-f", "4", str(base_debug), str(aligned_debug)])
        # Sign debug APK with debug certificate (v1+v2+v3).
        run([apksigner, "sign", "--ks", str(debug_ks), "--ks-pass", "pass:android", "--key-pass", "pass:android",
             "--ks-key-alias", "androiddebugkey", "--min-sdk-version", "21", "--v4-signing-enabled", "false", "--out", str(out_dir / "insecure-debug.apk"),
             str(aligned_debug)])

        # V1-only signed release-ish fixture targeting SDK 36 (triggers RG-ART-007).
        base_v1 = build_base_apk(work, "v1", 36, "false", MANIFEST_TEMPLATE, aapt2, android_jar, extra_common)
        aligned_v1 = work / "aligned-v1.apk"
        run([zipalign, "-f", "4", str(base_v1), str(aligned_v1)])
        run([apksigner, "sign", "--ks", str(release_ks), "--ks-pass", "pass:fixturepass", "--key-pass", "pass:fixturepass",
             "--ks-key-alias", "fixture", "--min-sdk-version", "24",
             "--v1-signing-enabled", "true", "--v2-signing-enabled", "false", "--v3-signing-enabled", "false",
             "--v4-signing-enabled", "false", "--out", str(out_dir / "v1-only.apk"), str(aligned_v1)])

        # Flutter debug-layout fixture: add flutter_assets/kernel_blob.bin to the debug base.
        flutter_merged = work / "flutter-merged.apk"
        base_plain = build_base_apk(work, "flutter", 28, "true", MANIFEST_TEMPLATE, aapt2, android_jar, extra_common)
        add_entries(base_plain, flutter_merged, {
            "assets/flutter_assets/kernel_blob.bin": b"\x00flutter-jit-kernel-fixture\x00",
            "assets/flutter_assets/AssetManifest.json": b"{}\n",
        })
        aligned_flutter = work / "aligned-flutter.apk"
        run([zipalign, "-f", "4", str(flutter_merged), str(aligned_flutter)])
        run([apksigner, "sign", "--ks", str(debug_ks), "--ks-pass", "pass:android", "--key-pass", "pass:android",
             "--ks-key-alias", "androiddebugkey", "--min-sdk-version", "21", "--v4-signing-enabled", "false", "--out", str(out_dir / "flutter-debug.apk"),
             str(aligned_flutter)])

    for f in sorted(out_dir.glob("*.apk")):
        print(f"wrote {f} ({f.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
