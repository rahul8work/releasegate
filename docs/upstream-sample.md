# Upstream GitHub sample: real APK/AAB artifacts

To prove ReleaseGate against a real Android build (not only synthetic fixtures), the gate was developed and verified against an open-source GitHub Android project that was cloned and built locally with Gradle.

## 1. Source repository

| | |
| --- | --- |
| Repository | [`its-me-debk007/kotlin-android-mvvm-template`](https://github.com/its-me-debk007/kotlin-android-mvvm-template) |
| License | MIT |
| Commit | `08d1c3159061a708125a567abfae91bb11e91b7b` (2026-11-10, "Merge pull request #288 ... dependabot/gradle/com.android.application-9.5.1") |
| Local checkout | `examples/upstream-sample/` (shallow clone, `.git` retained) |
| Concept | Native Android app, Kotlin, Jetpack Compose Material 3, Hilt, KSP, Retrofit, OkHttp, Kotlinx Serialization, Coil, Navigation, Gradle 9.9.0 wrapper, AGP 9.5.1, Kotlin 2.4.21, single `:app` module |

The project's app module declares `namespace`/`applicationId = com.debk007.template`, `minSdk 24`, `targetSdk 36`, `compileSdk 36` (patched locally, see below), `versionCode 1`, `versionName "1.0"`, `isMinifyEnabled = false` on release, a Compose UI, and unit/instrumented test source files.

## 2. How the artifacts were built

Environment used: macOS x86_64, JDK 21 (`JAVA_HOME`), Android SDK platforms `android-37.0`, build-tools `36.1.0`/`37.0.0`, Gradle wrapper 9.9.0 from the repository.

1. Clone the upstream repository (depth 1) into `examples/upstream-sample/`.
2. **Local build-environment patch:** `app/build.gradle.kts` changed `compileSdk = 36` to `compileSdk = 37` because the resolved AndroidX dependencies' AAR metadata required compileSdk 37 (the first build failed in `:app:checkDebugAarMetadata` with a message recommending compileSdk 37.2+; the installed platform is `android-37.0`). This is the only working-tree change; `git diff` shows one line.
3. Build debug, unsigned release APK and unsigned release AAB with the repository's own Gradle wrapper:

   ```bash
   export JAVA_HOME=/path/to/jdk-21
   export ANDROID_HOME=/path/to/android-sdk
   cd examples/upstream-sample
   ./gradlew --no-daemon :app:assembleDebug :app:assembleRelease :app:bundleRelease
   ```

   Result: `BUILD SUCCESSFUL` (104 tasks). Outputs:
   - `app/build/outputs/apk/debug/app-debug.apk` (debug-signed by AGP)
   - `app/build/outputs/apk/release/app-release-unsigned.apk`
   - `app/build/outputs/bundle/release/app-release.aab`
4. Copy the artifacts to `examples/artifacts/`:
   - `upstream-debug.apk` (debug-signed, debuggable)
   - `upstream-release-unsigned.apk`
   - `upstream-release-unsigned.aab`
5. Create a throwaway demo signing key (not committed) and sign both release formats:

   ```bash
   keytool -genkeypair -keystore release-demo.jks -alias release-demo -keyalg RSA -keysize 2048 \
     -validity 10000 -storepass releasegate -keypass releasegate \
     -dname "CN=ReleaseGate Demo, OU=Release Engineering, O=ReleaseGate, L=Demo, ST=Demo, C=US"

   jarsigner -keystore release-demo.jks -storepass releasegate -keypass releasegate \
     -sigalg SHA256withRSA -digestalg SHA-256 \
     -signedjar examples/artifacts/upstream-release-signed.aab \
     examples/artifacts/upstream-release-unsigned.aab release-demo

   apksigner sign --ks release-demo.jks --ks-pass pass:releasegate --key-pass pass:releasegate \
     --ks-key-alias release-demo --min-sdk-version 24 --v4-signing-enabled false \
     --out examples/artifacts/upstream-release-signed.apk \
     examples/artifacts/upstream-release-unsigned.apk
   ```

   - Demo certificate SHA-256: `6680b36e3a4a78942cd0e3f872b43b3866c8b6d2ac4cfc5f94ed90f53bca7f0f`
   - It is pinned in `examples/releasegate.toml` and `examples/releasegate-strict.toml` via `android.allowed_signing_digests`.
   - The signed AAB SHA-256 is `fc4c86dff41a1475…` (printed in reports); approval evidence in the strict demo is bound to it at runtime.

## 3. What ReleaseGate observes in this real project

From `./releasegate check --project examples/upstream-sample --policy examples/releasegate.toml --artifact examples/artifacts/upstream-release-signed.aab` (report saved at `examples/reports/03-signed-aab.pass.txt`):

- **Concept:** `Native Android · Kotlin (minSdk 24, targetSdk 36, compileSdk 37) · 1 app module, 0 library/feature modules.`
- **Stack:** Jetpack Compose, Hilt, KSP, Retrofit, Kotlinx Serialization, Coil, Navigation, Material 3.
- **Edge-to-edge concept:** no opt-out attribute in release values XML, but no insets-handling signals found in main sources/resources (see below).
- **Toolchain:** AGP 9.5.1, Kotlin 2.4.21, Gradle wrapper 9.9.0; CI workflow `.github/workflows/build_apk.yml`.
- **Release build type:** R8/minification disabled, `debuggable=false`, `shrinkResources=false`; no signingConfig in source (external CI signing expected).
- **Tests:** 1 unit test file, 1 instrumented test file; frameworks JUnit 4, Espresso, Compose UI Test.
- **Artifact:** AAB, native Android + Compose, 8.83 MiB, 4 native libraries (libandroidx.graphics.path.so) across `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`, all 16 KB page-aligned (`PT_LOAD p_align = 0x4000` and ZIP offsets aligned).
- **Performance:** a baseline profile **is packaged** in the release app (`assets/dexopt/baseline.prof` in APK / `BUNDLE-METADATA/com.android.tools.build.profiles/baseline.prof` in AAB, merged by AGP from dependencies), even though the project has no app-specific `baseline-prof.txt` (`RG-SRC-006` advisory).
- **Signing:** verified cryptographically with `jarsigner`/`apksigner` when a JDK/SDK is available; signer is not the debug certificate and matches the pinned digest. Without a JVM, structural inspection extracts the same certificate and schemes.
- **Edge-to-edge gap found in the real app:** the app targets SDK 36 with a legacy `android:Theme.Material.Light.NoActionBar` theme and its 17 main Kotlin files contain no edge-to-edge/WindowInsets handling signals (`enableEdgeToEdge`, `WindowInsetsCompat`, `Scaffold`, `fitsSystemWindows`, …). Under Android 15+ enforced edge-to-edge, content can overlap system bars. **Default policy blocks the signed AAB with `RG-SRC-011`**; `examples/releasegate.toml` and `examples/releasegate-strict.toml` carry a labelled, time-boxed waiver (`expires = "2027-06-30"`) for this demo artifact so the PASS path can be shown. Removing that `[[waivers]]` block makes the signed AAB fail with `RG-SRC-011`.
- **Google Play policy findings:** `RG-PLAY-001` passes (all four ABIs include 64-bit counterparts). `RG-PLAY-002` fails as an **upcoming warning** because uncompressed DEX is **24.36 MiB** (> 10 MB app threshold), source release minification is disabled and no Play DEX optimization metrics are configured before the 2027-02-15 enforcement date. `RG-PLAY-004/005/006/007` skip without `play-policy.json` (optional evidence); `RG-PLAY-003` skips because no sign-in/auth signals are detected. In the strict demo, [`examples/evidence/play-policy.json`](../examples/evidence/play-policy.json) supplies DEX metrics (31%/28%/26%), Android vitals, memory P90 observations, Data safety declarations and all 13 Developer Policy attestations, so all applicable `RG-PLAY-*` rules pass.
- **Warnings found in the real app:** `RG-SRC-001` (release minify disabled), `RG-PLAY-002` (DEX > 10 MB with no optimization metrics — upcoming warning), `RG-SEC-003` (`http://localhost/` string inside library DEX, base/dex/classes2.dex), plus advisory `RG-SRC-006` (no app-specific baseline profile in source). These are non-blocking under the demo policy; `RG-ART-016` (versionCode progression vs Play baseline) is `SKIP` because no last published baseline is configured for the demo. The unsigned AAB is blocked by `RG-ART-004` and the debug APK by `RG-ART-005`, `RG-ART-006`, `RG-ART-008` and `RG-MAN-001` (Play-AAB policy, debug certificate, debuggable, and signer allowlist).

## 4. Demo results

`scripts/demo.sh` runs the full matrix and writes reports to `examples/reports/`. Latest run with JDK 21 + Android SDK available (cryptographic signature verification active):

| Scenario | Decision | Pass | Fail | Skip | Waived | Blocking |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 01 unsigned release AAB (demo policy) | BLOCKED | 36 | 5 | 21 | 1 | 1 (`RG-ART-004`) |
| 02 debug APK (demo policy) | BLOCKED | 34 | 10 | 18 | 1 | 4 |
| 03 signed release AAB (demo policy) | PASS | 39 | 4 | 19 | 1 | 0 |
| 04 strict policy, all evidence missing | BLOCKED | 39 | 12 | 11 | 1 | 9 (4 evidence + 5 Play policy) |
| 05 strict policy + full evidence (`--release-evidence`, `--play-policy`) | PASS | 49 | 3 | 10 | 1 | 0 |
| 06 insecure fixture + bad project (defaults) | BLOCKED | 12 | 28 | 23 | 0 | 10 |

Artifacts saved under `examples/reports/`: console text reports, JSON reports, Markdown reports (`03`, `05`, `06`), SARIF report (`03`), the full `inspect` JSON (`07`) and the approval JSON used by the strict run (`05-release-evidence.used.json`). The strict run passes both `--release-evidence` and `--play-policy examples/evidence/play-policy.json`; the strict policy enables all `[play_policy] require_*` flags (attestations, Data safety, vitals, memory metrics) and `enforce_upcoming = true`.

## 5. Synthetic test fixtures

Because real apps rarely contain every bad configuration at once, `scripts/build_test_fixtures.py` (aapt2 + d8 + zipalign + apksigner) builds tiny intentionally insecure APKs under `tests/fixtures/`:

- `insecure-debug.apk` — debug-signed, `debuggable=true`, `usesCleartextTraffic=true`, `allowBackup=true` without rules, targetSdk 28 (< 36), minSdk 21 (< 23), `QUERY_ALL_PACKAGES` + `READ_SMS`, exported unprotected activity/service, cleartext `http` deep link, 5 embedded high-confidence secrets, 2 cleartext URLs, placeholder hosts (`localhost`, `10.0.2.2`, `example.org`, `YOUR_API_KEY`), packaged AppLovin and JUnit classes, `assets/local.properties`, and 4 KB-aligned native libraries (`p_align=0x1000`).
- `v1-only.apk` — v1-only signed, targetSdk 36, non-debug certificate (exercises `RG-ART-007` and verification failure/structure extraction).
- `flutter-debug.apk` — Flutter debug layout with `assets/flutter_assets/kernel_blob.bin` (exercises `RG-ART-010` and Flutter concept detection).

`tests/fixtures/bad-project/` is a synthetic Gradle project with debug signing, `isDebuggable=true`, minify disabled, unpinned snapshot Gradle wrapper, compileSdk 33 < targetSdk 36, dynamic/SNAPSHOT dependencies, a blocked dependency, unsafe source manifests (debug overlay correctly ignored) and no tests or baseline profile. Paired with `insecure-debug.apk`, it exercises source rules and source↔artifact drift (`RG-DRF-*`).

`tests/fixtures/good-project/` is a clean synthetic Gradle project whose declared applicationId/version/SDKs match the signed upstream AAB (`com.debk007.template`, versionCode 1, versionName 1.0, minSdk 24, targetSdk 36, compileSdk 37). It enables R8 minify/shrink, pins the Gradle wrapper and dependencies, has a unit test, baseline profile, safe manifest, a release theme without opt-out and a `MainActivity.kt` using `enableEdgeToEdge()` + `WindowInsetsCompat`/`setOnApplyWindowInsetsListener`. With the signed AAB it passes the default policy cleanly (63 rules evaluated: 40 passed, 2 non-blocking warnings — `RG-SEC-003` third-party `http://localhost/` string and upcoming `RG-PLAY-002` DEX threshold warning — and 21 skipped) and exercises `RG-SRC-010`, `RG-SRC-011`, drift, evidence and Google Play policy flows (`RG-PLAY-001/002/003`). Scenario tests also cover stale/reused `versionCode` vs a Play baseline (`RG-ART-016`), theme opt-out blocking, debug overlay opt-out ignored, missing insets signals, targetSdk < 35 skip and cross-platform skip.
