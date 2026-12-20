# ReleaseGate report — BLOCKED ⛔

**Decision:** `BLOCKED` (exit 1) · **Track:** `production` · **Policy pack:** `2026.12` · **Generated:** 2026-12-20T11:34:42.261693Z
**Reasons:** 10 blocker-severity finding(s); Blocking rules: RG-SRC-002, RG-SRC-003, RG-SRC-008, RG-ART-005, RG-ART-015, RG-MAN-001, RG-MAN-003, RG-MAN-011, RG-SEC-001, RG-DRF-002

| Artifact | Type | Size | Package | Version | min/target SDK | SHA-256 | Signing |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `tests/fixtures/insecure-debug.apk` | apk | 0.04 MiB | `com.releasegate.insecure.fixture` | 1.0-bad (1) | 21/28 | `300948733c2c62d3…` | verified (apksigner; v1, v2, v3) |

## Project concept

- Project concept: Native Android · Kotlin (minSdk 21, targetSdk 36, compileSdk 33) · 1 app module, 0 library/feature modules.
- Detected stack: OkHttp, Coroutines.
- Toolchain: Gradle wrapper 9.9.0-20261219-snapshot; no CI configuration detected.
- Release build type in :app: R8/minification disabled, debuggable=true, shrinkResources=false. Unminified release bytecode is easy to inspect and larger than necessary.
- No automated test source files were found; the project currently relies on manual verification.
- Source manifest declares permissions: android.permission.INTERNET, android.permission.READ_SMS.
- Artifact concept — insecure-debug.apk: APK native-android · 0.0 MiB · 2 native lib(s) across arm64-v8a, armeabi-v7a.
- Packaged SDK inventory: AppLovin MAX [ads]. Ad SDKs are present without a detected Google UMP consent SDK; confirm your consent flow and data-safety declarations.
- Native library concept: 2 of 2 .so files are not 16 KB aligned (e.g. arm64-v8a/libold.so).
- Debug/test libraries are packaged: JUnit.
- Performance concept: no baseline profile is packaged in the artifact; only unprofiled execution is available.

## Summary

| Passed | Failed | Skipped | Waived | Blocking | Blockers | Warnings | Advisory | Rules evaluated |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 12 | 28 | 23 | 0 | 10 | 10 | 15 | 3 | 63 (disabled: 0) |

## Blocking findings (10)

| Rule | Title | Severity | Message | Fix / Waiver |
| --- | --- | --- | --- | --- |
| `RG-ART-005` | Artifact is not signed with the Android debug certificate | blocker | Artifact is signed with the Android debug certificate: CN=Android Debug, O=Android, C=US (SHA-256 3d7536450e6aaf00…) | Sign the artifact with the real upload/release key and ensure the release build type uses a release signingConfig. |
| `RG-ART-015` | No keystores, private keys or local config files are packaged | blocker | 1 prohibited keystore/private-key/local-config file(s) are packaged: assets/local.properties | Remove the files from source sets/assets, add them to .gitignore, rotate any exposed credentials, and enforce a packaging exclude block in Gradle. |
| `RG-DRF-002` | Artifact versionCode matches project source | blocker | Artifact versionCode 1 does not match source :app ([7]) | Make versionCode statically resolvable in build.gradle(.kts) (or pass a matching source checkout) and rebuild so the artifact carries the reviewed version code. |
| `RG-MAN-001` | Artifact manifest is not debuggable | blocker | Packaged manifest sets android:debuggable="true" on <application> | Remove debug manifest overlays from the release variant, ensure debuggable is false, and rebuild the release artifact. |
| `RG-MAN-003` | Cleartext production traffic is disabled | blocker | Packaged manifest sets android:usesCleartextTraffic="true" on <application> | Remove usesCleartextTraffic="true", serve endpoints over HTTPS, and target a current SDK. If debug HTTP access is needed, scope it to a debug-only networkSecurityConfig and do not ship it in release. |
| `RG-MAN-011` | Packaged target SDK meets Play/policy minimum | blocker | Packaged targetSdk 28 is below the policy minimum 36 (policy pack 2026.12) | Raise targetSdk to at least 36 (and compileSdk to the matching platform), fix Android behavior changes, rebuild and retest. Only lower android.min_target_sdk with documented approval for non-Play tracks. |
| `RG-SEC-001` | No hardcoded secrets detected in artifact | blocker | 5 hardcoded secret match(es) detected (patterns: aws_access_key_id, github_token, google_api_key, private_key_block, stripe_live_secret_key); values are redacted in this report | Revoke and rotate the leaked credential immediately, remove it from source/history, and move the secret behind a backend or short-lived token exchange. Restrict API keys with provider allowlists and rebuild. |
| `RG-SRC-002` | Release build type is not debuggable | blocker | Release build type sets debuggable/isDebuggable = true in :app | Remove debuggable = true / isDebuggable = true from the release build type and rebuild. |
| `RG-SRC-003` | Release build type does not use debug signing | blocker | Release build type references the debug signing configuration in :app | Configure a release signing config loaded from environment variables or CI secrets, or sign the artifact in a dedicated CI step with the upload key. Never reference signingConfigs.debug from release. |
| `RG-SRC-008` | Source manifests do not opt release into unsafe flags | blocker | 2 unsafe release flag(s) found in source manifests: app/src/main/AndroidManifest.xml: android:debuggable=true, app/src/main/AndroidManifest.xml: android:usesCleartextTraffic=true | Remove android:debuggable/android:testOnly/android:usesCleartextTraffic="true" from release manifests. Keep debug-only flags in src/debug/AndroidManifest.xml, which is excluded from release builds. |

## Warnings (non-blocking) (15)

| Rule | Title | Severity | Message | Fix / Waiver |
| --- | --- | --- | --- | --- |
| `RG-ART-012` | Native libraries support 16 KB page sizes | warning | 2 of 2 native library file(s) are not 16 KB page-size aligned across arm64-v8a, armeabi-v7a: arm64-v8a/libold.so (ELF p_align=0x1000, ZIP offset alignment=aligned); armeabi-v7a/libold.so (ELF p_align=0x1000, ZIP offset alignment=aligned) | Upgrade AGP and NDK to 16 KB-capable versions, set packaging jniLibs.useLegacyPackaging = false (default in current AGP), rebuild all .so files with -Wl,-z,max-page-size=16384, and verify with the 16 KB page-size tool. |
| `RG-ART-014` | No debug/test libraries are packaged in release | warning | Debug/test libraries are packaged in release DEX: JUnit (1 class sample(s)) | Move test, LeakCanary and Chucker dependencies to debugImplementation/testImplementation/androidTestImplementation and rebuild the release artifact. |
| `RG-DRF-003` | Artifact versionName matches project source | warning | Artifact versionName '1.0-bad' does not match source :app (['9.9']) | Rebuild from the audited commit or align versionName in the module's defaultConfig/flavors. |
| `RG-DRF-004` | Artifact SDK levels match project source | warning | Artifact SDK levels do not match source :app: targetSdk artifact=28 source=[36] | Rebuild the artifact from the audited source and selected flavor, and verify the targetSdk reported by the build matches releasegate.toml policy expectations. |
| `RG-MAN-004` | Backup posture is reviewed | warning | android:allowBackup is enabled without dataExtractionRules or fullBackupContent rules | Set android:allowBackup="false", or provide res/xml dataExtractionRules + fullBackupContent that exclude sensitive data. Set manifest.backup_policy = "block" to forbid allowBackup=true entirely, or "allow" to accept it. |
| `RG-MAN-005` | Exported components are protected or launcher-only | warning | 2 exported component(s) lack a permission and are not the launcher activity: activity .DeepLinkActivity, service .ExportedService | Set android:exported="false" where external access is unnecessary, protect exported components with a signature-level android:permission, validate all intent/data inputs, and waive only reviewed deep-link surfaces. |
| `RG-MAN-006` | Restricted permissions are reviewed | warning | 2 restricted/special-access permission(s) require review or removal: android.permission.QUERY_ALL_PACKAGES, android.permission.READ_SMS | Remove unneeded restricted permissions from manifests and dependencies, or add approved permission names to permissions.review_allow in releasegate.toml with documented justification. |
| `RG-MAN-010` | Deep links do not use cleartext http scheme | warning | 1 component(s) register cleartext http:// deep links: .DeepLinkActivity (insecure.example.org) | Switch deep links to https:// with android:autoVerify="true" and assetlinks.json, or use a custom scheme only for internal navigation without sensitive parameters. |
| `RG-MAN-012` | Packaged min SDK meets policy floor | warning | Packaged minSdk 21 is below the policy floor 23 | Raise minSdk to the policy floor and verify library and device coverage, or adjust android.min_supported_sdk with product approval. |
| `RG-PRJ-002` | Gradle wrapper is pinned | warning | Gradle wrapper is not pinned: distributionUrl is not pinned to a stable release: https://services.gradle.org/distributions/gradle-9.9.0-20261219-snapshot-bin.zip; gradle/wrapper/gradle-wrapper.jar is missing; gradlew is missing | Commit gradle/wrapper/gradle-wrapper.properties with a versioned distributionUrl such as gradle-9.9.0-bin.zip and keep gradlew, gradlew.bat and gradle-wrapper.jar in the repository. |
| `RG-SEC-002` | No insecure http:// endpoints referenced in artifact | warning | 2 cleartext http:// endpoint(s) referenced in the artifact (e.g. http://example.org/portal, http://insecure-endpoint.example.net/api/v1) | Replace http:// endpoints with https://, remove dead cleartext URLs, or add reviewed non-runtime/namespace URLs to security.http_url_allowlist. |
| `RG-SEC-003` | No placeholder or development hosts in artifact | warning | 8 placeholder/development match(es) for patterns [10.0.2.2, example.org, localhost, your_api_key] in 3 source(s): AndroidManifest.xml, assets/config.json, classes.dex | Replace placeholder values with the production configuration, inject environment values at build time from CI secrets, or narrow security.placeholder_patterns for intentional matches. |
| `RG-SRC-001` | Release build type enables R8 minification | warning | Release build type has minification disabled (isMinifyEnabled/minifyEnabled = false) in :app | Set isMinifyEnabled = true (Kotlin DSL) or minifyEnabled true (Groovy) on the release build type, add proguard-rules.pro for reflection-heavy libraries and archive the generated mapping.txt. |
| `RG-SRC-004` | Release dependencies are pinned | warning | 2 release dependency declaration(s) use dynamic or SNAPSHOT versions: com.squareup.okhttp3:okhttp:4.+ (implementation), org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0-SNAPSHOT (implementation) | Pin dependency versions in build.gradle(.kts) or gradle/libs.versions.toml, use a lockfile or dependency verification, and remove SNAPSHOT versions before release. |
| `RG-SRC-009` | compileSdk is declared and at least targetSdk | warning | compileSdk is lower than targetSdk: :app: compileSdk 33 < targetSdk 36 | Raise compileSdk (and install the matching SDK platform) so that compileSdk >= targetSdk. |

## Advisory findings (3)

| Rule | Title | Severity | Message | Fix / Waiver |
| --- | --- | --- | --- | --- |
| `RG-ART-013` | Baseline profile is packaged in the artifact | info | No baseline profile entry (assets/dexopt/baseline.prof or AAB profile metadata) is packaged in the artifact | Add androidx.baselineprofile generation for app startup journeys, or raise the severity of this rule if your performance program requires an app baseline. |
| `RG-SRC-005` | Automated test sources are present | info | No automated test source files (src/test or src/androidTest) were found in the project | Add tests under src/test (JVM/Robolectric) or src/androidTest (instrumented/Compose) and pass the produced JUnit XML report with --test-report so RG-EVD-001 enforces passing results. |
| `RG-SRC-006` | Baseline profile is configured | info | No app-specific baseline-profile file, plugin or module was found in source | Add app/src/main/baseline-prof.txt generated with the androidx.baselineprofile plugin and a macrobenchmark module (or set "RG-SRC-006" = "off" if baseline profiles are tracked elsewhere). |

<details><summary>Skipped rules (23)</summary>

| Rule | Message |
| --- | --- |
| `RG-SRC-007` | No security.blocked_dependencies configured; forbidden-dependency check skipped |
| `RG-SRC-010` | No release res/values* XML files were found to inspect for an edge-to-edge opt-out |
| `RG-SRC-011` | No main Kotlin/Java or resource XML files were found to inspect for edge-to-edge handling |
| `RG-ART-006` | No android.allowed_signing_digests configured; signer allowlist check skipped |
| `RG-ART-007` | APK Signature Scheme v2+ is only mandatory for targetSdk >= 30 (artifact targetSdk 28) |
| `RG-ART-008` | gate.play_aab_only is false; Play AAB requirement not enforced |
| `RG-ART-010` | Artifact is not a Flutter build (framework: native-android); check not applicable |
| `RG-ART-016` | No android.last_published_version_code configured (or --last-published-version-code); cannot compare against the published release versionCode |
| `RG-MAN-007` | No permissions.deny configured; denied-permission check skipped |
| `RG-MAN-008` | No permissions.allow_only configured; allowlist check skipped |
| `RG-MAN-009` | manifest.require_network_security_config is false; network security config check skipped |
| `RG-SEC-004` | No privacy.blocked_trackers configured; blocked-SDK check skipped |
| `RG-PLAY-007` | No --play-policy supplied and play_policy.require_data_safety is false; Data safety declaration consistency not enforced |
| `RG-ART-009` | Need at least two readable artifacts to compare |
| `RG-EVD-001` | No --test-report supplied and evidence.require_test_report is false; test evidence not enforced |
| `RG-EVD-002` | No --coverage-xml supplied and evidence.require_coverage is false; coverage threshold not enforced |
| `RG-EVD-003` | No R8 mapping was supplied via --mapping or discovered in build outputs, and evidence.require_mapping is false |
| `RG-EVD-004` | evidence.require_release_approval is false and no --release-evidence was supplied; approval check skipped |
| `RG-EVD-005` | evidence.require_release_approval is false and no --release-evidence was supplied; smoke/rollback evidence check skipped |
| `RG-PLAY-003` | No user sign-in detected or declared; the Zero-Tap Sign-In restoration requirement does not apply (declare has_user_sign_in=true in play-policy.json for cross-platform or externally provided auth) |
| `RG-PLAY-004` | No Play Android vitals metrics supplied (play-policy.json vitals); bad-behavior thresholds not evaluated (set play_policy.require_vitals=true to make them mandatory) |
| `RG-PLAY-005` | No Play memory usage P90 metrics supplied (play-policy.json memory_usage); memory thresholds not evaluated (set play_policy.require_memory_metrics=true to make them mandatory) |
| `RG-PLAY-006` | No --play-policy supplied and play_policy.require_policy_attestations is false; Developer Policy attestations not enforced |

</details>
