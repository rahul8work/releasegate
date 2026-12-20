# ReleaseGate report — PASS ✅

**Decision:** `PASS` (exit 0) · **Track:** `production` · **Policy pack:** `2026.12` · **Generated:** 2026-12-20T11:34:25.808891Z
**Policy:** `examples/releasegate.toml`
**Reasons:** No blocking findings; 3 warning-severity finding(s) are non-blocking (fail_on_warnings is false); 1 advisory finding(s)

| Artifact | Type | Size | Package | Version | min/target SDK | SHA-256 | Signing |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `examples/artifacts/upstream-release-signed.aab` | aab | 8.83 MiB | `com.debk007.template` | 1.0 (1) | 24/36 | `fc4c86dff41a1475…` | verified (jarsigner; jar) |

## Project concept

- Project concept: Native Android · Kotlin (minSdk 24, targetSdk 36, compileSdk 37) · 1 app module, 0 library/feature modules.
- Detected stack: Jetpack Compose, Hilt, KSP, Retrofit, Kotlinx Serialization, Coil, Navigation, Material 3….
- Toolchain: AGP 9.5.1, Kotlin 2.4.21, Gradle wrapper 9.9.0; CI detected in .github/workflows/build_apk.yml.
- Release build type in :app: R8/minification disabled, debuggable=false, shrinkResources=false. Unminified release bytecode is easy to inspect and larger than necessary.
- No release signingConfig is declared in source; signing is expected from an external CI step (the packaged artifact must still be signed and verified).
- Edge-to-edge concept: no edge-to-edge/window-insets handling signals were found in main sources or resource XML; a targetSdk 35+ app will draw content under system bars unless handled elsewhere.
- No app-specific baseline profile was found in source; Compose/Flutter startup paths rely only on library profiles.
- Test concept: 1 unit test file(s), 1 instrumented test file(s) (JUnit 4, Espresso, Compose UI Test).
- Source manifest declares permissions: android.permission.INTERNET, android.permission.ACCESS_NETWORK_STATE, android.permission.POST_NOTIFICATIONS.
- Artifact concept — upstream-release-signed.aab: AAB native-android (Jetpack Compose) · 8.8 MiB · 4 native lib(s) across arm64-v8a, armeabi-v7a, x86, x86_64.
- Native library concept: all packaged .so files are 16 KB page-size aligned (minimum LOAD p_align 16384).
- Performance concept: a baseline profile is packaged in the artifact.

## Summary

| Passed | Failed | Skipped | Waived | Blocking | Blockers | Warnings | Advisory | Rules evaluated |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 39 | 4 | 19 | 1 | 0 | 0 | 3 | 1 | 63 (disabled: 0) |

## Warnings (non-blocking) (3)

| Rule | Title | Severity | Message | Fix / Waiver |
| --- | --- | --- | --- | --- |
| `RG-PLAY-002` | DEX code optimization meets Google Play thresholds when DEX code exceeds the size threshold | warning | Uncompressed DEX size 24.36 MiB exceeds the 10 MB threshold for apps and no Play DEX optimization metrics were supplied (dex_optimization in play-policy.json); source release minification is disabled in :app. Minimum 25% coverage is required across applicable metrics; upcoming requirement effective 2027-02-15 (warning severity until then; set play_policy.enforce_upcoming=true to block early) | Enable R8 minification/shrinking, then record Play Console App Bundle Explorer metrics (obfuscation_percent, optimization_percent, shrinking_percent >= 25%) in play-policy.json dex_optimization. This is an upcoming Google Play requirement effective 2027-02-15. |
| `RG-SEC-003` | No placeholder or development hosts in artifact | warning | 1 placeholder/development match(es) for patterns [localhost] in 1 source(s): base/dex/classes2.dex | Replace placeholder values with the production configuration, inject environment values at build time from CI secrets, or narrow security.placeholder_patterns for intentional matches. |
| `RG-SRC-001` | Release build type enables R8 minification | warning | Release build type has minification disabled (isMinifyEnabled/minifyEnabled = false) in :app | Set isMinifyEnabled = true (Kotlin DSL) or minifyEnabled true (Groovy) on the release build type, add proguard-rules.pro for reflection-heavy libraries and archive the generated mapping.txt. |

## Advisory findings (1)

| Rule | Title | Severity | Message | Fix / Waiver |
| --- | --- | --- | --- | --- |
| `RG-SRC-006` | Baseline profile is configured | info | No app-specific baseline-profile file, plugin or module was found in source (Jetpack Compose app: startup journeys benefit most) | Compose apps benefit most from baseline profiles: add the androidx.baselineprofile plugin, a macrobenchmark module and generate app/src/main/baseline-prof.txt for startup journeys. |

## Waived findings (1)

| Rule | Title | Severity | Message | Fix / Waiver |
| --- | --- | --- | --- | --- |
| `RG-SRC-011` | Edge-to-edge and window-insets handling detected for modern targetSdk | blocker | No edge-to-edge/window-insets handling signals found in main sources/resources for source targetSdk 36: scanned 17 Kotlin/Java file(s), 0 layout XML and 3 values XML; Android 15+ draws the app under system bars, so content may overlap status/navigation bars | WAIVED by release-captain@example.com until 2027-06-30: Demo waiver: upstream sample predates edge-to-edge/WindowInsets migration; tracked upstream |

<details><summary>Skipped rules (19)</summary>

| Rule | Message |
| --- | --- |
| `RG-SRC-007` | No security.blocked_dependencies configured; forbidden-dependency check skipped |
| `RG-ART-007` | Not applicable to AAB artifacts (JAR-signed upload bundles) |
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
