# ReleaseGate rule catalog

This file is generated from `src/releasegate/rules.py` by `scripts/generate_rules_doc.py`. It lists all 63 built-in rules. Default severities can be overridden per project in `releasegate.toml` under `[rules]` (`"RG-..." = "blocker" | "warning" | "info" | "off"`).

| Rule | Title | Category | Default severity | Applies to |
| --- | --- | --- | --- | --- |
| `RG-PRJ-001` | Supported Android Gradle project detected | project | blocker | source |
| `RG-PRJ-002` | Gradle wrapper is pinned | project | warning | source |
| `RG-PRJ-003` | App modules declare SDK and version fields | project | warning | source |
| `RG-SRC-001` | Release build type enables R8 minification | source | warning | source |
| `RG-SRC-002` | Release build type is not debuggable | source | blocker | source |
| `RG-SRC-003` | Release build type does not use debug signing | source | blocker | source |
| `RG-SRC-004` | Release dependencies are pinned | source | warning | source |
| `RG-SRC-005` | Automated test sources are present | source | info | source |
| `RG-SRC-006` | Baseline profile is configured | performance | info | source |
| `RG-SRC-007` | No forbidden dependencies are declared | security | blocker | source |
| `RG-SRC-008` | Source manifests do not opt release into unsafe flags | source | blocker | source |
| `RG-SRC-009` | compileSdk is declared and at least targetSdk | source | warning | source |
| `RG-SRC-010` | Release themes do not opt out of edge-to-edge enforcement | ui | blocker | source |
| `RG-SRC-011` | Edge-to-edge and window-insets handling detected for modern targetSdk | ui | blocker | source |
| `RG-DRF-001` | Artifact applicationId matches project source | drift | blocker | artifact |
| `RG-DRF-002` | Artifact versionCode matches project source | drift | blocker | artifact |
| `RG-DRF-003` | Artifact versionName matches project source | drift | warning | artifact |
| `RG-DRF-004` | Artifact SDK levels match project source | drift | warning | artifact |
| `RG-ART-001` | Artifact exists, is readable and supported | artifact | blocker | artifact |
| `RG-ART-002` | Application identity is valid and allowed | artifact | blocker | artifact |
| `RG-ART-003` | Version fields are valid | artifact | blocker | artifact |
| `RG-ART-004` | Artifact signature is present and valid | signing | blocker | artifact |
| `RG-ART-005` | Artifact is not signed with the Android debug certificate | signing | blocker | artifact |
| `RG-ART-006` | Signer certificate is approved by policy allowlist | signing | blocker | artifact |
| `RG-ART-007` | APK uses a modern signature scheme when required | signing | blocker | artifact |
| `RG-ART-008` | AAB is used for Play production upload when required | artifact | blocker | artifact |
| `RG-ART-009` | Multiple artifacts describe the same release | artifact | blocker | artifact |
| `RG-ART-010` | Flutter release artifact contains no debug/JIT kernel blob | artifact | blocker | artifact |
| `RG-ART-011` | Artifact size is within budget | size | blocker | artifact |
| `RG-ART-012` | Native libraries support 16 KB page sizes | size | warning | artifact |
| `RG-ART-013` | Baseline profile is packaged in the artifact | performance | info | artifact |
| `RG-ART-014` | No debug/test libraries are packaged in release | optimization | warning | artifact |
| `RG-ART-015` | No keystores, private keys or local config files are packaged | security | blocker | artifact |
| `RG-ART-016` | Artifact versionCode is newer than the last published release | android-policy | blocker | artifact |
| `RG-MAN-001` | Artifact manifest is not debuggable | manifest | blocker | artifact |
| `RG-MAN-002` | Artifact manifest is not marked testOnly | manifest | blocker | artifact |
| `RG-MAN-003` | Cleartext production traffic is disabled | manifest | blocker | artifact |
| `RG-MAN-004` | Backup posture is reviewed | privacy | warning | artifact |
| `RG-MAN-005` | Exported components are protected or launcher-only | manifest | warning | artifact |
| `RG-MAN-006` | Restricted permissions are reviewed | privacy | warning | artifact |
| `RG-MAN-007` | Denied permissions are absent | privacy | blocker | artifact |
| `RG-MAN-008` | Permissions stay within policy allowlist when configured | privacy | blocker | artifact |
| `RG-MAN-009` | Network security config declared when policy requires it | manifest | blocker | artifact |
| `RG-MAN-010` | Deep links do not use cleartext http scheme | manifest | warning | artifact |
| `RG-MAN-011` | Packaged target SDK meets Play/policy minimum | android-policy | blocker | artifact |
| `RG-MAN-012` | Packaged min SDK meets policy floor | android-policy | warning | artifact |
| `RG-SEC-001` | No hardcoded secrets detected in artifact | security | blocker | artifact |
| `RG-SEC-002` | No insecure http:// endpoints referenced in artifact | security | warning | artifact |
| `RG-SEC-003` | No placeholder or development hosts in artifact | security | warning | artifact |
| `RG-SEC-004` | No blocked ad/analytics SDKs present | privacy | blocker | artifact |
| `RG-PLAY-001` | Artifact provides 64-bit native libraries for every 32-bit ABI | play-policy | blocker | artifact |
| `RG-PLAY-002` | DEX code optimization meets Google Play thresholds when DEX code exceeds the size threshold | play-policy | blocker | artifact |
| `RG-PLAY-003` | Zero-Tap Sign-In restoration is supported by sign-in apps | play-policy | blocker | source |
| `RG-PLAY-004` | Android vitals bad-behavior thresholds are within Google Play limits | play-policy | blocker | evidence |
| `RG-PLAY-005` | Memory usage and bitmap P90 metrics meet Google Play product requirement thresholds | play-policy | blocker | evidence |
| `RG-PLAY-006` | Google Play Developer Policy attestations are present, compliant and fresh | play-policy | blocker | evidence |
| `RG-PLAY-007` | Data safety, privacy policy, ads and account-deletion declarations are complete and consistent | play-policy | blocker | artifact |
| `RG-EVD-001` | Test evidence is provided when required and all tests pass | evidence | blocker | evidence |
| `RG-EVD-002` | Code coverage meets threshold when required | evidence | blocker | evidence |
| `RG-EVD-003` | R8 mapping is archived when required | evidence | blocker | evidence |
| `RG-EVD-004` | Release approval is valid and bound to artifact digest | governance | blocker | evidence |
| `RG-EVD-005` | Smoke-test and rollback evidence is valid | governance | blocker | evidence |
| `RG-EVD-006` | Policy waivers are valid and unexpired | governance | blocker | evidence |

## project

### `RG-PRJ-001` — Supported Android Gradle project detected

**Default severity:** `blocker` · **Applies to:** `source`
 · **Policy keys:** `gate.require_project`

A Gradle-based Android project with at least one application module is detected.

**Why it matters:** ReleaseGate understands Gradle projects (Kotlin DSL, Groovy DSL, version catalogs and multi-module builds). Without a detectable project the context-aware source checks cannot run.

**Remediation:** Run the gate with --project pointing at the repository root that contains settings.gradle(.kts) and an application module. Use --source-only=false with --artifact for artifact-only CI jobs.

### `RG-PRJ-002` — Gradle wrapper is pinned

**Default severity:** `warning` · **Applies to:** `source`

gradle/wrapper/gradle-wrapper.properties points at a pinned Gradle distribution.

**Why it matters:** A pinned wrapper makes release builds reproducible. Floating or snapshot distributions can silently change the toolchain between release candidates.

**Remediation:** Commit gradle/wrapper/gradle-wrapper.properties with a versioned distributionUrl such as gradle-9.9.0-bin.zip and keep gradlew, gradlew.bat and gradle-wrapper.jar in the repository.

### `RG-PRJ-003` — App modules declare SDK and version fields

**Default severity:** `warning` · **Applies to:** `source`

Every application module statically declares namespace, applicationId, minSdk, targetSdk, versionCode and versionName.

**Why it matters:** Explicit declarations let the gate model the project concept, compute drift against artifacts and catch misconfigured modules before a build is attempted.

**Remediation:** Declare namespace, defaultConfig.applicationId, minSdk, targetSdk, versionCode and versionName directly in each app module's build.gradle(.kts), or keep convention plugins readable to static analysis.

## source

### `RG-SRC-001` — Release build type enables R8 minification

**Default severity:** `warning` · **Applies to:** `source`
 · **Policy keys:** `evidence.require_mapping`

The release build type sets minifyEnabled/isMinifyEnabled to true.

**Why it matters:** Without R8, release bytecode ships unoptimized and largely unobfuscated, increasing size and making reverse engineering and tampering easier.

**Remediation:** Set isMinifyEnabled = true (Kotlin DSL) or minifyEnabled true (Groovy) on the release build type, add proguard-rules.pro for reflection-heavy libraries and archive the generated mapping.txt.

### `RG-SRC-002` — Release build type is not debuggable

**Default severity:** `blocker` · **Applies to:** `source`

The release build type does not set debuggable/isDebuggable to true.

**Why it matters:** A debuggable release exposes the app to debugger attachment, heap inspection and code injection. Catching it in source prevents accidentally shipping a release built with debug settings.

**Remediation:** Remove debuggable = true / isDebuggable = true from the release build type and rebuild.

### `RG-SRC-003` — Release build type does not use debug signing

**Default severity:** `blocker` · **Applies to:** `source`

The release build type does not reference the debug signingConfig.

**Why it matters:** Reusing the debug signing configuration produces installable builds signed with a well-known, machine-local debug key that cannot be rotated or trusted by the Play Store.

**Remediation:** Configure a release signing config loaded from environment variables or CI secrets, or sign the artifact in a dedicated CI step with the upload key. Never reference signingConfigs.debug from release.

### `RG-SRC-004` — Release dependencies are pinned

**Default severity:** `warning` · **Applies to:** `source`

No dynamic versions (+, latest.*, version ranges) or SNAPSHOT dependencies are used in release configurations.

**Why it matters:** Dynamic and snapshot dependencies make builds non-reproducible and can pull unreviewed code into a release between candidate builds.

**Remediation:** Pin dependency versions in build.gradle(.kts) or gradle/libs.versions.toml, use a lockfile or dependency verification, and remove SNAPSHOT versions before release.

### `RG-SRC-005` — Automated test sources are present

**Default severity:** `info` · **Applies to:** `source`

The project contains unit test or instrumented test source files.

**Why it matters:** A release gate is stronger when test evidence exists. Missing test sources is an advisory signal to establish a test baseline before relying on release approvals.

**Remediation:** Add tests under src/test (JVM/Robolectric) or src/androidTest (instrumented/Compose) and pass the produced JUnit XML report with --test-report so RG-EVD-001 enforces passing results.

## performance

### `RG-SRC-006` — Baseline profile is configured

**Default severity:** `info` · **Applies to:** `source`

The project contains a baseline-prof.txt or applies the baseline-profile plugin/module.

**Why it matters:** Baseline profiles let ART AOT-compile hot startup paths. Compose and large apps benefit the most. When no app-specific profile exists only library profiles are packaged, which is advisory.

**Remediation:** Add app/src/main/baseline-prof.txt (generated with the androidx.baselineprofile plugin and a macrobenchmark module) and verify RG-ART-013 shows the profile packaged in the artifact.

## security

### `RG-SRC-007` — No forbidden dependencies are declared

**Default severity:** `blocker` · **Applies to:** `source`
 · **Policy keys:** `security.blocked_dependencies`

Dependencies declared in Gradle build files do not match security.blocked_dependencies.

**Why it matters:** Organisations often ban specific SDKs (unapproved ad networks, abandoned libraries, libraries with known vulnerabilities). The gate enforces the denied list against all declared configurations.

**Remediation:** Remove the blocked dependency from build.gradle(.kts) and libs.versions.toml, replace it with an approved alternative, or update security.blocked_dependencies after an approved review.

## source

### `RG-SRC-008` — Source manifests do not opt release into unsafe flags

**Default severity:** `blocker` · **Applies to:** `source`

Main/release/flavor manifests do not set debuggable, testOnly or usesCleartextTraffic to true.

**Why it matters:** Catching these flags in source blocks the issue before a build runs and complements the authoritative manifest checks on the packaged artifact.

**Remediation:** Remove android:debuggable/android:testOnly/android:usesCleartextTraffic="true" from release manifests. Keep debug-only flags in src/debug/AndroidManifest.xml, which is excluded from release builds.

### `RG-SRC-009` — compileSdk is declared and at least targetSdk

**Default severity:** `warning` · **Applies to:** `source`

compileSdk is statically resolvable and >= targetSdk for every app module.

**Why it matters:** Compiling against a lower SDK than targetSdk hides API availability errors and usually indicates a stale build configuration; modern AndroidX libraries also require current compileSdk levels.

**Remediation:** Raise compileSdk (and install the matching SDK platform) so that compileSdk >= targetSdk.

## ui

### `RG-SRC-010` — Release themes do not opt out of edge-to-edge enforcement

**Default severity:** `blocker` · **Applies to:** `source`

Release resource XML (res/values*) does not set android:windowOptOutEdgeToEdgeEnforcement to true.

**Why it matters:** Android 15+ enforces edge-to-edge for apps targeting SDK 35+, and the opt-out is deprecated/disabled for apps targeting Android 16. Shipping an explicit opt-out means the UI was not adapted and will either be rejected behaviorally or break on newer devices where the opt-out is ignored.

**Remediation:** Remove <item name="android:windowOptOutEdgeToEdgeEnforcement">true</item> from release themes, call enableEdgeToEdge()/handle WindowInsets in activities and Compose screens, test on Android 15/16 devices, or downgrade this rule or add a time-boxed waiver as temporary risk acceptance.

### `RG-SRC-011` — Edge-to-edge and window-insets handling detected for modern targetSdk

**Default severity:** `blocker` · **Applies to:** `source`
 · **Policy keys:** `android.min_target_sdk`

Native Android apps targeting SDK 35+ contain at least one edge-to-edge/WindowInsets handling signal in main sources, layouts or release themes.

**Why it matters:** Apps targeting Android 15+ draw edge-to-edge by default; content overlaps status/navigation bars and display cutouts unless insets are consumed. Absence of any common insets signal (enableEdgeToEdge, WindowInsets/WindowInsetsCompat, setOnApplyWindowInsetsListener, Compose insets helpers/Scaffold, fitsSystemWindows) strongly indicates the UI has not been adapted.

**Remediation:** Adopt edge-to-edge handling: call enableEdgeToEdge() and apply WindowInsetsCompat insets in Views, or use Modifier.systemBarsPadding()/safeDrawingPadding()/Scaffold contentWindowInsets in Compose. Test gesture and 3-button navigation on Android 15+ devices. Cross-platform apps (Flutter/React Native/Capacitor) are skipped because the framework/plugins own inset handling.

## drift

### `RG-DRF-001` — Artifact applicationId matches project source

**Default severity:** `blocker` · **Applies to:** `artifact`

The packaged applicationId equals the module's defaultConfig/flavor applicationId (including suffixes).

**Why it matters:** A mismatched applicationId means the artifact was built from another branch, flavor or project. Publishing the wrong package is a release-blocking provenance failure.

**Remediation:** Rebuild the artifact from the audited project state and variant, or pass the matching module/flavor checkout. If the value is computed dynamically so static resolution fails, document the variant explicitly.

### `RG-DRF-002` — Artifact versionCode matches project source

**Default severity:** `blocker` · **Applies to:** `artifact`

The packaged versionCode equals the statically resolved defaultConfig/flavor versionCode.

**Why it matters:** Version drift causes duplicate or skipped version codes in the Play Console and makes it impossible to map a release artifact back to the commit that declared it.

**Remediation:** Make versionCode statically resolvable in build.gradle(.kts) (or pass a matching source checkout) and rebuild so the artifact carries the reviewed version code.

### `RG-DRF-003` — Artifact versionName matches project source

**Default severity:** `warning` · **Applies to:** `artifact`

The packaged versionName equals the statically resolved defaultConfig/flavor versionName.

**Why it matters:** A versionName mismatch usually accompanies version code drift and confuses release notes, store listings and crash triage.

**Remediation:** Rebuild from the audited commit or align versionName in the module's defaultConfig/flavors.

### `RG-DRF-004` — Artifact SDK levels match project source

**Default severity:** `warning` · **Applies to:** `artifact`

Packaged minSdk and targetSdk equal the statically resolved defaultConfig/flavor values.

**Why it matters:** SDK drift means the artifact's runtime behavior or Play target-API compliance differs from what the reviewed source claims, often because a different product flavor or stale build output was audited.

**Remediation:** Rebuild the artifact from the audited source and selected flavor, and verify the targetSdk reported by the build matches releasegate.toml policy expectations.

## artifact

### `RG-ART-001` — Artifact exists, is readable and supported

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `gate.require_artifact`

Every requested artifact exists, is a valid ZIP, and is a parseable APK or AAB; when artifacts are required at least one is provided.

**Why it matters:** Nothing else can be trusted if the candidate file is missing, truncated, mislabelled or not an Android artifact.

**Remediation:** Build the release candidate first and pass its path with --artifact. Supported inputs are single APKs (including debug/release/split APKs) and Android App Bundles (.aab).

### `RG-ART-002` — Application identity is valid and allowed

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `android.allowed_application_ids`

The packaged package name is a valid two-segment-or-more application ID and matches android.allowed_application_ids when that list is set.

**Why it matters:** Wrong or malformed application IDs publish to the wrong listing or are rejected by Play and break update paths.

**Remediation:** Fix applicationId in the app module and rebuild. To pin a project to its expected IDs, set android.allowed_application_ids = ["com.example.app"] in releasegate.toml.

### `RG-ART-003` — Version fields are valid

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `android.min_version_code`, `android.max_version_code`

versionCode is an integer between android.min_version_code and android.max_version_code and versionName is a non-empty string.

**Why it matters:** Play rejects version codes outside 1..2100000000 and missing version metadata breaks release management.

**Remediation:** Declare a valid positive versionCode and a non-empty versionName in defaultConfig and rebuild.

## signing

### `RG-ART-004` — Artifact signature is present and valid

**Default severity:** `blocker` · **Applies to:** `artifact`

The APK has a valid APK signature (verified with apksigner when available) or the AAB has a valid JAR signature; unsigned or broken signatures fail.

**Why it matters:** Unsigned, corrupted or tampered artifacts must never be published. AABs must be signed with the upload key; APKs must verify against their signer certificates.

**Remediation:** Sign the AAB with jarsigner using the upload key (or use Play App Signing from a signed AAB) and sign APKs with apksigner. Configure signing in CI secrets and rebuild.

### `RG-ART-005` — Artifact is not signed with the Android debug certificate

**Default severity:** `blocker` · **Applies to:** `artifact`

No signer certificate subject identifies the Android debug key (CN=Android Debug/O=Android).

**Why it matters:** Debug-signed builds are rejected by Play and are not reproducible across machines; shipping one means the release was built with local debug configuration.

**Remediation:** Sign the artifact with the real upload/release key and ensure the release build type uses a release signingConfig.

### `RG-ART-006` — Signer certificate is approved by policy allowlist

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `android.allowed_signing_digests`

When android.allowed_signing_digests is configured, every signer certificate SHA-256 digest is in the allowlist.

**Why it matters:** Pinning signer digests prevents an artifact signed by an unexpected key from being published, even if that key is not the debug key.

**Remediation:** Sign with the approved upload key, or add the reviewed signer certificate SHA-256 digest (hex, colons optional) to android.allowed_signing_digests in releasegate.toml.

### `RG-ART-007` — APK uses a modern signature scheme when required

**Default severity:** `blocker` · **Applies to:** `artifact`

APKs targeting SDK 30+ are signed with APK Signature Scheme v2 or newer (v1-only signing fails). AABs are skipped.

**Why it matters:** Android 11+ rejects v1-only APKs for targetSdk 30+, and modern schemes protect the whole APK instead of individual ZIP entries.

**Remediation:** Sign the APK with a current apksigner (v2/v3 enabled by default) or let AGP sign with the configured release signingConfig.

## artifact

### `RG-ART-008` — AAB is used for Play production upload when required

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `gate.play_aab_only`, `gate.track`

When gate.play_aab_only is true and the gate track is production, an .aab artifact is provided instead of an APK.

**Why it matters:** Google Play requires Android App Bundles for new apps and production releases; gating on AAB prevents an APK-only pipeline from reaching Play production.

**Remediation:** Build and submit the signed .aab (bundleRelease) for production, or disable gate.play_aab_only if the APK targets another distribution channel.

### `RG-ART-009` — Multiple artifacts describe the same release

**Default severity:** `blocker` · **Applies to:** `artifact`

When several artifacts are passed, all readable ones share the same applicationId, versionCode and targetSdk.

**Why it matters:** A release candidate that mixes APK and AAB outputs from different builds can publish code that was never audited together.

**Remediation:** Rebuild all artifact formats from the same commit, variant and version, then rerun the gate with the fresh outputs.

### `RG-ART-010` — Flutter release artifact contains no debug/JIT kernel blob

**Default severity:** `blocker` · **Applies to:** `artifact`

For Flutter artifacts, assets/flutter_assets/kernel_blob.bin is absent (it is shipped only by debug/JIT builds).

**Why it matters:** A Flutter debug build is dramatically slower, larger and exposes debugging infrastructure. Finding kernel_blob.bin inside a supposed release artifact indicates the wrong build mode.

**Remediation:** Build with flutter build apk --release / flutter build appbundle --release (AOT libapp.so), never with --debug or --profile, and resubmit the artifact.

## size

### `RG-ART-011` — Artifact size is within budget

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `size.max_apk_mb`, `size.max_aab_mb`

APK size is at most size.max_apk_mb and AAB size is at most size.max_aab_mb (MiB).

**Why it matters:** Large artifacts slow downloads and installs and can exceed Play size limits; enforcing a budget catches accidental asset or dependency bloat before release.

**Remediation:** Shrink the artifact (R8, resource shrinking, WebP/vector assets, density/ABI splits, asset compression) or raise the configured budget after review.

### `RG-ART-012` — Native libraries support 16 KB page sizes

**Default severity:** `warning` · **Applies to:** `artifact`
 · **Policy keys:** `android.require_16kb_alignment`

When native libraries are packaged and android.require_16kb_alignment is true, every ELF LOAD segment is aligned to at least 16 KB (0x4000) and uncompressed libs are 16 KB-aligned in the APK.

**Why it matters:** Google Play requires apps targeting Android 15+ (SDK 35+) to support 16 KB page-size devices. Native libraries built with old NDK/Gradle toolchains may fail to load on those devices.

**Remediation:** Upgrade AGP and NDK to 16 KB-capable versions, set packaging jniLibs.useLegacyPackaging = false (default in current AGP), rebuild all .so files with -Wl,-z,max-page-size=16384, and verify with the 16 KB page-size tool.

## performance

### `RG-ART-013` — Baseline profile is packaged in the artifact

**Default severity:** `info` · **Applies to:** `artifact`

The artifact contains a compiled baseline profile (APK assets/dexopt/baseline.prof or AAB profile metadata/dexopt entry).

**Why it matters:** Profiles packaged with the app let ART compile hot code paths on first install. Missing profiles are advisory because library-provided profiles still ship with modern AGP.

**Remediation:** Add androidx.baselineprofile generation for app startup journeys, or raise the severity of this rule if your performance program requires an app baseline.

## optimization

### `RG-ART-014` — No debug/test libraries are packaged in release

**Default severity:** `warning` · **Applies to:** `artifact`

Release DEX classes do not include JUnit, AndroidX Test, MockK/Mockito, LeakCanary or Chucker packages.

**Why it matters:** Test frameworks and debug inspectors in a release artifact add size, attack surface and debugging hooks. Their presence usually means debugImplementation was wrongly declared as implementation.

**Remediation:** Move test, LeakCanary and Chucker dependencies to debugImplementation/testImplementation/androidTestImplementation and rebuild the release artifact.

## security

### `RG-ART-015` — No keystores, private keys or local config files are packaged

**Default severity:** `blocker` · **Applies to:** `artifact`

Artifact ZIP entries do not contain keystores, private key files, .env/secrets files or local.properties.

**Why it matters:** Packaging signing material or developer configuration leaks credentials, internal hostnames and signing identities to anyone who downloads the app.

**Remediation:** Remove the files from source sets/assets, add them to .gitignore, rotate any exposed credentials, and enforce a packaging exclude block in Gradle.

## android-policy

### `RG-ART-016` — Artifact versionCode is newer than the last published release

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `android.last_published_version_code`, `gate.track`

When android.last_published_version_code is set (or --last-published-version-code is passed), the packaged versionCode is strictly greater than that baseline.

**Why it matters:** Google Play rejects an upload whose versionCode already exists on the track. Reusing the last published versionCode (for example still 408 when 408 is live) wastes a pipeline run and can mask a missing version bump in the branch.

**Remediation:** Increment versionCode above the last published baseline in the app module's defaultConfig/flavors (minimum baseline + 1), rebuild, and rerun the gate. Keep android.last_published_version_code or --last-published-version-code in sync with Google Play's latest release for each track.

## manifest

### `RG-MAN-001` — Artifact manifest is not debuggable

**Default severity:** `blocker` · **Applies to:** `artifact`

android:debuggable on <application> is absent or false in the packaged manifest.

**Why it matters:** A debuggable release allows debugger attachment and runtime inspection by any user with ADB or a rooted device.

**Remediation:** Remove debug manifest overlays from the release variant, ensure debuggable is false, and rebuild the release artifact.

### `RG-MAN-002` — Artifact manifest is not marked testOnly

**Default severity:** `blocker` · **Applies to:** `artifact`

android:testOnly on <application> is absent or false.

**Why it matters:** testOnly artifacts cannot be installed normally by users and are rejected by store publishing flows; their presence signals a test/instrumentation artifact.

**Remediation:** Build the real release variant; do not publish connected-test or instrumentation artifacts.

### `RG-MAN-003` — Cleartext production traffic is disabled

**Default severity:** `blocker` · **Applies to:** `artifact`

android:usesCleartextTraffic is not true and is not implicitly enabled by a targetSdk below 28.

**Why it matters:** Cleartext HTTP allows network attackers to read and modify traffic. Modern Android blocks it by default, so explicitly enabling it or targeting an old SDK weakens the whole app.

**Remediation:** Remove usesCleartextTraffic="true", serve endpoints over HTTPS, and target a current SDK. If debug HTTP access is needed, scope it to a debug-only networkSecurityConfig and do not ship it in release.

## privacy

### `RG-MAN-004` — Backup posture is reviewed

**Default severity:** `warning` · **Applies to:** `artifact`
 · **Policy keys:** `manifest.backup_policy`

allowBackup with dataExtractionRules/fullBackupContent is reviewed; enabling backup without backup rules (or when manifest.backup_policy=block) fails.

**Why it matters:** Auto Backup can copy tokens, databases and caches to cloud/device transfers. Apps handling accounts or sensitive data should disable backup or scope it with explicit rules.

**Remediation:** Set android:allowBackup="false", or provide res/xml dataExtractionRules + fullBackupContent that exclude sensitive data. Set manifest.backup_policy = "block" to forbid allowBackup=true entirely, or "allow" to accept it.

## manifest

### `RG-MAN-005` — Exported components are protected or launcher-only

**Default severity:** `warning` · **Applies to:** `artifact`

Every exported activity/activity-alias/service/receiver/provider has a permission, is the MAIN/LAUNCHER activity, or is intentionally reviewed.

**Why it matters:** Exported components without permissions can be launched or bound by any installed app. Unprotected deep-link activities, services and providers are common Android vulnerability sources.

**Remediation:** Set android:exported="false" where external access is unnecessary, protect exported components with a signature-level android:permission, validate all intent/data inputs, and waive only reviewed deep-link surfaces.

## privacy

### `RG-MAN-006` — Restricted permissions are reviewed

**Default severity:** `warning` · **Applies to:** `artifact`
 · **Policy keys:** `permissions.review_allow`

Restricted/special-access permissions (e.g. QUERY_ALL_PACKAGES, SMS, call log, exact alarms, background location) are either absent or listed in permissions.review_allow.

**Why it matters:** These permissions trigger Google Play policy declarations, approval forms or heightened store review. The gate surfaces them so product and privacy owners explicitly accept them.

**Remediation:** Remove unneeded restricted permissions from manifests and dependencies, or add approved permission names to permissions.review_allow in releasegate.toml with documented justification.

### `RG-MAN-007` — Denied permissions are absent

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `permissions.deny`

No permission declared in the artifact matches permissions.deny from policy.

**Why it matters:** A permission denylist lets security/privacy policy block artifacts immediately when a dependency or feature starts requesting forbidden capabilities.

**Remediation:** Remove the feature/dependency that adds the denied permission, or update permissions.deny after an approved policy review.

### `RG-MAN-008` — Permissions stay within policy allowlist when configured

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `permissions.allow_only`

When permissions.allow_only is non-empty, every packaged permission is present in that list.

**Why it matters:** Allowlisting keeps permission growth visible: any new SDK or code path that adds a permission fails the gate until policy is updated.

**Remediation:** Remove the unexpected permission or add it to permissions.allow_only in releasegate.toml after review.

## manifest

### `RG-MAN-009` — Network security config declared when policy requires it

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `manifest.require_network_security_config`

When manifest.require_network_security_config is true, <application> declares android:networkSecurityConfig.

**Why it matters:** A network security config centralizes trust anchors, certificate pinning and cleartext policy. Policy can require it for regulated or high-security apps.

**Remediation:** Add android:networkSecurityConfig="@xml/network_security_config" with an explicit release-safe configuration (no cleartext, pinned or system trust anchors).

### `RG-MAN-010` — Deep links do not use cleartext http scheme

**Default severity:** `warning` · **Applies to:** `artifact`

No intent-filter data element registers an http:// (cleartext) deep-link scheme.

**Why it matters:** http App Links cannot be verified by Android App Links auto-verification and allow hijacking or spoofed links; https links are required for verified app links.

**Remediation:** Switch deep links to https:// with android:autoVerify="true" and assetlinks.json, or use a custom scheme only for internal navigation without sensitive parameters.

## android-policy

### `RG-MAN-011` — Packaged target SDK meets Play/policy minimum

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `android.min_target_sdk`

The packaged android:targetSdkVersion is at least android.min_target_sdk (default 36 for the 2026.12 policy pack).

**Why it matters:** Google Play requires new apps and updates to target recent Android versions; older target SDKs lose runtime security protections and can be rejected from Play.

**Remediation:** Raise targetSdk (and compileSdk) to at least the policy minimum, fix behavior changes, rebuild and retest. If the artifact targets a non-Play track, lower android.min_target_sdk only with documented approval.

### `RG-MAN-012` — Packaged min SDK meets policy floor

**Default severity:** `warning` · **Applies to:** `artifact`
 · **Policy keys:** `android.min_supported_sdk`

The packaged android:minSdkVersion is at least android.min_supported_sdk.

**Why it matters:** Supporting very old Android versions increases security and compatibility risk. The floor is a warning by default and can be raised to a blocker per organization policy.

**Remediation:** Raise minSdk to the policy floor and verify library and device coverage, or adjust android.min_supported_sdk with product approval.

## security

### `RG-SEC-001` — No hardcoded secrets detected in artifact

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `security.extra_secret_patterns`

DEX strings, text assets, resources and manifest values contain no high-confidence secrets (cloud keys, private keys, live payment/API tokens, custom security.extra_secret_patterns).

**Why it matters:** Secrets embedded in an APK/AAB are trivially extractable by anyone who downloads the app and cannot be rotated safely after release.

**Remediation:** Revoke and rotate the leaked credential immediately, remove it from source/history, and move the secret behind a backend or short-lived token exchange. Restrict API keys with provider allowlists and rebuild.

### `RG-SEC-002` — No insecure http:// endpoints referenced in artifact

**Default severity:** `warning` · **Applies to:** `artifact`
 · **Policy keys:** `security.http_url_allowlist`

DEX strings, text assets and resources contain no non-namespace http:// URLs outside security.http_url_allowlist.

**Why it matters:** Cleartext URLs referenced in release code or configuration indicate endpoints that may transmit data unencrypted or stale documentation links.

**Remediation:** Replace http:// endpoints with https://, remove dead cleartext URLs, or add reviewed non-runtime/namespace URLs to security.http_url_allowlist.

### `RG-SEC-003` — No placeholder or development hosts in artifact

**Default severity:** `warning` · **Applies to:** `artifact`
 · **Policy keys:** `security.placeholder_patterns`

Artifact strings, resources, text assets and manifest values do not contain configured placeholder/dev hosts or keys (security.placeholder_patterns).

**Why it matters:** Placeholder hosts such as localhost, 10.0.2.2, example.com or your-api-key in a release indicate staging configuration shipped to production.

**Remediation:** Replace placeholder values with the production configuration, inject environment values at build time from CI secrets, or narrow security.placeholder_patterns for intentional matches.

## privacy

### `RG-SEC-004` — No blocked ad/analytics SDKs present

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `privacy.blocked_trackers`

Trackers detected from DEX classes do not match privacy.blocked_trackers (inventory keys such as admob, applovin, facebook_audience, firebase_analytics).

**Why it matters:** Organisations and regulated apps often forbid specific advertising, attribution or analytics SDKs. Enforcing the blocklist on the packaged artifact catches transitive dependencies.

**Remediation:** Remove the blocking SDK dependency or dependency that bundles it, rebuild, and re-run the gate; the Concept section lists all detected trackers per artifact.

## play-policy

### `RG-PLAY-001` — Artifact provides 64-bit native libraries for every 32-bit ABI

**Default severity:** `blocker` · **Applies to:** `artifact`

When native libraries are packaged, every 32-bit ABI (armeabi-v7a, x86) has its matching 64-bit ABI (arm64-v8a, x86_64).

**Why it matters:** Google Play technical quality requirements: apps with native code must support 64-bit architectures. 64-bit-only devices cannot install apps that only ship 32-bit native libraries.

**Remediation:** Build native libraries/ABIs for arm64-v8a (and x86_64 if x86 is shipped), include them in the app bundle, and remove 32-bit-only dependencies. Java/Kotlin-only apps are compatible by default.

### `RG-PLAY-002` — DEX code optimization meets Google Play thresholds when DEX code exceeds the size threshold

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `play_policy.dex_threshold_mb_app`, `play_policy.dex_threshold_mb_game`, `play_policy.dex_min_metric_percent`, `play_policy.enforce_upcoming`, `play_policy.app_type`

Apps with uncompressed DEX code above play_policy.dex_threshold_mb_app (default 10 MB) or games above dex_threshold_mb_game (default 50 MB) must achieve >= dex_min_metric_percent (default 25%) coverage across applicable obfuscation, optimization and shrinking metrics recorded in play-policy.json dex_optimization.

**Why it matters:** Starting 2027-02-15 (Google Play Product Requirements), apps with more than 10 MB DEX code and games with more than 50 MB DEX code must meet a minimum 25% coverage across applicable optimization/shrinking/obfuscation metrics. Unoptimized DEX inflates installs and memory usage and can affect visibility and publishing capabilities.

**Remediation:** Enable R8 minification and resource shrinking, remove keep rules that block optimization, then verify DEX metrics in Play Console App Bundle Explorer and record obfuscation_percent, optimization_percent and shrinking_percent (>= 25% each for available metrics) in play-policy.json dex_optimization.

### `RG-PLAY-003` — Zero-Tap Sign-In restoration is supported by sign-in apps

**Default severity:** `blocker` · **Applies to:** `source`
 · **Policy keys:** `play_policy.enforce_upcoming`, `play_policy.app_type`

Apps that support user sign-in (detected from source/deps or declared has_user_sign_in) use the Android Restore Credentials API (or qualify for the Block Store/regulatory exemption); games are out of scope.

**Why it matters:** From April 2027, apps distributed on Google Play that support user sign-in (optional or mandatory) must support Zero-Tap Sign-In restoration across device-to-device and cloud restore. Federated login or passkeys alone are not sufficient; Restore Credentials must be integrated.

**Remediation:** Integrate the Android Restore Credentials API from Credential Manager (CreateRestoreCredentialRequest / RestoreCredential): create a restore key for signed-in users on startup and after sign-in, delete it on sign-out, and test with emulator backup/restore. For cross-platform apps or external exceptions, declare restore_credentials_integrated or restore_credentials_exemption (block_store before 2026-09-30 or regulatory) in play-policy.json.

### `RG-PLAY-004` — Android vitals bad-behavior thresholds are within Google Play limits

**Default severity:** `blocker` · **Applies to:** `evidence`
 · **Policy keys:** `play_policy.require_vitals`, `play_policy.max_user_perceived_crash_rate`, `play_policy.max_user_perceived_anr_rate`, `play_policy.max_excessive_partial_wake_lock_rate`

When android vitals metrics are supplied in play-policy.json, user-perceived crash rate, ANR rate and excessive partial wake lock rate are within configured thresholds (default 1.09% / 0.47% / 5%).

**Why it matters:** Google Play technical quality requirements enforce bad-behavior thresholds from Android vitals; exceeding them can affect discoverability and publishing capabilities. The metrics are observed in Play Console over real users, so a gate must be fed the latest Android vitals data instead of guessing.

**Remediation:** Inspect Android vitals in Play Console or the Developer Reporting API, fix top crashes/ANRs/wake-lock issues, and pass play-policy.json vitals metrics to the gate (or require them with play_policy.require_vitals).

### `RG-PLAY-005` — Memory usage and bitmap P90 metrics meet Google Play product requirement thresholds

**Default severity:** `blocker` · **Applies to:** `evidence`
 · **Policy keys:** `play_policy.require_memory_metrics`, `play_policy.enforce_upcoming`, `play_policy.app_type`

Memory usage P90 observations in play-policy.json stay within the Google Play Anonymous RSS+Swap and bitmap thresholds for the declared app/game, app state and RAM tier.

**Why it matters:** Starting 2027-02-15, apps and games must keep dynamic memory allocations (Anonymous RSS + Swap) and bitmap memory usage within Play's P90 thresholds per app state and device RAM tier; exceeding them may affect visibility and publishing capabilities.

**Remediation:** Release bitmaps in non-foreground states, avoid leaks/static references, use lifecycle-aware components and profile memory with Perfetto/heap dumps. Record the latest Android vitals P90 memory observations in play-policy.json memory_usage, or require them with play_policy.require_memory_metrics.

### `RG-PLAY-006` — Google Play Developer Policy attestations are present, compliant and fresh

**Default severity:** `blocker` · **Applies to:** `evidence`
 · **Policy keys:** `play_policy.require_policy_attestations`, `play_policy.attestation_max_age_days`, `play_policy.required_attestation_areas`

play-policy.json attestations cover every required Developer Policy Center area (plus families for children/mixed audiences) with compliant=true, a named owner and a recent reviewed_at date.

**Why it matters:** Many Developer Policy Center rules (restricted content, impersonation, intellectual property, payments, ads, store listing, spam/functionality, malware/unwanted software, SDK requirements, etc.) are content/business policies that no binary scanner can prove. The gate makes the accountable policy owner attest each area and fails when an attestation is missing, not compliant, unowned or stale.

**Remediation:** Review the policy areas at play.google/developer-content-policy, complete the Play Console declarations, and record each area in play-policy.json attestations with compliant=true, owner and reviewed_at. Enable play_policy.require_policy_attestations=true in production to make the evidence mandatory.

### `RG-PLAY-007` — Data safety, privacy policy, ads and account-deletion declarations are complete and consistent

**Default severity:** `blocker` · **Applies to:** `artifact`
 · **Policy keys:** `play_policy.require_data_safety`, `play-policy.json data_safety`

When play-policy.json data_safety is supplied: completed=true, an HTTPS privacy policy URL is present, contains_ads matches detected ad SDKs, and sign-in apps declare in-app + web account deletion URLs.

**Why it matters:** Google Play User Data and Data safety policies require accurate data collection disclosures, a privacy policy URL and an account deletion option (in-app and web) for apps with accounts. Misdeclared ads or missing deletion links lead to policy enforcement, and the gate can cross-check declarations against the SDKs actually packaged in the artifact.

**Remediation:** Complete the Data safety form in Play Console, declare whether the app contains ads consistently with its ad SDKs, host an HTTPS privacy policy URL, and for apps with user accounts provide an in-app deletion path plus a public web deletion URL. Record these in play-policy.json data_safety.

## evidence

### `RG-EVD-001` — Test evidence is provided when required and all tests pass

**Default severity:** `blocker` · **Applies to:** `evidence`
 · **Policy keys:** `evidence.require_test_report`

JUnit XML reports passed via --test-report parse cleanly, contain zero failures/errors, and exist when evidence.require_test_report is true.

**Why it matters:** A release gate should verify test results produced for the candidate instead of trusting that CI ran them. JUnit XML is emitted by Gradle unit, Robolectric and instrumented tests.

**Remediation:** Run ./gradlew testReleaseUnitTest (and connectedAndroidTest as needed) and pass the XML reports with --test-report '**/build/test-results/**/*.xml', or set evidence.require_test_report=false only with explicit risk acceptance.

### `RG-EVD-002` — Code coverage meets threshold when required

**Default severity:** `blocker` · **Applies to:** `evidence`
 · **Policy keys:** `evidence.require_coverage`, `evidence.min_coverage_percent`

JaCoCo XML supplied via --coverage-xml has line coverage at or above evidence.min_coverage_percent; missing coverage fails only when evidence.require_coverage is true.

**Why it matters:** Coverage thresholds make test evidence measurable and prevent silent regressions in tested code paths.

**Remediation:** Generate a JaCoCo XML report, add tests for uncovered critical paths, pass --coverage-xml path, or set evidence.min_coverage_percent / evidence.require_coverage to match your policy.

### `RG-EVD-003` — R8 mapping is archived when required

**Default severity:** `blocker` · **Applies to:** `evidence`
 · **Policy keys:** `evidence.require_mapping`

When evidence.require_mapping is true, an R8/ProGuard mapping file is supplied via --mapping (or auto-discovered from build outputs), is non-empty and looks like a valid mapping.

**Why it matters:** Deobfuscating release crashes and ANRs requires the exact mapping.txt from the same build. Archiving it alongside the artifact is mandatory for production incident response.

**Remediation:** Pass --mapping app/build/outputs/mapping/release/mapping.txt (or place it where auto-discovery finds it) and persist it with the release artifact, or set evidence.require_mapping=false for non-minified builds.

## governance

### `RG-EVD-004` — Release approval is valid and bound to artifact digest

**Default severity:** `blocker` · **Applies to:** `evidence`
 · **Policy keys:** `evidence.require_release_approval`, `evidence.approval_max_age_hours`, `gate.track`

When approval is required or --release-evidence is supplied: approver is identified, approved_at is fresh and not in the future, track matches gate.track, and artifact_sha256 covers every provided artifact.

**Why it matters:** Accountable release governance requires a named human approval bound to the exact bytes being shipped and to the target track, not a generic sign-off on a branch.

**Remediation:** Write a release-evidence JSON with schema=1, approver, approved_at (UTC ISO-8601), track, artifact_sha256 (single digest or list) for the audited artifacts, smoke_tests and rollback_plan; pass it with --release-evidence.

### `RG-EVD-005` — Smoke-test and rollback evidence is valid

**Default severity:** `blocker` · **Applies to:** `evidence`
 · **Policy keys:** `evidence.require_release_approval`

When approval evidence is evaluated, smoke_tests.passed is true with performed_at/by metadata and rollback_plan is a non-empty documented plan.

**Why it matters:** Fast rollback and a verified smoke test on the release candidate limit blast radius if a bad release reaches users.

**Remediation:** Record the smoke-test result (who ran it and when) and a concrete rollback plan (halt staged rollout, restore previous version code, feature-flag kill switch) in the release-evidence JSON.

### `RG-EVD-006` — Policy waivers are valid and unexpired

**Default severity:** `blocker` · **Applies to:** `evidence`
 · **Policy keys:** `gate.unwaivable_rules`, `waivers`

Every [[waivers]] entry has rule/reason/owner/expires, references a known rule, is not expired, does not target an unwaivable rule or artifact digest mismatch, and suppresses matching findings as WAIVED.

**Why it matters:** Waivers are auditable, time-boxed risk acceptances. Expired, malformed or overly broad waivers silently disable the gate, so they must fail the gate themselves.

**Remediation:** Fix or remove invalid/expired waivers in releasegate.toml. Add an owner, reason and future expiry date; for hard-blocker rules in gate.unwaivable_rules fix the underlying finding instead.
