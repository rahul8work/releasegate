"""Built-in rule catalog for ReleaseGate.

Every rule has a stable ID, a category, a default severity and documentation
metadata. Effective severities can be overridden per project in the policy file
under ``[rules]``. ``applies`` tells the engine where a rule is evaluated:

* ``source``   — Gradle project / source tree / source manifests
* ``artifact`` — built APK or AAB (including source <-> artifact drift rules)
* ``evidence`` — test, coverage, mapping, approval and waiver evidence

The catalog is the single source of truth: ``docs/rules.md`` is generated from
it, ``releasegate rules`` prints it, and the test-suite asserts that every rule
is actually evaluated by the engine.
"""

from __future__ import annotations

from .model import RuleDef

RULES: tuple[RuleDef, ...] = (
    # ------------------------------------------------------------------ project
    RuleDef(
        id="RG-PRJ-001",
        title="Supported Android Gradle project detected",
        category="project",
        default_severity="blocker",
        applies="source",
        summary="A Gradle-based Android project with at least one application module is detected.",
        rationale=(
            "ReleaseGate understands Gradle projects (Kotlin DSL, Groovy DSL, version catalogs and "
            "multi-module builds). Without a detectable project the context-aware source checks cannot run."
        ),
        remediation=(
            "Run the gate with --project pointing at the repository root that contains settings.gradle(.kts) "
            "and an application module. Use --source-only=false with --artifact for artifact-only CI jobs."
        ),
        config_keys=("gate.require_project",),
    ),
    RuleDef(
        id="RG-PRJ-002",
        title="Gradle wrapper is pinned",
        category="project",
        default_severity="warning",
        applies="source",
        summary="gradle/wrapper/gradle-wrapper.properties points at a pinned Gradle distribution.",
        rationale=(
            "A pinned wrapper makes release builds reproducible. Floating or snapshot distributions can "
            "silently change the toolchain between release candidates."
        ),
        remediation=(
            "Commit gradle/wrapper/gradle-wrapper.properties with a versioned distributionUrl such as "
            "gradle-9.9.0-bin.zip and keep gradlew, gradlew.bat and gradle-wrapper.jar in the repository."
        ),
    ),
    RuleDef(
        id="RG-PRJ-003",
        title="App modules declare SDK and version fields",
        category="project",
        default_severity="warning",
        applies="source",
        summary="Every application module statically declares namespace, applicationId, minSdk, targetSdk, versionCode and versionName.",
        rationale=(
            "Explicit declarations let the gate model the project concept, compute drift against artifacts "
            "and catch misconfigured modules before a build is attempted."
        ),
        remediation=(
            "Declare namespace, defaultConfig.applicationId, minSdk, targetSdk, versionCode and versionName "
            "directly in each app module's build.gradle(.kts), or keep convention plugins readable to static analysis."
        ),
    ),
    # ------------------------------------------------------------------- source
    RuleDef(
        id="RG-SRC-001",
        title="Release build type enables R8 minification",
        category="source",
        default_severity="warning",
        applies="source",
        summary="The release build type sets minifyEnabled/isMinifyEnabled to true.",
        rationale=(
            "Without R8, release bytecode ships unoptimized and largely unobfuscated, increasing size and "
            "making reverse engineering and tampering easier."
        ),
        remediation=(
            "Set isMinifyEnabled = true (Kotlin DSL) or minifyEnabled true (Groovy) on the release build type, "
            "add proguard-rules.pro for reflection-heavy libraries and archive the generated mapping.txt."
        ),
        config_keys=("evidence.require_mapping",),
    ),
    RuleDef(
        id="RG-SRC-002",
        title="Release build type is not debuggable",
        category="source",
        default_severity="blocker",
        applies="source",
        summary="The release build type does not set debuggable/isDebuggable to true.",
        rationale=(
            "A debuggable release exposes the app to debugger attachment, heap inspection and code injection. "
            "Catching it in source prevents accidentally shipping a release built with debug settings."
        ),
        remediation="Remove debuggable = true / isDebuggable = true from the release build type and rebuild.",
    ),
    RuleDef(
        id="RG-SRC-003",
        title="Release build type does not use debug signing",
        category="source",
        default_severity="blocker",
        applies="source",
        summary="The release build type does not reference the debug signingConfig.",
        rationale=(
            "Reusing the debug signing configuration produces installable builds signed with a well-known, "
            "machine-local debug key that cannot be rotated or trusted by the Play Store."
        ),
        remediation=(
            "Configure a release signing config loaded from environment variables or CI secrets, or sign the "
            "artifact in a dedicated CI step with the upload key. Never reference signingConfigs.debug from release."
        ),
    ),
    RuleDef(
        id="RG-SRC-004",
        title="Release dependencies are pinned",
        category="source",
        default_severity="warning",
        applies="source",
        summary="No dynamic versions (+, latest.*, version ranges) or SNAPSHOT dependencies are used in release configurations.",
        rationale=(
            "Dynamic and snapshot dependencies make builds non-reproducible and can pull unreviewed code into a "
            "release between candidate builds."
        ),
        remediation=(
            "Pin dependency versions in build.gradle(.kts) or gradle/libs.versions.toml, use a lockfile or "
            "dependency verification, and remove SNAPSHOT versions before release."
        ),
    ),
    RuleDef(
        id="RG-SRC-005",
        title="Automated test sources are present",
        category="source",
        default_severity="info",
        applies="source",
        summary="The project contains unit test or instrumented test source files.",
        rationale=(
            "A release gate is stronger when test evidence exists. Missing test sources is an advisory "
            "signal to establish a test baseline before relying on release approvals."
        ),
        remediation=(
            "Add tests under src/test (JVM/Robolectric) or src/androidTest (instrumented/Compose) and pass the "
            "produced JUnit XML report with --test-report so RG-EVD-001 enforces passing results."
        ),
    ),
    RuleDef(
        id="RG-SRC-006",
        title="Baseline profile is configured",
        category="performance",
        default_severity="info",
        applies="source",
        summary="The project contains a baseline-prof.txt or applies the baseline-profile plugin/module.",
        rationale=(
            "Baseline profiles let ART AOT-compile hot startup paths. Compose and large apps benefit the most. "
            "When no app-specific profile exists only library profiles are packaged, which is advisory."
        ),
        remediation=(
            "Add app/src/main/baseline-prof.txt (generated with the androidx.baselineprofile plugin and a "
            "macrobenchmark module) and verify RG-ART-013 shows the profile packaged in the artifact."
        ),
    ),
    RuleDef(
        id="RG-SRC-007",
        title="No forbidden dependencies are declared",
        category="security",
        default_severity="blocker",
        applies="source",
        summary="Dependencies declared in Gradle build files do not match security.blocked_dependencies.",
        rationale=(
            "Organisations often ban specific SDKs (unapproved ad networks, abandoned libraries, libraries "
            "with known vulnerabilities). The gate enforces the denied list against all declared configurations."
        ),
        remediation=(
            "Remove the blocked dependency from build.gradle(.kts) and libs.versions.toml, replace it with an "
            "approved alternative, or update security.blocked_dependencies after an approved review."
        ),
        config_keys=("security.blocked_dependencies",),
    ),
    RuleDef(
        id="RG-SRC-008",
        title="Source manifests do not opt release into unsafe flags",
        category="source",
        default_severity="blocker",
        applies="source",
        summary="Main/release/flavor manifests do not set debuggable, testOnly or usesCleartextTraffic to true.",
        rationale=(
            "Catching these flags in source blocks the issue before a build runs and complements the "
            "authoritative manifest checks on the packaged artifact."
        ),
        remediation=(
            "Remove android:debuggable/android:testOnly/android:usesCleartextTraffic=\"true\" from release "
            "manifests. Keep debug-only flags in src/debug/AndroidManifest.xml, which is excluded from release builds."
        ),
    ),
    RuleDef(
        id="RG-SRC-009",
        title="compileSdk is declared and at least targetSdk",
        category="source",
        default_severity="warning",
        applies="source",
        summary="compileSdk is statically resolvable and >= targetSdk for every app module.",
        rationale=(
            "Compiling against a lower SDK than targetSdk hides API availability errors and usually indicates "
            "a stale build configuration; modern AndroidX libraries also require current compileSdk levels."
        ),
        remediation="Raise compileSdk (and install the matching SDK platform) so that compileSdk >= targetSdk.",
    ),
    RuleDef(
        id="RG-SRC-010",
        title="Release themes do not opt out of edge-to-edge enforcement",
        category="ui",
        default_severity="blocker",
        applies="source",
        summary="Release resource XML (res/values*) does not set android:windowOptOutEdgeToEdgeEnforcement to true.",
        rationale=(
            "Android 15+ enforces edge-to-edge for apps targeting SDK 35+, and the opt-out is deprecated/disabled "
            "for apps targeting Android 16. Shipping an explicit opt-out means the UI was not adapted and will either "
            "be rejected behaviorally or break on newer devices where the opt-out is ignored."
        ),
        remediation=(
            "Remove <item name=\"android:windowOptOutEdgeToEdgeEnforcement\">true</item> from release themes, call "
            "enableEdgeToEdge()/handle WindowInsets in activities and Compose screens, test on Android 15/16 devices, "
            "or downgrade this rule or add a time-boxed waiver as temporary risk acceptance."
        ),
    ),
    RuleDef(
        id="RG-SRC-011",
        title="Edge-to-edge and window-insets handling detected for modern targetSdk",
        category="ui",
        default_severity="blocker",
        applies="source",
        summary="Native Android apps targeting SDK 35+ contain at least one edge-to-edge/WindowInsets handling signal in main sources, layouts or release themes.",
        rationale=(
            "Apps targeting Android 15+ draw edge-to-edge by default; content overlaps status/navigation bars and "
            "display cutouts unless insets are consumed. Absence of any common insets signal (enableEdgeToEdge, "
            "WindowInsets/WindowInsetsCompat, setOnApplyWindowInsetsListener, Compose insets helpers/Scaffold, "
            "fitsSystemWindows) strongly indicates the UI has not been adapted."
        ),
        remediation=(
            "Adopt edge-to-edge handling: call enableEdgeToEdge() and apply WindowInsetsCompat insets in Views, or use "
            "Modifier.systemBarsPadding()/safeDrawingPadding()/Scaffold contentWindowInsets in Compose. Test gesture "
            "and 3-button navigation on Android 15+ devices. Cross-platform apps (Flutter/React Native/Capacitor) are "
            "skipped because the framework/plugins own inset handling."
        ),
        config_keys=("android.min_target_sdk",),
    ),
    # -------------------------------------------------------------------- drift
    RuleDef(
        id="RG-DRF-001",
        title="Artifact applicationId matches project source",
        category="drift",
        default_severity="blocker",
        applies="artifact",
        summary="The packaged applicationId equals the module's defaultConfig/flavor applicationId (including suffixes).",
        rationale=(
            "A mismatched applicationId means the artifact was built from another branch, flavor or project. "
            "Publishing the wrong package is a release-blocking provenance failure."
        ),
        remediation=(
            "Rebuild the artifact from the audited project state and variant, or pass the matching module/flavor "
            "checkout. If the value is computed dynamically so static resolution fails, document the variant explicitly."
        ),
    ),
    RuleDef(
        id="RG-DRF-002",
        title="Artifact versionCode matches project source",
        category="drift",
        default_severity="blocker",
        applies="artifact",
        summary="The packaged versionCode equals the statically resolved defaultConfig/flavor versionCode.",
        rationale=(
            "Version drift causes duplicate or skipped version codes in the Play Console and makes it "
            "impossible to map a release artifact back to the commit that declared it."
        ),
        remediation=(
            "Make versionCode statically resolvable in build.gradle(.kts) (or pass a matching source checkout) "
            "and rebuild so the artifact carries the reviewed version code."
        ),
    ),
    RuleDef(
        id="RG-DRF-003",
        title="Artifact versionName matches project source",
        category="drift",
        default_severity="warning",
        applies="artifact",
        summary="The packaged versionName equals the statically resolved defaultConfig/flavor versionName.",
        rationale="A versionName mismatch usually accompanies version code drift and confuses release notes, store listings and crash triage.",
        remediation="Rebuild from the audited commit or align versionName in the module's defaultConfig/flavors.",
    ),
    RuleDef(
        id="RG-DRF-004",
        title="Artifact SDK levels match project source",
        category="drift",
        default_severity="warning",
        applies="artifact",
        summary="Packaged minSdk and targetSdk equal the statically resolved defaultConfig/flavor values.",
        rationale=(
            "SDK drift means the artifact's runtime behavior or Play target-API compliance differs from what the "
            "reviewed source claims, often because a different product flavor or stale build output was audited."
        ),
        remediation=(
            "Rebuild the artifact from the audited source and selected flavor, and verify the targetSdk reported by "
            "the build matches releasegate.toml policy expectations."
        ),
    ),
    # ----------------------------------------------------------------- artifact
    RuleDef(
        id="RG-ART-001",
        title="Artifact exists, is readable and supported",
        category="artifact",
        default_severity="blocker",
        applies="artifact",
        summary="Every requested artifact exists, is a valid ZIP, and is a parseable APK or AAB; when artifacts are required at least one is provided.",
        rationale="Nothing else can be trusted if the candidate file is missing, truncated, mislabelled or not an Android artifact.",
        remediation=(
            "Build the release candidate first and pass its path with --artifact. Supported inputs are single APKs "
            "(including debug/release/split APKs) and Android App Bundles (.aab)."
        ),
        config_keys=("gate.require_artifact",),
    ),
    RuleDef(
        id="RG-ART-002",
        title="Application identity is valid and allowed",
        category="artifact",
        default_severity="blocker",
        applies="artifact",
        summary="The packaged package name is a valid two-segment-or-more application ID and matches android.allowed_application_ids when that list is set.",
        rationale="Wrong or malformed application IDs publish to the wrong listing or are rejected by Play and break update paths.",
        remediation=(
            "Fix applicationId in the app module and rebuild. To pin a project to its expected IDs, set "
            "android.allowed_application_ids = [\"com.example.app\"] in releasegate.toml."
        ),
        config_keys=("android.allowed_application_ids",),
    ),
    RuleDef(
        id="RG-ART-003",
        title="Version fields are valid",
        category="artifact",
        default_severity="blocker",
        applies="artifact",
        summary="versionCode is an integer between android.min_version_code and android.max_version_code and versionName is a non-empty string.",
        rationale="Play rejects version codes outside 1..2100000000 and missing version metadata breaks release management.",
        remediation="Declare a valid positive versionCode and a non-empty versionName in defaultConfig and rebuild.",
        config_keys=("android.min_version_code", "android.max_version_code"),
    ),
    RuleDef(
        id="RG-ART-004",
        title="Artifact signature is present and valid",
        category="signing",
        default_severity="blocker",
        applies="artifact",
        summary="The APK has a valid APK signature (verified with apksigner when available) or the AAB has a valid JAR signature; unsigned or broken signatures fail.",
        rationale="Unsigned, corrupted or tampered artifacts must never be published. AABs must be signed with the upload key; APKs must verify against their signer certificates.",
        remediation=(
            "Sign the AAB with jarsigner using the upload key (or use Play App Signing from a signed AAB) and sign "
            "APKs with apksigner. Configure signing in CI secrets and rebuild."
        ),
    ),
    RuleDef(
        id="RG-ART-005",
        title="Artifact is not signed with the Android debug certificate",
        category="signing",
        default_severity="blocker",
        applies="artifact",
        summary="No signer certificate subject identifies the Android debug key (CN=Android Debug/O=Android).",
        rationale="Debug-signed builds are rejected by Play and are not reproducible across machines; shipping one means the release was built with local debug configuration.",
        remediation="Sign the artifact with the real upload/release key and ensure the release build type uses a release signingConfig.",
    ),
    RuleDef(
        id="RG-ART-006",
        title="Signer certificate is approved by policy allowlist",
        category="signing",
        default_severity="blocker",
        applies="artifact",
        summary="When android.allowed_signing_digests is configured, every signer certificate SHA-256 digest is in the allowlist.",
        rationale="Pinning signer digests prevents an artifact signed by an unexpected key from being published, even if that key is not the debug key.",
        remediation=(
            "Sign with the approved upload key, or add the reviewed signer certificate SHA-256 digest (hex, colons "
            "optional) to android.allowed_signing_digests in releasegate.toml."
        ),
        config_keys=("android.allowed_signing_digests",),
    ),
    RuleDef(
        id="RG-ART-007",
        title="APK uses a modern signature scheme when required",
        category="signing",
        default_severity="blocker",
        applies="artifact",
        summary="APKs targeting SDK 30+ are signed with APK Signature Scheme v2 or newer (v1-only signing fails). AABs are skipped.",
        rationale="Android 11+ rejects v1-only APKs for targetSdk 30+, and modern schemes protect the whole APK instead of individual ZIP entries.",
        remediation="Sign the APK with a current apksigner (v2/v3 enabled by default) or let AGP sign with the configured release signingConfig.",
    ),
    RuleDef(
        id="RG-ART-008",
        title="AAB is used for Play production upload when required",
        category="artifact",
        default_severity="blocker",
        applies="artifact",
        summary="When gate.play_aab_only is true and the gate track is production, an .aab artifact is provided instead of an APK.",
        rationale="Google Play requires Android App Bundles for new apps and production releases; gating on AAB prevents an APK-only pipeline from reaching Play production.",
        remediation="Build and submit the signed .aab (bundleRelease) for production, or disable gate.play_aab_only if the APK targets another distribution channel.",
        config_keys=("gate.play_aab_only", "gate.track"),
    ),
    RuleDef(
        id="RG-ART-009",
        title="Multiple artifacts describe the same release",
        category="artifact",
        default_severity="blocker",
        applies="artifact",
        summary="When several artifacts are passed, all readable ones share the same applicationId, versionCode and targetSdk.",
        rationale="A release candidate that mixes APK and AAB outputs from different builds can publish code that was never audited together.",
        remediation="Rebuild all artifact formats from the same commit, variant and version, then rerun the gate with the fresh outputs.",
    ),
    RuleDef(
        id="RG-ART-010",
        title="Flutter release artifact contains no debug/JIT kernel blob",
        category="artifact",
        default_severity="blocker",
        applies="artifact",
        summary="For Flutter artifacts, assets/flutter_assets/kernel_blob.bin is absent (it is shipped only by debug/JIT builds).",
        rationale="A Flutter debug build is dramatically slower, larger and exposes debugging infrastructure. Finding kernel_blob.bin inside a supposed release artifact indicates the wrong build mode.",
        remediation="Build with flutter build apk --release / flutter build appbundle --release (AOT libapp.so), never with --debug or --profile, and resubmit the artifact.",
    ),
    RuleDef(
        id="RG-ART-011",
        title="Artifact size is within budget",
        category="size",
        default_severity="blocker",
        applies="artifact",
        summary="APK size is at most size.max_apk_mb and AAB size is at most size.max_aab_mb (MiB).",
        rationale="Large artifacts slow downloads and installs and can exceed Play size limits; enforcing a budget catches accidental asset or dependency bloat before release.",
        remediation="Shrink the artifact (R8, resource shrinking, WebP/vector assets, density/ABI splits, asset compression) or raise the configured budget after review.",
        config_keys=("size.max_apk_mb", "size.max_aab_mb"),
    ),
    RuleDef(
        id="RG-ART-012",
        title="Native libraries support 16 KB page sizes",
        category="size",
        default_severity="warning",
        applies="artifact",
        summary="When native libraries are packaged and android.require_16kb_alignment is true, every ELF LOAD segment is aligned to at least 16 KB (0x4000) and uncompressed libs are 16 KB-aligned in the APK.",
        rationale="Google Play requires apps targeting Android 15+ (SDK 35+) to support 16 KB page-size devices. Native libraries built with old NDK/Gradle toolchains may fail to load on those devices.",
        remediation=(
            "Upgrade AGP and NDK to 16 KB-capable versions, set packaging jniLibs.useLegacyPackaging = false (default "
            "in current AGP), rebuild all .so files with -Wl,-z,max-page-size=16384, and verify with the 16 KB page-size tool."
        ),
        config_keys=("android.require_16kb_alignment",),
    ),
    RuleDef(
        id="RG-ART-013",
        title="Baseline profile is packaged in the artifact",
        category="performance",
        default_severity="info",
        applies="artifact",
        summary="The artifact contains a compiled baseline profile (APK assets/dexopt/baseline.prof or AAB profile metadata/dexopt entry).",
        rationale="Profiles packaged with the app let ART compile hot code paths on first install. Missing profiles are advisory because library-provided profiles still ship with modern AGP.",
        remediation="Add androidx.baselineprofile generation for app startup journeys, or raise the severity of this rule if your performance program requires an app baseline.",
    ),
    RuleDef(
        id="RG-ART-014",
        title="No debug/test libraries are packaged in release",
        category="optimization",
        default_severity="warning",
        applies="artifact",
        summary="Release DEX classes do not include JUnit, AndroidX Test, MockK/Mockito, LeakCanary or Chucker packages.",
        rationale="Test frameworks and debug inspectors in a release artifact add size, attack surface and debugging hooks. Their presence usually means debugImplementation was wrongly declared as implementation.",
        remediation="Move test, LeakCanary and Chucker dependencies to debugImplementation/testImplementation/androidTestImplementation and rebuild the release artifact.",
    ),
    RuleDef(
        id="RG-ART-015",
        title="No keystores, private keys or local config files are packaged",
        category="security",
        default_severity="blocker",
        applies="artifact",
        summary="Artifact ZIP entries do not contain keystores, private key files, .env/secrets files or local.properties.",
        rationale="Packaging signing material or developer configuration leaks credentials, internal hostnames and signing identities to anyone who downloads the app.",
        remediation="Remove the files from source sets/assets, add them to .gitignore, rotate any exposed credentials, and enforce a packaging exclude block in Gradle.",
    ),
    RuleDef(
        id="RG-ART-016",
        title="Artifact versionCode is newer than the last published release",
        category="android-policy",
        default_severity="blocker",
        applies="artifact",
        summary="When android.last_published_version_code is set (or --last-published-version-code is passed), the packaged versionCode is strictly greater than that baseline.",
        rationale=(
            "Google Play rejects an upload whose versionCode already exists on the track. Reusing the last "
            "published versionCode (for example still 408 when 408 is live) wastes a pipeline run and can mask a "
            "missing version bump in the branch."
        ),
        remediation=(
            "Increment versionCode above the last published baseline in the app module's defaultConfig/flavors "
            "(minimum baseline + 1), rebuild, and rerun the gate. Keep android.last_published_version_code or "
            "--last-published-version-code in sync with Google Play's latest release for each track."
        ),
        config_keys=("android.last_published_version_code", "gate.track"),
    ),
    # ----------------------------------------------------------------- manifest
    RuleDef(
        id="RG-MAN-001",
        title="Artifact manifest is not debuggable",
        category="manifest",
        default_severity="blocker",
        applies="artifact",
        summary="android:debuggable on <application> is absent or false in the packaged manifest.",
        rationale="A debuggable release allows debugger attachment and runtime inspection by any user with ADB or a rooted device.",
        remediation="Remove debug manifest overlays from the release variant, ensure debuggable is false, and rebuild the release artifact.",
    ),
    RuleDef(
        id="RG-MAN-002",
        title="Artifact manifest is not marked testOnly",
        category="manifest",
        default_severity="blocker",
        applies="artifact",
        summary="android:testOnly on <application> is absent or false.",
        rationale="testOnly artifacts cannot be installed normally by users and are rejected by store publishing flows; their presence signals a test/instrumentation artifact.",
        remediation="Build the real release variant; do not publish connected-test or instrumentation artifacts.",
    ),
    RuleDef(
        id="RG-MAN-003",
        title="Cleartext production traffic is disabled",
        category="manifest",
        default_severity="blocker",
        applies="artifact",
        summary="android:usesCleartextTraffic is not true and is not implicitly enabled by a targetSdk below 28.",
        rationale="Cleartext HTTP allows network attackers to read and modify traffic. Modern Android blocks it by default, so explicitly enabling it or targeting an old SDK weakens the whole app.",
        remediation=(
            "Remove usesCleartextTraffic=\"true\", serve endpoints over HTTPS, and target a current SDK. If debug HTTP access is "
            "needed, scope it to a debug-only networkSecurityConfig and do not ship it in release."
        ),
    ),
    RuleDef(
        id="RG-MAN-004",
        title="Backup posture is reviewed",
        category="privacy",
        default_severity="warning",
        applies="artifact",
        summary="allowBackup with dataExtractionRules/fullBackupContent is reviewed; enabling backup without backup rules (or when manifest.backup_policy=block) fails.",
        rationale="Auto Backup can copy tokens, databases and caches to cloud/device transfers. Apps handling accounts or sensitive data should disable backup or scope it with explicit rules.",
        remediation=(
            "Set android:allowBackup=\"false\", or provide res/xml dataExtractionRules + fullBackupContent that exclude sensitive "
            "data. Set manifest.backup_policy = \"block\" to forbid allowBackup=true entirely, or \"allow\" to accept it."
        ),
        config_keys=("manifest.backup_policy",),
    ),
    RuleDef(
        id="RG-MAN-005",
        title="Exported components are protected or launcher-only",
        category="manifest",
        default_severity="warning",
        applies="artifact",
        summary="Every exported activity/activity-alias/service/receiver/provider has a permission, is the MAIN/LAUNCHER activity, or is intentionally reviewed.",
        rationale="Exported components without permissions can be launched or bound by any installed app. Unprotected deep-link activities, services and providers are common Android vulnerability sources.",
        remediation=(
            "Set android:exported=\"false\" where external access is unnecessary, protect exported components with a signature-level "
            "android:permission, validate all intent/data inputs, and waive only reviewed deep-link surfaces."
        ),
    ),
    RuleDef(
        id="RG-MAN-006",
        title="Restricted permissions are reviewed",
        category="privacy",
        default_severity="warning",
        applies="artifact",
        summary="Restricted/special-access permissions (e.g. QUERY_ALL_PACKAGES, SMS, call log, exact alarms, background location) are either absent or listed in permissions.review_allow.",
        rationale="These permissions trigger Google Play policy declarations, approval forms or heightened store review. The gate surfaces them so product and privacy owners explicitly accept them.",
        remediation=(
            "Remove unneeded restricted permissions from manifests and dependencies, or add approved permission names to "
            "permissions.review_allow in releasegate.toml with documented justification."
        ),
        config_keys=("permissions.review_allow",),
    ),
    RuleDef(
        id="RG-MAN-007",
        title="Denied permissions are absent",
        category="privacy",
        default_severity="blocker",
        applies="artifact",
        summary="No permission declared in the artifact matches permissions.deny from policy.",
        rationale="A permission denylist lets security/privacy policy block artifacts immediately when a dependency or feature starts requesting forbidden capabilities.",
        remediation="Remove the feature/dependency that adds the denied permission, or update permissions.deny after an approved policy review.",
        config_keys=("permissions.deny",),
    ),
    RuleDef(
        id="RG-MAN-008",
        title="Permissions stay within policy allowlist when configured",
        category="privacy",
        default_severity="blocker",
        applies="artifact",
        summary="When permissions.allow_only is non-empty, every packaged permission is present in that list.",
        rationale="Allowlisting keeps permission growth visible: any new SDK or code path that adds a permission fails the gate until policy is updated.",
        remediation="Remove the unexpected permission or add it to permissions.allow_only in releasegate.toml after review.",
        config_keys=("permissions.allow_only",),
    ),
    RuleDef(
        id="RG-MAN-009",
        title="Network security config declared when policy requires it",
        category="manifest",
        default_severity="blocker",
        applies="artifact",
        summary="When manifest.require_network_security_config is true, <application> declares android:networkSecurityConfig.",
        rationale="A network security config centralizes trust anchors, certificate pinning and cleartext policy. Policy can require it for regulated or high-security apps.",
        remediation="Add android:networkSecurityConfig=\"@xml/network_security_config\" with an explicit release-safe configuration (no cleartext, pinned or system trust anchors).",
        config_keys=("manifest.require_network_security_config",),
    ),
    RuleDef(
        id="RG-MAN-010",
        title="Deep links do not use cleartext http scheme",
        category="manifest",
        default_severity="warning",
        applies="artifact",
        summary="No intent-filter data element registers an http:// (cleartext) deep-link scheme.",
        rationale="http App Links cannot be verified by Android App Links auto-verification and allow hijacking or spoofed links; https links are required for verified app links.",
        remediation="Switch deep links to https:// with android:autoVerify=\"true\" and assetlinks.json, or use a custom scheme only for internal navigation without sensitive parameters.",
    ),
    RuleDef(
        id="RG-MAN-011",
        title="Packaged target SDK meets Play/policy minimum",
        category="android-policy",
        default_severity="blocker",
        applies="artifact",
        summary="The packaged android:targetSdkVersion is at least android.min_target_sdk (default 36 for the 2026.12 policy pack).",
        rationale="Google Play requires new apps and updates to target recent Android versions; older target SDKs lose runtime security protections and can be rejected from Play.",
        remediation=(
            "Raise targetSdk (and compileSdk) to at least the policy minimum, fix behavior changes, rebuild and retest. "
            "If the artifact targets a non-Play track, lower android.min_target_sdk only with documented approval."
        ),
        config_keys=("android.min_target_sdk",),
    ),
    RuleDef(
        id="RG-MAN-012",
        title="Packaged min SDK meets policy floor",
        category="android-policy",
        default_severity="warning",
        applies="artifact",
        summary="The packaged android:minSdkVersion is at least android.min_supported_sdk.",
        rationale="Supporting very old Android versions increases security and compatibility risk. The floor is a warning by default and can be raised to a blocker per organization policy.",
        remediation="Raise minSdk to the policy floor and verify library and device coverage, or adjust android.min_supported_sdk with product approval.",
        config_keys=("android.min_supported_sdk",),
    ),
    # ----------------------------------------------------------------- security
    RuleDef(
        id="RG-SEC-001",
        title="No hardcoded secrets detected in artifact",
        category="security",
        default_severity="blocker",
        applies="artifact",
        summary="DEX strings, text assets, resources and manifest values contain no high-confidence secrets (cloud keys, private keys, live payment/API tokens, custom security.extra_secret_patterns).",
        rationale="Secrets embedded in an APK/AAB are trivially extractable by anyone who downloads the app and cannot be rotated safely after release.",
        remediation=(
            "Revoke and rotate the leaked credential immediately, remove it from source/history, and move the secret "
            "behind a backend or short-lived token exchange. Restrict API keys with provider allowlists and rebuild."
        ),
        config_keys=("security.extra_secret_patterns",),
    ),
    RuleDef(
        id="RG-SEC-002",
        title="No insecure http:// endpoints referenced in artifact",
        category="security",
        default_severity="warning",
        applies="artifact",
        summary="DEX strings, text assets and resources contain no non-namespace http:// URLs outside security.http_url_allowlist.",
        rationale="Cleartext URLs referenced in release code or configuration indicate endpoints that may transmit data unencrypted or stale documentation links.",
        remediation="Replace http:// endpoints with https://, remove dead cleartext URLs, or add reviewed non-runtime/namespace URLs to security.http_url_allowlist.",
        config_keys=("security.http_url_allowlist",),
    ),
    RuleDef(
        id="RG-SEC-003",
        title="No placeholder or development hosts in artifact",
        category="security",
        default_severity="warning",
        applies="artifact",
        summary="Artifact strings, resources, text assets and manifest values do not contain configured placeholder/dev hosts or keys (security.placeholder_patterns).",
        rationale="Placeholder hosts such as localhost, 10.0.2.2, example.com or your-api-key in a release indicate staging configuration shipped to production.",
        remediation="Replace placeholder values with the production configuration, inject environment values at build time from CI secrets, or narrow security.placeholder_patterns for intentional matches.",
        config_keys=("security.placeholder_patterns",),
    ),
    RuleDef(
        id="RG-SEC-004",
        title="No blocked ad/analytics SDKs present",
        category="privacy",
        default_severity="blocker",
        applies="artifact",
        summary="Trackers detected from DEX classes do not match privacy.blocked_trackers (inventory keys such as admob, applovin, facebook_audience, firebase_analytics).",
        rationale="Organisations and regulated apps often forbid specific advertising, attribution or analytics SDKs. Enforcing the blocklist on the packaged artifact catches transitive dependencies.",
        remediation="Remove the blocking SDK dependency or dependency that bundles it, rebuild, and re-run the gate; the Concept section lists all detected trackers per artifact.",
        config_keys=("privacy.blocked_trackers",),
    ),
    # --------------------------------------------------------------- play policy
    RuleDef(
        id="RG-PLAY-001",
        title="Artifact provides 64-bit native libraries for every 32-bit ABI",
        category="play-policy",
        default_severity="blocker",
        applies="artifact",
        summary="When native libraries are packaged, every 32-bit ABI (armeabi-v7a, x86) has its matching 64-bit ABI (arm64-v8a, x86_64).",
        rationale=(
            "Google Play technical quality requirements: apps with native code must support 64-bit architectures. "
            "64-bit-only devices cannot install apps that only ship 32-bit native libraries."
        ),
        remediation=(
            "Build native libraries/ABIs for arm64-v8a (and x86_64 if x86 is shipped), include them in the app bundle, "
            "and remove 32-bit-only dependencies. Java/Kotlin-only apps are compatible by default."
        ),
    ),
    RuleDef(
        id="RG-PLAY-002",
        title="DEX code optimization meets Google Play thresholds when DEX code exceeds the size threshold",
        category="play-policy",
        default_severity="blocker",
        applies="artifact",
        summary="Apps with uncompressed DEX code above play_policy.dex_threshold_mb_app (default 10 MB) or games above dex_threshold_mb_game (default 50 MB) must achieve >= dex_min_metric_percent (default 25%) coverage across applicable obfuscation, optimization and shrinking metrics recorded in play-policy.json dex_optimization.",
        rationale=(
            "Starting 2027-02-15 (Google Play Product Requirements), apps with more than 10 MB DEX code and games with "
            "more than 50 MB DEX code must meet a minimum 25% coverage across applicable optimization/shrinking/"
            "obfuscation metrics. Unoptimized DEX inflates installs and memory usage and can affect visibility and "
            "publishing capabilities."
        ),
        remediation=(
            "Enable R8 minification and resource shrinking, remove keep rules that block optimization, then verify DEX "
            "metrics in Play Console App Bundle Explorer and record obfuscation_percent, optimization_percent and "
            "shrinking_percent (>= 25% each for available metrics) in play-policy.json dex_optimization."
        ),
        config_keys=("play_policy.dex_threshold_mb_app", "play_policy.dex_threshold_mb_game",
                     "play_policy.dex_min_metric_percent", "play_policy.enforce_upcoming", "play_policy.app_type"),
    ),
    RuleDef(
        id="RG-PLAY-003",
        title="Zero-Tap Sign-In restoration is supported by sign-in apps",
        category="play-policy",
        default_severity="blocker",
        applies="source",
        summary="Apps that support user sign-in (detected from source/deps or declared has_user_sign_in) use the Android Restore Credentials API (or qualify for the Block Store/regulatory exemption); games are out of scope.",
        rationale=(
            "From April 2027, apps distributed on Google Play that support user sign-in (optional or mandatory) must "
            "support Zero-Tap Sign-In restoration across device-to-device and cloud restore. Federated login or passkeys "
            "alone are not sufficient; Restore Credentials must be integrated."
        ),
        remediation=(
            "Integrate the Android Restore Credentials API from Credential Manager (CreateRestoreCredentialRequest / "
            "RestoreCredential): create a restore key for signed-in users on startup and after sign-in, delete it on "
            "sign-out, and test with emulator backup/restore. For cross-platform apps or external exceptions, declare "
            "restore_credentials_integrated or restore_credentials_exemption (block_store before 2026-09-30 or regulatory) "
            "in play-policy.json."
        ),
        config_keys=("play_policy.enforce_upcoming", "play_policy.app_type"),
    ),
    RuleDef(
        id="RG-PLAY-004",
        title="Android vitals bad-behavior thresholds are within Google Play limits",
        category="play-policy",
        default_severity="blocker",
        applies="evidence",
        summary="When android vitals metrics are supplied in play-policy.json, user-perceived crash rate, ANR rate and excessive partial wake lock rate are within configured thresholds (default 1.09% / 0.47% / 5%).",
        rationale=(
            "Google Play technical quality requirements enforce bad-behavior thresholds from Android vitals; exceeding "
            "them can affect discoverability and publishing capabilities. The metrics are observed in Play Console over "
            "real users, so a gate must be fed the latest Android vitals data instead of guessing."
        ),
        remediation=(
            "Inspect Android vitals in Play Console or the Developer Reporting API, fix top crashes/ANRs/wake-lock "
            "issues, and pass play-policy.json vitals metrics to the gate (or require them with play_policy.require_vitals)."
        ),
        config_keys=("play_policy.require_vitals", "play_policy.max_user_perceived_crash_rate",
                     "play_policy.max_user_perceived_anr_rate", "play_policy.max_excessive_partial_wake_lock_rate"),
    ),
    RuleDef(
        id="RG-PLAY-005",
        title="Memory usage and bitmap P90 metrics meet Google Play product requirement thresholds",
        category="play-policy",
        default_severity="blocker",
        applies="evidence",
        summary="Memory usage P90 observations in play-policy.json stay within the Google Play Anonymous RSS+Swap and bitmap thresholds for the declared app/game, app state and RAM tier.",
        rationale=(
            "Starting 2027-02-15, apps and games must keep dynamic memory allocations (Anonymous RSS + Swap) and bitmap "
            "memory usage within Play's P90 thresholds per app state and device RAM tier; exceeding them may affect "
            "visibility and publishing capabilities."
        ),
        remediation=(
            "Release bitmaps in non-foreground states, avoid leaks/static references, use lifecycle-aware components and "
            "profile memory with Perfetto/heap dumps. Record the latest Android vitals P90 memory observations in "
            "play-policy.json memory_usage, or require them with play_policy.require_memory_metrics."
        ),
        config_keys=("play_policy.require_memory_metrics", "play_policy.enforce_upcoming", "play_policy.app_type"),
    ),
    RuleDef(
        id="RG-PLAY-006",
        title="Google Play Developer Policy attestations are present, compliant and fresh",
        category="play-policy",
        default_severity="blocker",
        applies="evidence",
        summary="play-policy.json attestations cover every required Developer Policy Center area (plus families for children/mixed audiences) with compliant=true, a named owner and a recent reviewed_at date.",
        rationale=(
            "Many Developer Policy Center rules (restricted content, impersonation, intellectual property, payments, ads, "
            "store listing, spam/functionality, malware/unwanted software, SDK requirements, etc.) are content/business "
            "policies that no binary scanner can prove. The gate makes the accountable policy owner attest each area "
            "and fails when an attestation is missing, not compliant, unowned or stale."
        ),
        remediation=(
            "Review the policy areas at play.google/developer-content-policy, complete the Play Console declarations, and "
            "record each area in play-policy.json attestations with compliant=true, owner and reviewed_at. Enable "
            "play_policy.require_policy_attestations=true in production to make the evidence mandatory."
        ),
        config_keys=("play_policy.require_policy_attestations", "play_policy.attestation_max_age_days",
                     "play_policy.required_attestation_areas"),
    ),
    RuleDef(
        id="RG-PLAY-007",
        title="Data safety, privacy policy, ads and account-deletion declarations are complete and consistent",
        category="play-policy",
        default_severity="blocker",
        applies="artifact",
        summary="When play-policy.json data_safety is supplied: completed=true, an HTTPS privacy policy URL is present, contains_ads matches detected ad SDKs, and sign-in apps declare in-app + web account deletion URLs.",
        rationale=(
            "Google Play User Data and Data safety policies require accurate data collection disclosures, a privacy "
            "policy URL and an account deletion option (in-app and web) for apps with accounts. Misdeclared ads or "
            "missing deletion links lead to policy enforcement, and the gate can cross-check declarations against the "
            "SDKs actually packaged in the artifact."
        ),
        remediation=(
            "Complete the Data safety form in Play Console, declare whether the app contains ads consistently with its "
            "ad SDKs, host an HTTPS privacy policy URL, and for apps with user accounts provide an in-app deletion path "
            "plus a public web deletion URL. Record these in play-policy.json data_safety."
        ),
        config_keys=("play_policy.require_data_safety", "play-policy.json data_safety"),
    ),
    # ----------------------------------------------------------------- evidence
    RuleDef(
        id="RG-EVD-001",
        title="Test evidence is provided when required and all tests pass",
        category="evidence",
        default_severity="blocker",
        applies="evidence",
        summary="JUnit XML reports passed via --test-report parse cleanly, contain zero failures/errors, and exist when evidence.require_test_report is true.",
        rationale="A release gate should verify test results produced for the candidate instead of trusting that CI ran them. JUnit XML is emitted by Gradle unit, Robolectric and instrumented tests.",
        remediation=(
            "Run ./gradlew testReleaseUnitTest (and connectedAndroidTest as needed) and pass the XML reports with "
            "--test-report '**/build/test-results/**/*.xml', or set evidence.require_test_report=false only with explicit risk acceptance."
        ),
        config_keys=("evidence.require_test_report",),
    ),
    RuleDef(
        id="RG-EVD-002",
        title="Code coverage meets threshold when required",
        category="evidence",
        default_severity="blocker",
        applies="evidence",
        summary="JaCoCo XML supplied via --coverage-xml has line coverage at or above evidence.min_coverage_percent; missing coverage fails only when evidence.require_coverage is true.",
        rationale="Coverage thresholds make test evidence measurable and prevent silent regressions in tested code paths.",
        remediation="Generate a JaCoCo XML report, add tests for uncovered critical paths, pass --coverage-xml path, or set evidence.min_coverage_percent / evidence.require_coverage to match your policy.",
        config_keys=("evidence.require_coverage", "evidence.min_coverage_percent"),
    ),
    RuleDef(
        id="RG-EVD-003",
        title="R8 mapping is archived when required",
        category="evidence",
        default_severity="blocker",
        applies="evidence",
        summary="When evidence.require_mapping is true, an R8/ProGuard mapping file is supplied via --mapping (or auto-discovered from build outputs), is non-empty and looks like a valid mapping.",
        rationale="Deobfuscating release crashes and ANRs requires the exact mapping.txt from the same build. Archiving it alongside the artifact is mandatory for production incident response.",
        remediation="Pass --mapping app/build/outputs/mapping/release/mapping.txt (or place it where auto-discovery finds it) and persist it with the release artifact, or set evidence.require_mapping=false for non-minified builds.",
        config_keys=("evidence.require_mapping",),
    ),
    RuleDef(
        id="RG-EVD-004",
        title="Release approval is valid and bound to artifact digest",
        category="governance",
        default_severity="blocker",
        applies="evidence",
        summary="When approval is required or --release-evidence is supplied: approver is identified, approved_at is fresh and not in the future, track matches gate.track, and artifact_sha256 covers every provided artifact.",
        rationale="Accountable release governance requires a named human approval bound to the exact bytes being shipped and to the target track, not a generic sign-off on a branch.",
        remediation=(
            "Write a release-evidence JSON with schema=1, approver, approved_at (UTC ISO-8601), track, artifact_sha256 "
            "(single digest or list) for the audited artifacts, smoke_tests and rollback_plan; pass it with --release-evidence."
        ),
        config_keys=("evidence.require_release_approval", "evidence.approval_max_age_hours", "gate.track"),
    ),
    RuleDef(
        id="RG-EVD-005",
        title="Smoke-test and rollback evidence is valid",
        category="governance",
        default_severity="blocker",
        applies="evidence",
        summary="When approval evidence is evaluated, smoke_tests.passed is true with performed_at/by metadata and rollback_plan is a non-empty documented plan.",
        rationale="Fast rollback and a verified smoke test on the release candidate limit blast radius if a bad release reaches users.",
        remediation="Record the smoke-test result (who ran it and when) and a concrete rollback plan (halt staged rollout, restore previous version code, feature-flag kill switch) in the release-evidence JSON.",
        config_keys=("evidence.require_release_approval",),
    ),
    RuleDef(
        id="RG-EVD-006",
        title="Policy waivers are valid and unexpired",
        category="governance",
        default_severity="blocker",
        applies="evidence",
        summary="Every [[waivers]] entry has rule/reason/owner/expires, references a known rule, is not expired, does not target an unwaivable rule or artifact digest mismatch, and suppresses matching findings as WAIVED.",
        rationale="Waivers are auditable, time-boxed risk acceptances. Expired, malformed or overly broad waivers silently disable the gate, so they must fail the gate themselves.",
        remediation=(
            "Fix or remove invalid/expired waivers in releasegate.toml. Add an owner, reason and future expiry date; "
            "for hard-blocker rules in gate.unwaivable_rules fix the underlying finding instead."
        ),
        config_keys=("gate.unwaivable_rules", "waivers"),
    ),
)

RULES_BY_ID: dict[str, RuleDef] = {rule.id: rule for rule in RULES}
RULE_IDS: tuple[str, ...] = tuple(rule.id for rule in RULES)
ARTIFACT_RULE_IDS: tuple[str, ...] = tuple(r.id for r in RULES if r.applies == "artifact")
SOURCE_RULE_IDS: tuple[str, ...] = tuple(r.id for r in RULES if r.applies == "source")
EVIDENCE_RULE_IDS: tuple[str, ...] = tuple(r.id for r in RULES if r.applies == "evidence")


def rules_markdown() -> str:
    """Render the rule catalog as Markdown for docs/rules.md."""
    lines: list[str] = []
    lines.append("# ReleaseGate rule catalog")
    lines.append("")
    lines.append(
        "This file is generated from `src/releasegate/rules.py` by `scripts/generate_rules_doc.py`. "
        f"It lists all {len(RULES)} built-in rules. Default severities can be overridden per project in "
        "`releasegate.toml` under `[rules]` (`\"RG-...\" = \"blocker\" | \"warning\" | \"info\" | \"off\"`)."
    )
    lines.append("")
    lines.append("| Rule | Title | Category | Default severity | Applies to |")
    lines.append("| --- | --- | --- | --- | --- |")
    for r in RULES:
        lines.append(f"| `{r.id}` | {r.title} | {r.category} | {r.default_severity} | {r.applies} |")
    lines.append("")
    current_cat = None
    for r in RULES:
        if r.category != current_cat:
            current_cat = r.category
            lines.append(f"## {current_cat}")
            lines.append("")
        lines.append(f"### `{r.id}` — {r.title}")
        lines.append("")
        lines.append(f"**Default severity:** `{r.default_severity}` · **Applies to:** `{r.applies}`")
        if r.config_keys:
            lines.append(" · **Policy keys:** " + ", ".join(f"`{k}`" for k in r.config_keys))
        lines.append("")
        lines.append(r.summary)
        lines.append("")
        lines.append(f"**Why it matters:** {r.rationale}")
        lines.append("")
        lines.append(f"**Remediation:** {r.remediation}")
        lines.append("")
    return "\n".join(lines)
