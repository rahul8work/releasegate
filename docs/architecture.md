# Architecture and design

ReleaseGate is a dependency-free Python 3.11+ tool that evaluates an Android release candidate along three axes that are usually checked separately — and often not at all:

1. **What the project says it is** (static Gradle/source concept analysis).
2. **What the artifact actually contains** (APK/AAB inspection).
3. **Whether the release is accountable and evidenced** (tests, coverage, mapping, approval, waivers).

A deterministic policy turns the combined evidence into `PASS` (exit 0), `BLOCKED` (exit 1) or a tool/policy error (exit 2).

## 1. Pipeline

```
                 ┌────────────────────────────────────────────────────────────┐
 policy.toml ───▶│ Policy loader + strict validator (TOML/JSON, defaults)     │
 CLI flags   ───▶└───────────────────────────┬────────────────────────────────┘
                                             │ effective policy + waivers
┌───────────────────────┐                    ▼                     ┌─────────────────────────┐
│ Gradle project source │  ProjectContext   ┌──────────────────┐   │ Evidence inputs         │
│ settings/build files  │──────────────────▶│   Gate engine    │◀──│ JUnit / JaCoCo XML      │
│ version catalog       │  source facts     │  (orchestration) │   │ R8 mapping             │
│ manifests, sources,CI │                   └────────┬─────────┘   │ release-evidence JSON   │
└───────────────────────┘                            │             └─────────────────────────┘
                                                      │
┌───────────────────────┐  ArtifactInfo              │
│ APK / AAB candidate   │────────────────────────────┘
│ AXML/proto manifest   │
│ signing / DEX / ELF   │
│ strings & SDK scans   │
└───────────────────────┘
                                                      ▼
                      Source rules → Artifact rules → Drift rules → Evidence rules
                                                      ▼
                       Waiver validation & application (RG-EVD-006)
                                                      ▼
                          Blocking/decision computation
                                                      ▼
                Console · JSON · Markdown · SARIF 2.1.0 (exit 0/1/2)
```

Everything runs locally/offline. Gradle is never executed, and no file from the project is modified.

## 2. Python package layout

| Path | Responsibility |
| --- | --- |
| `releasegate` | Executable launcher using `src/` directly (no install needed). |
| `src/releasegate/cli.py` | Argument parsing and subcommands: `check`, `inspect`, `rules`, `init`. |
| `src/releasegate/engine.py` | Orchestrates project/artifact/evidence loading, rule groups, waivers and the final report; also implements `inspect_candidate`. |
| `src/releasegate/runtime.py` | `GateState`, `ArtifactResult`, `Recorder` (severity overrides, disabled rules, duplicate-emission guard). |
| `src/releasegate/model.py` | `RuleDef`, `Finding`, `Waiver`, `Report` and shared constants/serialization. |
| `src/releasegate/rules.py` | The 63-rule catalog (single source of truth for IDs, titles, categories, severities, rationale, remediation, policy keys) and Markdown rendering. |
| `src/releasegate/policy.py` | Policy dataclasses, defaults, validation, TOML/JSON loading and the commented `init` template. |
| `src/releasegate/trackers.py` | Known ad/analytics/crash/attribution/consent SDK inventory (class prefixes + Gradle dependency prefixes). |
| `src/releasegate/play_policy.py` | Google Play policy pack metadata: official source URLs, enforcement dates, attestation areas, DEX/vitals/memory threshold tables, Play policy coverage registry. |
| `src/releasegate/checks_play.py` | `RG-PLAY-001..007` Google Play policy checks: 64-bit ABIs, DEX optimization thresholds, Zero-Tap Sign-In / Restore Credentials, Android vitals, memory P90 tables, Developer Policy attestations, Data safety consistency. |
| `src/releasegate/gradle.py` | Static Kotlin/Groovy DSL parser, brace-aware block tree, literal/variable resolver, version catalog loader, module model (plugins, SDKs, flavors, build types, signing, dependencies), project structure discovery and wrapper checks. |
| `src/releasegate/project.py` | Source-tree concept analysis: framework kind, stack, tests, baseline profile, CI files, WebView/native code, edge-to-edge theme opt-out and WindowInsets handling signal scan (main Kotlin/Java sources, layouts, release values XML), source manifest scan, dependency trackers, concept profile and human-readable concept insights. |
| `src/releasegate/xmlmodel.py` | Shared XML element/attribute model and value coercion helpers. |
| `src/releasegate/axml.py` | Pure-Python Android binary XML (AXML) decoder for APK manifests (UTF-8/UTF-16 string pools, resource maps, namespaces, typed attributes). |
| `src/releasegate/protoxml.py` | Pure-Python protobuf decoder for AAB module manifests (`XmlNode` / `XmlElement` / `XmlAttribute`). |
| `src/releasegate/manifest.py` | Manifest queries (app ID, versions, SDK levels, permissions, components, launcher detection, cleartext deep links, exported-component protection) and source XML parsing. |
| `src/releasegate/dex.py` | Minimal DEX parser: string pools, type descriptors, class definitions, method/field counts; MUTF-8 decoding. |
| `src/releasegate/signing.py` | DER/X.509 and PKCS#7 certificate parsing, APK Signing Block (v2/v3/v3.1) parsing, `apksigner`/`jarsigner` invocation and output parsing, structural fallback. |
| `src/releasegate/artifact.py` | APK/AAB inspection: ZIP layout, manifest decode, signing, DEX inventory, tracker/debug-library detection, framework detection, native library ELF/ZIP alignment, baseline profile, prohibited files, bulk secret/URL/placeholder scanning. |
| `src/releasegate/evidence.py` | JUnit XML, JaCoCo XML, R8 mapping parsing/auto-discovery, release-evidence and play-policy JSON loading, UTC date helpers. |
| `src/releasegate/waivers.py` | Waiver validation and suppression of `FAIL` findings. |
| `src/releasegate/checks_source.py` | `RG-PRJ-*`, `RG-SRC-*` and `RG-DRF-*` rule implementations. |
| `src/releasegate/checks_artifact.py` | `RG-ART-*`, `RG-MAN-*`, `RG-SEC-*` rule implementations for one readable artifact. |
| `src/releasegate/checks_evidence.py` | `RG-EVD-001..005` evidence checks. |
| `src/releasegate/report.py` | Console (ANSI when TTY), JSON, Markdown and SARIF 2.1.0 renderers. |

## 3. Project concept analysis (source side)

### 3.1 Gradle static model (`gradle.py`)

The parser strips comments while preserving strings, builds a brace-aware block tree (handling `create("release")`, `getByName(...)`, `release { ... }`, Groovy and Kotlin DSL), and extracts direct statements (excluding child blocks) into kind/name/expression tuples (`assign`, `call`, `space`).

Supported project features:

- **Modules:** settings `include(":app", ...)` discovery plus a directory-scan fallback; modules with `com.android.application`, `com.android.library`, `com.android.dynamic-feature`, `com.android.test`, or config fallback when `applicationId` is declared. Plugin IDs resolve through literal `id("...")`, `apply plugin`, `kotlin("...")`, and version catalog aliases (`alias(libs.plugins.foo)` with accessors normalised from TOML keys).
- **Version catalogs:** `gradle/libs.versions.toml` `[versions]`, `[libraries]` (`module`/`group`+`name`, string `version`, `version.ref`, rich versions), `[bundles]`, `[plugins]` (ID + version). Unknown catalog entries become unresolved dependencies rather than guesses.
- **Effective declarations per app module:** `namespace`, `compileSdk`/`compileSdkVersion`, `defaultConfig` (`applicationId`, `minSdk`, `targetSdk`, `versionCode`, `versionName`, suffixes), `buildFeatures` (`compose`, `buildConfig`, `viewBinding`), `buildTypes` names, release flags (`isMinifyEnabled`/`minifyEnabled`, `isDebuggable`/`debuggable`, `isShrinkResources`/`shrinkResources`, `signingConfig` reference and debug-signing detection), `signingConfigs` names, product flavors (name, `applicationId`, `applicationIdSuffix`, `versionCode`, `versionName`, `minSdk`, `targetSdk`) and flavor dimensions.
- **Literal resolution:** string/int/float/bool literals, top-level `val`/`var`/`def`/`ext` variables, `gradle.properties` via `findProperty`/`gradleProperty`/`property` with `.get()`/`.toInt()`/`.toString()` sugar, `extra["x"]` lookups and simple Elvis fallbacks. Anything depending on arbitrary Kotlin/Groovy logic yields `UNRESOLVED`.
- **Dependencies:** all configurations of interest (implementation/api/compileOnly/runtimeOnly/kapt/ksp/annotationProcessor/debug/release/test variants/desugaring/lint), quoted coordinates, catalog libraries and bundles, `platform(...)`/`enforcedPlatform(...)` unwrapping and `project(...)` internal dependencies. Each dependency records configuration, group/artifact/version, `shipped_in_release` (excluding `test*`, `androidTest*`, `debug*`, `lint*`) and dynamic/SNAPSHOT detection.
- **Wrapper:** `gradle/wrapper/gradle-wrapper.properties` distribution URL must pin a stable `gradle-<version>-bin|all.zip`; snapshot/nightly/latest URLs and missing wrapper jar/`gradlew` are flagged.

Application-ID defaulting follows AGP: if no `applicationId` is declared at all, the module `namespace` is used.

**Why unresolved values matter:** drift rules (`RG-DRF-*`) compare the artifact with statically resolved default/flavor candidates. If a value is computed dynamically, drift for that value is reported as `SKIP` with an explanation rather than a false failure or a silent pass. Artifact rules still evaluate the authoritative packaged values.

### 3.2 Source facts (`project.py`)

`load_project_context()` adds source-tree facts used by rules and the Concept section:

- **Kind/label:** Flutter (`pubspec.yaml` + `android/`), React Native/Expo, Capacitor, Cordova, Kotlin Multiplatform, or native Android.
- **Languages:** Kotlin/Java (+ Dart for Flutter), inferred from plugin IDs and source files.
- **Stack:** Jetpack Compose, XML Views, Hilt/Dagger, KSP/kapt, Room, Retrofit, OkHttp, Kotlinx Serialization, Coil/Glide, Navigation, WorkManager, DataStore, Paging, CameraX, Firebase, Material 3/Components, Coroutines, Detekt, WebView, native code.
- **Tests:** counts of `src/test` and `src/androidTest` `.kt`/`.java` files; frameworks from test dependencies (JUnit 4/5, Robolectric, MockK/Mockito, Espresso, Compose UI Test, Turbine, Coroutines Test).
- **Baseline profile:** presence of `baseline-prof.txt`, `androidx.baselineprofile` plugin/module, or macrobenchmark/baseline-profile module names.
- **Edge-to-edge readiness:** scans non-debug `src/<variant>/res/values*/**.xml` for `<item name="android:windowOptOutEdgeToEdgeEnforcement">true</item>` (style name + file reported; debug/test overlays skipped) and `fitsSystemWindows=true` theme items; scans `res/layout*/**.xml` for `fitsSystemWindows="true"`; scans main Kotlin/Java files for insets-handling signals (`enableEdgeToEdge(`, `setDecorFitsSystemWindows(`, `WindowInsetsCompat`, `WindowInsets`, `setOnApplyWindowInsetsListener(`, `onApplyWindowInsets(`, `WindowInsetsControllerCompat`, `safeDrawingPadding`, `systemBarsPadding`, `statusBarsPadding`, `navigationBarsPadding`, `imePadding`, `windowInsetsPadding`, `contentWindowInsets`, `consumeWindowInsets`, `Scaffold(`, `fitsSystemWindows = true`). Up to three example files are stored per signal.
- **Sign-in / Restore Credentials signals:** auth SDK dependencies and main-source tokens (`FirebaseAuth`, `GoogleSignIn`, `CredentialManager`, Auth0, Cognito, Supabase, Okta, etc.), Restore Credentials API tokens (`RestoreCredential`, `CreateRestoreCredentialRequest`, `GetRestoreCredentialOption`, `createRestoreCredential`, `getRestoreCredential`) and Block Store tokens; used by `RG-PLAY-003` and the Concept insights.
- **CI files:** GitHub workflows, GitLab CI, Bitrise, Jenkinsfile, Azure Pipelines, Codemagic, CircleCI.
- **WebView usage** in main Kotlin/Java sources; **native code** evidence (`jniLibs/*.so`, `src/main/cpp`, `externalNativeBuild`, `ndk { }`, CMake references).
- **Source manifests:** parses every module's `src/*/AndroidManifest.xml`; skips debug/test overlays for unsafe-flag checks (`debuggable`, `testOnly`, `usesCleartextTraffic`); records source permissions.
- **Dependency trackers:** maps declared release dependencies to known tracker inventory keys for the pre-build Concept.
- **Concept insights:** deterministic human-readable summary lines combining project, toolchain, release build type, signing expectations, WebView, native code, baseline profile, tests, trackers, permissions and (when artifacts are present) artifact-level facts, trackers/consent hints, Flutter mode, native alignment and packaged profile.

Example insight from the upstream sample:

> Release build type in :app: R8/minification disabled, debuggable=false, shrinkResources=false. Unminified release bytecode is easy to inspect and larger than necessary.

## 4. Artifact inspection

### 4.1 Type and manifest

- A ZIP with root `AndroidManifest.xml` is an **APK**; a ZIP with `BundleConfig.pb` or `base/manifest/AndroidManifest.xml` is an **AAB**. Other ZIPs are rejected (`RG-ART-001`).
- APK manifests are decoded with the pure-Python AXML decoder (`axml.py`): string pool (UTF-8 and UTF-16 with 1/2-byte length prefixes), resource map, namespace prefix tracking, start/end element nodes, typed `Res_value` attributes (strings, ints, booleans, references, floats, colors). The decoded tree matches `aapt2 dump xmltree` for the tested artifacts.
- AAB base manifests are decoded with the pure-Python protobuf decoder (`protoxml.py`) supporting `XmlNode`/`XmlElement`/`XmlAttribute`, namespaces, compiled-item fallback. The same `XmlElement` model is used for all queries.

### 4.2 Signing (`signing.py`)

1. **If `apksigner` is available for APKs:** runs `apksigner verify --verbose --print-certs --min-sdk-version <minSdk>`; parses `Verifies`, v1/v2/v3/v3.1 scheme lines, signer DNs and SHA-256/SHA-1 digests (supports both `Signer #N certificate ...` and newer `V3.0 Signer: certificate ...` formats). On failure, the verification error is preserved and signer schemes/certificates are extracted structurally for complete diagnostics.
2. **If `jarsigner` is available for AABs:** runs `jarsigner -verify`; requires `jar verified` without "jar is unsigned"; certificates are parsed from the PKCS#7 signature block.
3. **Structural fallback:** extracts v1/JAR PKCS#7 certificates, parses the APK Signing Block (v2 `0x7109871a`, v3 `0xf05368c0`, v3.1 `0x1b93ad61`) signer certificate sequences from the ZIP central-directory footer, and parses DER X.509 (`subject`, `issuer`, validity, SHA-256/SHA-1). Debug detection is based on `CN=Android Debug` in the subject; digests use SHA-256 over the DER certificate.

### 4.3 DEX, libraries and composition

- Parses every `classes*.dex` (APK) or `*/dex/classes*.dex` (AAB): string pool (MUTF-8 decoding with CESU-8 surrogate combining), type descriptors and class definitions, method/field counts. Malformed DEX entries are recorded, not fatal.
- **Trackers:** class-descriptor prefix matching against the 18-SDK inventory in `trackers.py`; evidence samples stored per tracker.
- **Debug/test libraries:** JUnit, AndroidX Test, MockK, Mockito, Kotlin Test, LeakCanary, Chucker class prefixes. Their presence is a strong signal that a debug dependency leaked into release.
- **Compose** is detected from `Landroidx/compose/` classes. Framework detection inspects layout markers for Flutter (`flutter_assets/`, `libflutter.so`), React Native (`libhermes.so`, `libreactnativejni.so`, `assets/index.android.bundle`), Capacitor, Cordova, Unity, or native Android.
- **Baseline profile:** APK `assets/dexopt/baseline.prof[m]`; AAB `BUNDLE-METADATA/com.android.tools.build.profiles/baseline.prof[m]` or module `*/dexopt/baseline.prof[m]`.
- **Native libraries:** ABI/name/size, stored vs compressed, ELF class and all `PT_LOAD` `p_align` values parsed from ELF32/ELF64 headers, and for ZIP-STORED entries the local-header data offset checked for 16 KB (`0x4000`) alignment. `aligned` requires ELF pass (when parseable) and ZIP pass (when stored).
- **Prohibited files:** keystores/private-key files (`.jks`, `.keystore`, `.p12`, `.pfx`, `.bks`, `.ppk`, `id_rsa`/`id_ecdsa`/`id_ed25519` without `.pub`), `.env*`, `local.properties`, `secrets.properties`, `.netrc`.
- **App-package classes:** count/sample of DEX classes under the packaged applicationId.

### 4.4 Bulk string scanning

A single `_ScanState` scans manifest string values, each DEX string pool joined with newlines, text-like ZIP entries (≤4 MiB each; compiled AXML/resources/DEX/native/binary extensions skipped), and resource tables (`resources.arsc` as latin-1 + UTF-16LE when even length; `resources.pb` as latin-1).

- **Secrets:** built-in high-confidence patterns use a literal-prefix prefilter (e.g. `AKIA`, `AIza`, `sk_live_`, `ghp_`, `-----BEGIN`) and run each regex only at candidate positions with boundary checks, keeping scans fast on multi-MB DEX pools. Custom `extra_secret_patterns` run as normal regexes. Matches are deduplicated and **redacted** before being stored in findings.
- **`http://` URLs:** regex over the same blobs; strips trailing punctuation, applies the allowlist prefixes, and excludes local hostnames including ports (`localhost:8080`, `10.0.2.2:9000`) from `RG-SEC-002` (handled by placeholder scanning instead).
- **Placeholders:** case-insensitive literal `str.find` loops with ASCII word boundaries (`[A-Za-z0-9_]`) so identifiers such as `LocalHostDefaultProvider` do not match `localhost`; counts are capped per pattern/source for large blobs.

## 5. Rule engine and decision semantics

Each finding has: rule ID, title, category, status (`PASS`/`FAIL`/`SKIP`/`WAIVED`), effective severity (`blocker`/`warning`/`info`), default severity, message, `observed`, `expected`, `location`, `remediation`, `details`, optional `artifact` path and `artifact_sha256`, optional `waiver`, and a computed `blocking` flag.

- **Severity overrides** are applied at emission time. `off` suppresses the finding and records the rule in `disabled_rules`.
- **Unique emission guard:** `Recorder` rejects duplicate `(rule_id, artifact)` emissions. Per-artifact rules emit once per artifact; project/evidence rules once; drift rules once against the primary artifact. The test-suite asserts that every catalog rule is evaluated (or explicitly disabled) on representative runs.
- **Artifact coverage:** unreadable artifacts emit `RG-ART-001` `FAIL` and `SKIP` findings for remaining artifact rules for that path. No artifact emits `RG-ART-001` `FAIL` when `require_artifact=true`, otherwise `SKIP`; all other artifact rules are `SKIP`. `RG-ART-009` compares readable artifacts only.
- **Missing optional capabilities are not blockers:** `SKIP` findings never affect the decision. Things that are "required when configured/provided" (e.g. evidence, mapping, allowlists, blocked tracker lists) skip when unconfigured, but fail when configured and unmet, or when malformed evidence is supplied.
- **Decision:** `blocking = status == FAIL and (severity == blocker or (fail_on_warnings and severity == warning))`. Any blocking finding → `BLOCKED` / exit 1; otherwise `PASS` / exit 0. `info`-severity failures never block unless a policy override raises their severity.
- **`RG-EVD-006` timing:** waivers are validated and applied to raw `FAIL` findings first; then `RG-EVD-006` is emitted. This prevents a waiver from suppressing the waiver-validation rule by construction. `RG-EVD-006` is unwaivable by default.

### 5.1 Category groups

| Prefix | Applies | Count | Focus |
| --- | --- | --- | --- |
| `RG-PRJ-*` | source | 3 | Project detection, Gradle wrapper pinning, declared SDK/version fields. |
| `RG-SRC-*` | source | 11 | Release build-type minify/debuggable/debug signing, dynamic/SNAPSHOT dependencies, tests, baseline profile, blocked dependencies, unsafe source manifests, compileSdk ≥ targetSdk, no edge-to-edge theme opt-out (`RG-SRC-010`), edge-to-edge/WindowInsets handling signals for native targetSdk 35+ (`RG-SRC-011`, category `ui`). |
| `RG-DRF-*` | artifact | 4 | Source↔artifact drift for applicationId, versionCode, versionName, SDK levels. |
| `RG-ART-*` | artifact | 16 | Artifact readability/type, identity/version validity, versionCode newer than the configured last published Play baseline (`RG-ART-016`), signing verified/debug/allowlist/v2+ schemes, AAB-only, multi-artifact consistency, Flutter debug blob, size budget, 16 KB native alignment, packaged baseline profile, debug/test libs, prohibited files. |
| `RG-MAN-*` | artifact | 12 | Debuggable, testOnly, cleartext, backup posture, unprotected exported components, restricted permissions review, denied permissions, permission allowlist, network security config requirement, cleartext `http` deep links, targetSdk minimum, minSdk floor. |
| `RG-SEC-*` | artifact | 4 | Hardcoded secrets, insecure `http://` endpoints, placeholder/dev hosts, blocked ad/analytics SDKs. |
| `RG-PLAY-*` | artifact/source/evidence | 7 | Google Play policy pack: 64-bit native ABI coverage, DEX optimization thresholds, Zero-Tap Sign-In Restore Credentials, Android vitals bad-behavior thresholds, memory usage P90 thresholds, Developer Policy attestations, Data safety/privacy/ads/account-deletion consistency. |
| `RG-EVD-*` | evidence | 6 | JUnit test evidence, coverage threshold, R8 mapping archive, release approval binding, smoke/rollback evidence, waiver validity. |

Full documentation for every rule (rationale, remediation, policy keys) is generated in [rules.md](rules.md) from `rules.py`. The table above lists 63 rules in total (3 project + 11 source + 4 drift + 16 artifact + 12 manifest + 4 security + 7 Google Play policy + 6 evidence).

### 5.2 Version code progression versus Google Play

`RG-ART-016` compares the packaged `versionCode` against `android.last_published_version_code` (policy) or `--last-published-version-code` (CLI / composite Action input). When no baseline is configured the rule emits `SKIP`; when configured, any artifact with `versionCode <= baseline` fails as a blocker with `observed`/`expected` and the minimum next code (`baseline + 1`). This closes the gap where `RG-ART-003` (valid range) and `RG-DRF-002` (artifact == source) both pass even though the branch still carries the version code already live on Play. ReleaseGate does not call the Play Developer API — the pipeline supplies the live baseline (see [ci-integration.md](ci-integration.md#8-feeding-plays-latest-versioncode)). The `track` value is used in the finding message/details and approval binding.

### 5.3 Edge-to-edge readiness

For native Android sources, `RG-SRC-010` fails on an explicit release-theme opt-out and `RG-SRC-011` fails when a source app targeting SDK 35+ has none of the common WindowInsets/edge-to-edge handling signals. `RG-SRC-011` is skipped for cross-platform kinds (Flutter, React Native, Capacitor, Cordova, Kotlin Multiplatform), for source targetSdk below 35, and when no main sources/resources exist to inspect. Both rules are regular catalog rules: override severity in `[rules]` or use time-boxed waivers if a project handles insets through a pattern the static scan cannot see.

### 5.4 Google Play policy pack

`checks_play.py` + `play_policy.py` implement `RG-PLAY-001..007` against the official pages reviewed 2026-12-20 (technical quality requirements, Product Requirements, Target API Level, Developer Policy Center). Artifact-scoped checks (`001` 64-bit ABIs, `002` DEX size/metrics, `007` Data safety vs detected ad SDKs) run per readable artifact; global checks (`003` Zero-Tap Sign-In from source/evidence, `004` Android vitals thresholds, `005` memory P90 tables, `006` Developer Policy attestations) run once. Upcoming rules (`002`, `003`, `005`) use date-aware severity: warning before their enforcement dates, blocker from the date onward (or immediately with `play_policy.enforce_upcoming=true`), unless an explicit `[rules]` override is configured. Optional `--play-policy` JSON supplies Play-side data (DEX metrics, vitals, memory observations, Data safety declarations, attestations, sign-in overrides). Full details, tables and schema: [play-policy.md](play-policy.md).

## 6. Evidence model

See [policy-reference.md §9](policy-reference.md#9-evidence--test-coverage-mapping-and-approval-evidence) for schemas and validation details.

- **Test evidence** is parsed from JUnit XML; failure/error counts or test cases fail, zero tests fail, parse errors fail.
- **Coverage** aggregates JaCoCo `LINE` counters across reports; requires `LINE` data and compares against `min_coverage_percent`.
- **Mapping** validates explicit `--mapping` paths or auto-discovers build output mappings; counts top-level class mapping lines.
- **Release approval** binds a named approver to `approved_at` freshness, the target `track`, and the SHA-256 digests of **every** readable artifact in the run; `smoke_tests.passed/performed_at/by` and `rollback_plan` are validated separately as `RG-EVD-005`.
- All timestamps are normalised to UTC; naive ISO-8601 timestamps are treated as UTC. A 5-minute future tolerance is allowed for clock skew.

## 7. Reports

- **Console:** decision banner, project/track/policy/artifacts, concept insights, grouped findings (Blocking / Warnings — non-blocking / Advisory / Waived), pass/skip ID lists, summary, reasons. `--verbose` lists passed and skipped details and prints remediation for warnings/advisory. ANSI colors only when stdout is a TTY, `--no-color` is absent and `NO_COLOR` is unset.
- **JSON (schema 1.0):** `tool`, `generated_at`, `decision`, `exit_code`, `reasons`, `track`, `policy.{path,pack_version,effective}`, `project.{path,profile}`, `artifacts[]`, `concept.insights`, `summary`, `findings[]`, `waivers`, `disabled_rules`, `evidence_inputs`, `errors`.
- **Markdown:** decision header, artifact table, concept bullets, summary table, failed/waived sections with remediation/waiver columns, collapsed skipped rules and optional passed rules.
- **SARIF 2.1.0:** results for `FAIL` and `WAIVED` findings only; levels map `blocker→error`, `warning→warning`, `info→note`; rule metadata (`shortDescription`, `fullDescription`, `help`, `defaultConfiguration`, `properties`), locations (artifact path or source-relative path), observed/expected/remediation properties and `suppressions` (kind `external`) for waived findings.

The JSON and SARIF outputs are stable, machine-readable contracts suitable for dashboards, PR bots and code-scanning uploads.

## 8. Adding a rule

1. Add a `RuleDef` entry in `src/releasegate/rules.py` (unique ID, title, category, default severity, applies-to, summary, rationale, remediation, policy keys).
2. Emit it from the appropriate check module with `rec.passed/failed/skipped(...)`, including `observed`, `expected`, `details`, and context-aware remediation where useful. One finding per `(rule_id, artifact)` scope.
3. If the rule needs new data, extend the relevant parser/inspector (keep failures non-fatal where possible and represent unknowns explicitly so rules can `SKIP`).
4. Regenerate docs: `python3 scripts/generate_rules_doc.py`.
5. Add tests for PASS, FAIL and SKIP behaviour (and fixture artifacts if needed via `scripts/build_test_fixtures.py`). The engine tests assert catalog completeness and unique emission.
6. Update `docs/policy-reference.md` if you introduced policy keys.

## 9. Design principles and limitations

**Principles**

- **Fail clearly, never guess:** unresolved static values produce `SKIP` (drift), not false failures or silent passes; unreadable artifacts produce `FAIL`.
- **Artifact is the source of truth for what ships:** manifest, DEX, signing and strings come from the built APK/AAB; source analysis provides context, early feedback and drift detection.
- **Zero mandatory dependencies:** standard-library-only parsers make the gate usable in minimal CI containers and offline/air-gapped runners. Optional SDK/JDK tools strengthen verification when present.
- **Reports never leak secrets:** secret values are redacted before storage in findings/reports.
- **Deterministic and explainable:** every finding carries status, effective severity, observed vs expected, message, details and remediation; every run evaluates the catalog or explicitly disables a rule.

**Limitations**

- Gradle is not executed. Convention plugins, arbitrary Kotlin/Groovy logic, custom DSL extensions or dynamically computed values may be unresolved; drift/source rules then `SKIP` or report project fields as unresolved. Build tooling/AGP-version-specific behaviors are not simulated.
- AXML/proto/DEX parsers implement the standard formats and were validated against real AGP 9.x/Android 16–17 artifacts and `aapt2 dump xmltree`, but exotic/obfuscated or intentionally malformed binaries could hit unhandled structures (reported as inspection errors, not crashes).
- Resource scanning for secrets/URLs/placeholders is heuristic over compiled resource tables (latin-1/UTF-16LE for `resources.arsc`, latin-1 for `resources.pb`); heavily encoded, encrypted or compressed custom assets are not decoded. Text assets larger than 4 MiB are skipped; binary assets are not parsed.
- Tracker and debug-library detection relies on known class-descriptor prefixes; heavy repackaging/proguard renaming of a third-party SDK's classes can defeat prefix matching (consumer rules usually keep public SDK classes).
- Network Security Config **content** is not decoded from compiled resources; the gate checks manifest references (`RG-MAN-009`) and cleartext flags (`RG-MAN-003`). `RG-MAN-003` flags explicit `usesCleartextTraffic=true` even when a config is present — review and waive/downgrade if your NSC is the authoritative policy.
- Cryptographic signature verification requires `apksigner`/`jarsigner`; the structural fallback extracts certificates and schemes but does not verify signatures cryptographically. It is clearly labelled as structural in reports.
- AAB size is checked as a ZIP-size budget proxy; actual Play download size and delivery optimizations are not computed.
- Version-code reuse against Play (`RG-ART-016`) is only evaluated when the live baseline is supplied through `android.last_published_version_code` or `--last-published-version-code`; without it the rule is `SKIP` because the gate never contacts Google Play.
- Edge-to-edge checks are static readiness heuristics: release values XML is parsed for the explicit `windowOptOutEdgeToEdgeEnforcement` opt-out, and main source/layout/theme text is searched for common insets-handling APIs. This is not a rendering/visual test; artifact-only runs, cross-platform frameworks, targetSdk below 35 (for `RG-SRC-011`) and compiled resource themes are not evaluated. Unusual or library-provided handling can require a waiver/override.
- Google Play policy checks are limited to what can be derived from code/artifact (64-bit ABIs, DEX size, source/dependency signals, ad SDK inventory) plus evidence supplied in `play-policy.json` (DEX optimization percentages, Android vitals, memory P90 metrics, Data safety declarations, policy attestations). The gate does not call Play APIs, does not measure runtime memory/crash metrics, and attestations are human assertions rather than proof of compliance.
- ReleaseGate does not interact with Google Play APIs, upload artifacts, schedule staged rollouts, scan dependencies against live CVE databases, decompile code for deep taint analysis, or cover iOS. It is a release **gate**, not a full penetration-testing or app-store publishing platform.
- Python 3.11+ is required (`tomllib`).
