# ReleaseGate

**A context-aware Android release gate for CI/CD pipelines.** ReleaseGate evaluates a release candidate along three axes that are usually checked separately — and often not at all: what the **project says it is** (static Gradle/source concept analysis), what the **artifact actually contains** (pure-Python APK/AAB inspection), and whether the release is **accountable and evidenced** (test, coverage, mapping, approval, waivers). A strict, customisable policy turns the result into one deterministic verdict: **PASS** (exit 0) or **BLOCKED** (exit 1), with a detailed report.

- **63 built-in rules** across project, source, drift, artifact, manifest, signing, security, privacy, size, performance, UI/edge-to-edge, **Google Play policy**, evidence and governance.
- **Zero runtime dependencies:** Python 3.11+ standard library only; no `pip install`, no Gradle execution, no network access, no daemon.
- **Fast:** ~1 second to inspect a real 17.5k-class, 8.8 MiB AAB / 14-DEX debug APK on a laptop; tiny fixture APKs inspect in ~50 ms.
- **CI-native:** console, JSON, Markdown and SARIF 2.1.0 reports; strict exit codes; bundled GitHub composite action and GitLab/Jenkins examples.
- **Customisable everything:** TOML/JSON policy with thresholds, allowlists, denylists, severity overrides, disabled rules, unwaivable rules, time-boxed and digest-scoped waivers, and evidence requirements.
- **Verified against a real GitHub sample:** cloned and built [`its-me-debk007/kotlin-android-mvvm-template`](examples/upstream-sample) into APK/AAB artifacts, plus synthetic insecure APK fixtures built with Android build-tools. See [docs/upstream-sample.md](docs/upstream-sample.md).
- **Google Play policy pack:** 7 `RG-PLAY-*` rules mapped to Play's technical quality requirements, Product Requirements and Developer Policy Center — 64-bit native support, DEX code optimization (effective 2027-02-15), memory usage P90 thresholds (2027-02-15), Zero-Tap Sign-In Restore Credentials (April 2027), Android vitals bad-behavior thresholds, Developer Policy attestations and Data safety consistency. See [docs/play-policy.md](docs/play-policy.md).
- **Test-suite:** 139 automated tests (stdlib `unittest`), including end-to-end rule/decision tests across the catalog (asserting all 63 rules are evaluated in full, source-only, artifact-only and no-artifact modes), parser tests, waiver/evidence tests, Play policy threshold tests, report renderer tests and CLI subprocess tests.

---

## Why a *better* release guard?

Most "APK checkers" stop at scanning a binary and printing a pile of findings. ReleaseGate adds context and accountability:

| Typical APK scan / checklist | ReleaseGate |
| --- | --- |
| Only sees the built file | **Understands the project:** parses Kotlin/Groovy Gradle DSL, version catalogs, modules, flavors, build types, signing configs, dependencies, source manifests and test/baseline/CI structure — statically, without running Gradle |
| Binary vs source are unrelated | **Source ↔ artifact drift rules:** packaged applicationId, versionCode, versionName and SDK levels must match the statically resolved source declarations (dynamic/unresolved expressions are reported as `SKIP`, never guessed) |
| Same checks for every app | **Concept-aware analysis:** Flutter debug/JIT `kernel_blob.bin` detection, 16 KB native alignment checked only when native libraries exist, Compose/Flutter baseline-profile insights, ad/analytics SDK consent hints, dynamic dependencies checked only on shipped configurations, framework and ABI inventory |
| One generic severity | **Policy-as-code:** 63 rules with per-rule severity overrides (`blocker`/`warning`/`info`/`off`), allow/deny lists, size budgets, track-specific behaviour, fail-on-warnings |
| Findings with a message | **Explainable findings:** `observed` vs `expected`, details, remediation, artifact SHA-256 binding, status (`PASS`/`FAIL`/`SKIP`/`WAIVED`), blocking flag |
| Someone promises tests passed | **Evidence gates:** parses JUnit XML, JaCoCo XML, R8 mapping and a release-approval JSON bound to the exact artifact SHA-256 digest, track, freshness, smoke test and rollback plan |
| Waivers are comments or ignored | **Auditable waivers:** valid, time-boxed, optional digest-scoped, blocked from overriding unwaivable rules; malformed/expired waivers themselves fail `RG-EVD-006` |
| No shared report contract | **Console + JSON schema 1.0 + Markdown + SARIF 2.1.0** (with `suppressions` for waived findings) and exit codes 0/1/2 |

---

## Quick start

```bash
# 1. Get ReleaseGate (launcher works directly from the checkout; Python 3.11+ only)
./releasegate --version

# 2. (Optional) create a fully commented policy in your Android project
./releasegate init --project /path/to/android-app

# 3. Inspect project concept + artifact details without passing/blocking
./releasegate inspect --project /path/to/android-app \
  --artifact app/build/outputs/bundle/release/app-release.aab

# 4. Run the gate
./releasegate check --project /path/to/android-app \
  --artifact app/build/outputs/bundle/release/app-release.aab
echo $?   # 0 = PASS, 1 = BLOCKED, 2 = usage/policy/tool error
```

Install a `releasegate` command globally if you prefer: `pipx install .` or `pip install .` (the console entry point is defined in `pyproject.toml`).

To try the complete demo immediately (uses the checked-in real upstream artifacts and fixtures, asserts every exit code, writes reports to `examples/reports/`):

```bash
./scripts/demo.sh
```

### Example: PASS with warnings and concept insights

Abridged console report from `examples/reports/05-strict-with-evidence.pass.txt`:

```text
ReleaseGate 1.0.0  ·  PASS  (exit 0)
──────────────────────────────────────────────────────────────────────────────
  Project   .../examples/upstream-sample (Kotlin Android Tempate)
  Track     production   ·   Policy pack 2026.12   ·   Policy file .../examples/releasegate-strict.toml
  Artifact  .../examples/artifacts/upstream-release-signed.aab  (aab, 8.83 MiB, sha256 fc4c86dff41a…)

Project concept
  • Project concept: Native Android · Kotlin (minSdk 24, targetSdk 36, compileSdk 37) · 1 app module, 0 library/feature modules.
  • Detected stack: Jetpack Compose, Hilt, KSP, Retrofit, Kotlinx Serialization, Coil, Navigation, Material 3….
  • Toolchain: AGP 9.5.1, Kotlin 2.4.21, Gradle wrapper 9.9.0; CI detected in .github/workflows/build_apk.yml.
  • Release build type in :app: R8/minification disabled, debuggable=false, shrinkResources=false. Unminified release bytecode is easy to inspect and larger than necessary.
  • Edge-to-edge concept: no edge-to-edge/window-insets handling signals were found in main sources or resource XML; a targetSdk 35+ app will draw content under system bars unless handled elsewhere.
  • No app-specific baseline profile was found in source; Compose/Flutter startup paths rely only on library profiles.
  • Test concept: 1 unit test file(s), 1 instrumented test file(s) (JUnit 4, Espresso, Compose UI Test).
  • Artifact concept — upstream-release-signed.aab: AAB native-android (Jetpack Compose) · 8.8 MiB · 4 native lib(s) across arm64-v8a, armeabi-v7a, x86, x86_64.
  • Native library concept: all packaged .so files are 16 KB page-size aligned (minimum LOAD p_align 16384).
  • Performance concept: a baseline profile is packaged in the artifact.

Findings

  Warnings — non-blocking (2)
  ! RG-SEC-003  No placeholder or development hosts in artifact  [warning]
      1 placeholder/development match(es) for patterns [localhost] in 1 source(s): base/dex/classes2.dex
  ! RG-SRC-001  Release build type enables R8 minification  [warning]
      Release build type has minification disabled (isMinifyEnabled/minifyEnabled = false) in :app

  Advisory (1)
  i RG-SRC-006  Baseline profile is configured  [info]
      No app-specific baseline-profile file, plugin or module was found in source (Jetpack Compose app: startup journeys benefit most)

  Waived (1)
  ≈ RG-SRC-011  Edge-to-edge and window-insets handling detected for modern targetSdk  [blocker]
      No edge-to-edge/window-insets handling signals found in main sources/resources for source targetSdk 36: scanned 17 Kotlin/Java file(s), 0 layout XML and 3 values XML; Android 15+ draws the app under system bars, so content may overlap status/navigation bars
      WAIVED by release-captain@example.com until 2027-06-30: Demo waiver: upstream sample predates edge-to-edge/WindowInsets migration; tracked upstream

  Passed: RG-PRJ-001, …, RG-PLAY-006, RG-EVD-006  (49)
  Skipped: RG-SRC-007, RG-ART-007, RG-ART-010, RG-ART-016, RG-PLAY-003, RG-MAN-007, RG-MAN-008, RG-MAN-009, RG-SEC-004, RG-ART-009  (10)

──────────────────────────────────────────────────────────────────────────────
  Summary  49 passed · 3 failed · 10 skipped · 1 waived  |  63 rules evaluated (0 disabled)
  Failed by severity  blockers: 0 · warnings: 2 · advisory: 1  |  fail_on_warnings: false
  Decision: PASS — No blocking findings; 2 warning-severity finding(s) are non-blocking (fail_on_warnings is false); 1 advisory finding(s)
```

When blocked, the report lists each blocking rule with message and remediation, then warnings, advisory and waived findings. Example: the unsigned release AAB is blocked by `RG-ART-004`; the debug APK is blocked by `RG-ART-005` (debug certificate), `RG-ART-006` (signer not in allowlist), `RG-ART-008` (APK supplied when Play AAB is required) and `RG-MAN-001` (debuggable manifest).

---

## Commands

| Command | Purpose |
| --- | --- |
| `releasegate check [options]` | Run the full gate and print/write a report. Options: `--project`, `--policy`, `--no-policy`, `--artifact` (repeatable, globs), `--source-only`, `--test-report` (repeatable/glob), `--coverage-xml` (repeatable/glob), `--mapping`, `--release-evidence`, `--play-policy`, `--track`, `--fail-on-warnings`, `--last-published-version-code N`, `--format console\|json\|markdown\|sarif`, `--output PATH`, `--verbose`, `--no-color`. |
| `releasegate inspect [--project P] [--artifact A ...] [--format console\|json] [--output PATH]` | Show the project concept profile, concept insights and detailed artifact inspection (manifest, signing, DEX, native lib libs, trackers, string scan hits) **without** gating. |
| `releasegate rules [RULE_ID] [--policy P] [--category C] [--format table\|markdown\|json]` | List the catalog with effective severities or explain one rule in detail. |
| `releasegate init [--project P] [--force]` | Write a fully commented `releasegate.toml` template with all defaults. |
| `releasegate --version` / `releasegate --help` | Version and help. |

### Exit codes and reports

| Exit | Decision | Meaning |
| --- | --- | --- |
| 0 | `PASS` | No blocking findings. Warnings/advisory may still be present. |
| 1 | `BLOCKED` | At least one blocking finding (blocker-severity failure; warnings too when `fail_on_warnings`/`--fail-on-warnings` is enabled). |
| 2 | — | Policy/usage/configuration/tool error (unknown policy key, invalid regex, missing explicit policy file, `--source-only` with `--artifact`, etc.). |

`--output PATH` writes the report (console text, JSON, Markdown or SARIF) to a file and prints a one-line decision summary to stderr. Without `--output`, the report goes to stdout.

- **JSON** schema 1.0: tool info, timestamp, decision/exit/reasons, effective policy, project profile, artifact summaries, concept insights, summary counts, full findings (status, severity, blocking, observed/expected, details, remediation, artifact SHA-256, waiver), waivers, disabled rules, evidence inputs.
- **Markdown:** decision header, artifact table, concept bullets, summary table, Blocking/Warnings/Advisory/Waived tables, collapsed skipped and optional passed rules — suitable for PR comments and release tickets.
- **SARIF 2.1.0:** results for failed and waived findings with levels (`error`/`warning`/`note`), rule metadata and help text, locations and `suppressions` for waived findings — ready for GitHub code scanning upload.
- **Console:** colour when attached to a TTY (respects `NO_COLOR`/`--no-color`), plain otherwise.

---

## What gets checked: 63 rules

| Family | Rules | Focus |
| --- | --- | --- |
| `RG-PRJ-*` (3) | 001–003 | Android Gradle project detected, wrapper pinned (`gradle-<version>-bin/all.zip` + files), app modules declare namespace/applicationId/minSdk/targetSdk/versionCode/versionName. |
| `RG-SRC-*` (11) | 001–011 | Release build type enables R8 minify, not debuggable, no debug signingConfig, pinned dependencies (no `+`, `latest.*`, ranges, SNAPSHOT), test sources present, baseline profile configured, `security.blocked_dependencies` not declared, unsafe flags absent from release source manifests, `compileSdk >= targetSdk`, release themes do not opt out of edge-to-edge (`windowOptOutEdgeToEdgeEnforcement`, `RG-SRC-010`), edge-to-edge/WindowInsets handling signals present for native targetSdk 35+ apps (`RG-SRC-011`). |
| `RG-DRF-*` (4) | 001–004 | Artifact applicationId, versionCode, versionName and SDK levels match statically resolved defaultConfig/flavor candidates (`SKIP` when dynamic). |
| `RG-ART-*` (16) | 001–016 | Artifact exists/readable/supported, valid & allowed applicationId, version fields in bounds, versionCode newer than the last published Play baseline when configured (`RG-ART-016`), signature verified (`apksigner`/`jarsigner` or structural fallback), not debug-signed, signer in allowlist, APK v2+ scheme for targetSdk 30+, AAB required for Play production, multiple artifacts describe the same release, Flutter debug `kernel_blob.bin` absent, size budget, native libraries 16 KB aligned, baseline profile packaged, no debug/test libraries (JUnit/AndroidX Test/MockK/LeakCanary/Chucker…), no keystores/private keys/local config files. |
| `RG-MAN-*` (12) | 001–012 | Not debuggable, not testOnly, cleartext disabled (explicit or targetSdk < 28 implicit), backup posture (`allowBackup` + `dataExtractionRules`/`fullBackupContent`, policy `allow`/`warn`/`block`), exported components protected or launcher-only, restricted permissions reviewed, `permissions.deny`, `permissions.allow_only`, network security config when required, no cleartext `http` deep links, packaged targetSdk meets policy minimum (API 36 default pack), minSdk floor. |
| `RG-SEC-*` (4) | 001–004 | No hardcoded secrets (redacted in reports; built-in high-confidence patterns + custom regexes), no non-allowlisted `http://` endpoints, no placeholder/dev hosts, no blocked ad/analytics SDKs. |
| `RG-PLAY-*` (7) | 001–007 | **Google Play policy pack:** 64-bit native ABI coverage, DEX code optimization thresholds (apps >10 MB / games >50 MB, ≥25% applicable metrics), Zero-Tap Sign-In Restore Credentials for sign-in apps, Android vitals bad-behavior thresholds (crash 1.09% / ANR 0.47% / wake locks 5%), memory usage Anonymous RSS+Swap & bitmap P90 thresholds by app/game/state/RAM tier, Developer Policy attestations per area, Data safety / privacy URL / ads / account-deletion consistency. See [docs/play-policy.md](docs/play-policy.md). |
| `RG-EVD-*` (6) | 001–006 | JUnit test report required/validated, JaCoCo line coverage threshold, R8 mapping archived, release approval bound to artifact SHA-256/track/freshness, smoke-test + rollback evidence, waiver validity/expiry/unwaivable rules. |

Complete per-rule documentation (summary, why it matters, remediation, policy keys, default severity) is generated in **[docs/rules.md](docs/rules.md)**; explain any rule interactively with `./releasegate rules RG-MAN-011`.

### Concept-aware examples from the rule set

- **Real upstream sample:** release APK/AAB carries a merged baseline profile from dependencies (`RG-ART-013` passes) while source has no app-specific profile (`RG-SRC-006` advisory), and the report explains the distinction. The 4 ABI native libraries are checked for ELF `PT_LOAD p_align >= 0x4000` **and** ZIP offset alignment; if an app has no native libs, `RG-ART-012` passes with "not applicable".
- **Insecure fixture:** the report connects the dots — 5 secrets redacted across manifest/DEX/assets, `localhost`/`10.0.2.2`/`example.org`/`YOUR_API_KEY` placeholders, 2 cleartext URLs (local URLs excluded from `RG-SEC-002` and handled by `RG-SEC-003`), 2 unprotected exported components while the launcher activity and permission-protected receiver are accepted, 4 KB-aligned native libraries, Chromium-style debug library classes (JUnit), and `assets/local.properties` caught as a prohibited file. With `blocked_trackers = ["applovin"]`, `RG-SEC-004` blocks the packaged AppLovin SDK.
- **Bad source project paired with mismatched artifact:** source findings (debuggable release, debug signing, minify off, snapshot wrapper, compileSdk 33 < targetSdk 36, dynamic deps excluding `debugImplementation`, blocked dependency, unsafe main manifest flags with debug overlay correctly ignored, missing tests/profile) plus drift findings (`versionCode` 1 vs 7, versionName, targetSdk 28 vs 36) and the artifact's own 20+ issues.

### Two common real-world release scenarios

**1. Play already has versionCode 408 and the branch/artifact still has 408.** ReleaseGate has no Play API credentials and does not query Google Play by itself, so you must give it the published baseline. `RG-ART-003` only checks the valid range and `RG-DRF-002` only checks artifact ↔ source equality — both pass when everything says 408. Supply the live baseline from your Play API/rollout step in one of two ways:

```bash
# CLI override (or set [android] last_published_version_code = 408 in releasegate.toml)
./releasegate check --project . --artifact app-release.aab \
  --last-published-version-code 408
```

`RG-ART-016` (blocker) then fails because `408 <= 408`: *"Packaged versionCode 408 is not greater than the last published versionCode 408 for track 'production'; bump versionCode to at least 409"*. Version 409 passes. Without a configured/provided baseline the rule is reported as `SKIP` and cannot catch reuse — the gate never guesses Play state. The composite GitHub Action exposes the same value as `last-published-version-code`.

**2. A targetSdk 36 build that does not support edge-to-edge.** Two source rules cover this for native Android projects:

- `RG-SRC-010` (blocker) fails when release `res/values*` themes contain `<item name="android:windowOptOutEdgeToEdgeEnforcement">true</item>` (debug overlays are ignored). Style name and file are reported.
- `RG-SRC-011` (blocker) fails when a native app targeting SDK 35+ has **no** edge-to-edge/WindowInsets handling signal in main Kotlin/Java sources, layouts or release themes (`enableEdgeToEdge`, `WindowInsetsCompat`/`WindowInsets`, `setOnApplyWindowInsetsListener`, `setDecorFitsSystemWindows`, `systemBarsPadding`, `safeDrawingPadding`, `imePadding`, `Scaffold`, `fitsSystemWindows`, …). Cross-platform projects (Flutter/React Native/Capacitor/Cordova/KMP) are skipped because the framework/plugins own inset handling; source targetSdk below 35 and artifact-only runs skip with the reason shown.

The real upstream sample targets SDK 36 with an old `android:Theme.Material.Light.NoActionBar` theme and no inset handling anywhere in its 17 main Kotlin files, so the default policy now **BLOCKS** it with `RG-SRC-011`; the checked-in demo policies apply a time-boxed waiver to demonstrate the PASS path. `tests/fixtures/good-project` (which calls `enableEdgeToEdge()` + `WindowInsetsCompat` listener) passes the rule cleanly. This is a static signal check, not a rendering test — see Limitations.

### 3. Google Play policy & technical quality requirements

ReleaseGate includes a dedicated **Google Play policy pack** (`RG-PLAY-001..007`) mapped to the pages you shared: [Play Console technical quality requirements](https://support.google.com/googleplay/android-developer/answer/17492799?hl=en), [Product Requirements](https://support.google.com/googleplay/android-developer/answer/18852573?hl=en), the [Target API Level policy](https://support.google.com/googleplay/android-developer/answer/11917020?hl=en) and the [Developer Policy Center](https://play.google/developer-content-policy/):

| Policy area | Rule(s) | How it is checked |
| --- | --- | --- |
| 64-bit native support | `RG-PLAY-001` | Artifact ABIs: every 32-bit ABI (`armeabi-v7a`, `x86`) needs its 64-bit counterpart (`arm64-v8a`, `x86_64`); no native code = pass |
| DEX code optimization (effective 2027-02-15) | `RG-PLAY-002` | Uncompressed DEX size > 10 MB (apps) / 50 MB (games) requires ≥ 25% obfuscation, optimization and shrinking metrics from `play-policy.json dex_optimization`; missing metrics fail; warning before the effective date, blocker from it (or immediately with `play_policy.enforce_upcoming = true`) |
| Zero-Tap Sign-In restoration (April 2027) | `RG-PLAY-003` | Detects auth SDKs/source signals or `has_user_sign_in`; requires Restore Credentials API usage, `restore_credentials_integrated`, or a valid regulatory / pre-2026-09-30 Block Store exemption; games skip |
| Core vitals bad-behavior thresholds | `RG-PLAY-004` | Validates `play-policy.json vitals` against crash ≤ 1.09%, ANR ≤ 0.47%, partial wake locks ≤ 5% (configurable); `require_vitals` makes evidence mandatory |
| Memory usage optimization (effective 2027-02-15) | `RG-PLAY-005` | Evaluates `play-policy.json memory_usage` P90 observations against the official app/game, app-state and RAM-tier tables (Anonymous RSS+Swap) plus bitmap limits (200/200/400 MB); unknown/missing evidence fails when required |
| Developer Policy attestations | `RG-PLAY-006` | Requires fresh, owned, compliant attestations for 13 policy areas (restricted content, impersonation, IP, user data, permissions, device/network abuse, deceptive behavior, SDK requirements, payments, ads, store listing, spam/functionality, malware/MUwS) plus `families` for children/mixed audiences |
| Data safety & declarations | `RG-PLAY-007` | Validates `data_safety.completed`, HTTPS privacy policy URL, `contains_ads` consistency with ad SDKs detected in the artifact/source, and in-app + web account-deletion declarations for sign-in apps |
| Existing policy coverage | `RG-MAN-011`, `RG-ART-012`, `RG-ART-016`, `RG-MAN-006..008`, `RG-SEC-004`, `RG-ART-*` | Target API level, 16 KB page size, versionCode progression vs Play, sensitive permissions, ads/SDK blocklists, app bundle/signing/size requirements |

`play-policy.json` (via `--play-policy PATH`, also an Action input) carries Play Console declarations, attestations, DEX metrics, Android vitals and memory P90 observations. Rules that need Play-side data `SKIP` when the evidence is absent and optional, and fail when it is required (`[play_policy] require_* = true`) or supplied but malformed. The strict demo policy enables all requirement flags and passes with [`examples/evidence/play-policy.json`](examples/evidence/play-policy.json). Full schema, threshold tables, dates and limitations: **[docs/play-policy.md](docs/play-policy.md)**.

---

## Customisable policy

`releasegate.toml` (or JSON) is validated strictly; unknown keys or bad types exit 2 so a typo cannot silently weaken the gate. `releasegate init` writes the complete commented template. See **[docs/policy-reference.md](docs/policy-reference.md)** for every key.

```toml
schema = 1
policy_pack_version = "2026.12"

[gate]
track = "production"          # internal | alpha | beta | production
fail_on_warnings = false
require_artifact = true
require_project = false       # true = fail when no Gradle project is present
play_aab_only = true          # require .aab for Play production
# unwaivable_rules defaults to hard correctness/security rules

[android]
min_target_sdk = 36
min_supported_sdk = 23
allowed_application_ids = ["com.example.app"]
allowed_signing_digests = ["<sha256 of upload certificate, colons optional>"]
require_16kb_alignment = true
# last_published_version_code = 408  # optional Play baseline; RG-ART-016 requires artifact versionCode > it

[manifest]
backup_policy = "warn"        # allow | warn | block
require_network_security_config = false

[permissions]
deny = ["android.permission.QUERY_ALL_PACKAGES"]
allow_only = []               # when non-empty, every packaged permission must be listed
review_allow = []             # approved restricted permissions

[security]
# placeholder_patterns / http_url_allowlist replace the built-in lists when set
extra_secret_patterns = ["myco_[a-z0-9]{24}"]
blocked_dependencies = ["com.adjust.sdk:adjust-android", "com.example:*"]

[privacy]
blocked_trackers = ["admob", "applovin"]

[size]
max_apk_mb = 100
max_aab_mb = 200

[evidence]
require_test_report = true
require_coverage = true
min_coverage_percent = 80.0
require_mapping = true
require_release_approval = true
approval_max_age_hours = 72

[play_policy]
enforce_upcoming = false        # true = block upcoming requirements before their dates
app_type = "app"                # app | game (evidence app_type overrides)
require_policy_attestations = true   # RG-PLAY-006 needs play-policy.json attestations
require_data_safety = true           # RG-PLAY-007 needs data_safety declarations
require_vitals = true                # RG-PLAY-004 needs Android vitals metrics
require_memory_metrics = true        # RG-PLAY-005 needs memory P90 observations
max_user_perceived_crash_rate = 1.09
max_user_perceived_anr_rate = 0.47
max_excessive_partial_wake_lock_rate = 5.0
dex_threshold_mb_app = 10.0
dex_threshold_mb_game = 50.0
dex_min_metric_percent = 25.0
# required_attestation_areas = [...13 Developer Policy Center areas...]

[rules]
"RG-SRC-001" = "blocker"      # raise disabled R8 minification to a blocker
"RG-SRC-004" = "off"          # disable a rule entirely
```

Policy selection: `--policy PATH` → that file; `--no-policy` → built-in defaults; otherwise auto-discovers `releasegate.toml`/`releasegate.json` in `--project`, falling back to built-in defaults. CLI `--track`, `--fail-on-warnings` and `--last-published-version-code` override the policy.

### Waivers

```toml
[[waivers]]
rule = "RG-SRC-001"
reason = "R8 rollout tracked in APP-123; reflection rules being validated"
owner = "release-captain@example.com"
expires = "2027-03-31"
artifact_sha256 = ""          # optional: restrict waiver to one artifact digest
```

A valid waiver turns matching `FAIL` findings into non-blocking `WAIVED` findings with owner/reason/expiry recorded (and SARIF `suppressions`). Waivers must have rule/reason/owner/expiry, an ISO date not before today (UTC), a known rule, a valid digest when set, and cannot target `gate.unwaivable_rules`. Any invalid, expired or unwaivable waiver fails `RG-EVD-006` (blocker, itself unwaivable by default) and does not suppress findings.

---

## Evidence binding (production-grade gates)

Pass real evidence from CI; required flags decide whether absence blocks.

| Flag | Rule(s) | What is validated |
| --- | --- | --- |
| `--test-report 'app/build/test-results/**/*.xml'` | `RG-EVD-001` | JUnit XML (single `<testsuite>` or `<testsuites>`); fails on missing/unparseable files, zero tests, failure/error counts; lists failed test cases. |
| `--coverage-xml path/to/jacoco.xml` | `RG-EVD-002` | JaCoCo XML counters aggregated across reports; LINE coverage must meet `min_coverage_percent`; missing LINE data fails. |
| `--mapping path/to/mapping.txt` | `RG-EVD-003` | Non-empty R8/ProGuard mapping with top-level class mappings; auto-discovers `app/build/outputs/mapping/release/mapping.txt` from bundle/APK artifact paths when omitted. |
| `--release-evidence release-evidence.json` | `RG-EVD-004`, `RG-EVD-005` | JSON `schema: 1`, named `approver`, fresh `approved_at` (UTC ISO-8601, ≤ `approval_max_age_hours`, not future), `track` equals gate track, `artifact_sha256` covers **every** readable artifact digest; `smoke_tests { passed: true, performed_at, by }` fresh and valid; non-empty `rollback_plan`. |
| `--play-policy play-policy.json` | `RG-PLAY-002`…`007` | Google Play policy evidence: `dex_optimization`, `vitals`, `memory_usage`, `data_safety`, `attestations`, `app_type`, `has_user_sign_in`, `restore_credentials_integrated` / exemption. See [docs/play-policy.md](docs/play-policy.md). |

Strict policy demo (`examples/releasegate-strict.toml`): without evidence the signed AAB is blocked by the four release-evidence rules (`RG-EVD-001`…`004`) and five Play policy evidence requirements (`RG-PLAY-002`, `004`, `005`, `006`, `007`); with `examples/evidence/{junit.xml,jacoco.xml,mapping.txt,play-policy.json}` and an approval JSON generated for the exact artifact digest, the gate passes (49 passed / 3 warning+advisory / 1 waived demo edge-to-edge risk acceptance). The demo also passes `examples/evidence/play-policy.json` to satisfy all Play policy checks. Ready-to-fill template: `examples/evidence/release-evidence.template.json`.

---

## Verified against real artifacts and fixtures

### Upstream GitHub sample

The real-world verification uses [`its-me-debk007/kotlin-android-mvvm-template`](https://github.com/its-me-debk007/kotlin-android-mvvm-template) at commit `08d1c3159061a708125a567abfae91bb11e91b7b` (MIT). It was cloned to `examples/upstream-sample/`, patched locally for one line (`compileSdk = 36` → `37`, required by AndroidX AAR metadata in the build environment), built with its own Gradle wrapper (`:app:assembleDebug :app:assembleRelease :app:bundleRelease`, `BUILD SUCCESSFUL`), and the release artifacts were signed with a throwaway demo key (`jarsigner` for AAB, `apksigner` for APK). Full provenance and commands: **[docs/upstream-sample.md](docs/upstream-sample.md)**.

Artifacts in `examples/artifacts/`: `upstream-debug.apk`, `upstream-release-unsigned.apk`, `upstream-release-unsigned.aab`, `upstream-release-signed.apk`, `upstream-release-signed.aab`.

**Real gap found in the upstream sample:** it targets SDK 36 but has no edge-to-edge/WindowInsets handling signals and uses a legacy platform theme, so the **default policy blocks the signed AAB with `RG-SRC-011`**. The checked-in `examples/releasegate.toml` and `examples/releasegate-strict.toml` carry a clearly labelled, time-boxed demo waiver for `RG-SRC-011` to show the waived-PASS path; remove the `[[waivers]]` block to see the block. A clean PASS fixture (`tests/fixtures/good-project`) pairs the same signed AAB with source that declares `enableEdgeToEdge()`/`WindowInsetsCompat`, tests, baseline profile and pinned release tooling.

### Latest demo matrix (`./scripts/demo.sh`, JDK 21 + Android SDK available)

| Scenario | Decision | Pass | Fail | Skip | Waived | Blocking |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 01 unsigned release AAB (demo policy) | BLOCKED (exit 1) | 36 | 5 | 21 | 1 | 1 (`RG-ART-004`) |
| 02 debug APK (demo policy) | BLOCKED (exit 1) | 34 | 10 | 18 | 1 | 4 (`RG-ART-005`, `RG-ART-006`, `RG-ART-008`, `RG-MAN-001`) |
| 03 signed release AAB (demo policy) | PASS (exit 0) | 39 | 4 | 19 | 1 | 0 |
| 04 strict policy, all evidence missing | BLOCKED (exit 1) | 39 | 12 | 11 | 1 | 9 (4 evidence + 5 Play policy) |
| 05 strict policy + full evidence (`--release-evidence`, `--play-policy`) | PASS (exit 0) | 49 | 3 | 10 | 1 | 0 |
| 06 insecure fixture + bad project (defaults) | BLOCKED (exit 1) | 12 | 28 | 23 | 0 | 10 |

Reports are checked in under `examples/reports/` (console text, JSON, Markdown, SARIF, inspect JSON, approval JSON used). The insecure fixture matrix additionally covers every artifact/source rule family; see [docs/upstream-sample.md](docs/upstream-sample.md#4-demo-results).

> Signature verification in the demo uses JDK/sdk tools when available. On runners without a JVM/SDK, ReleaseGate reports "structural inspection" for `RG-ART-004` (signer schemes and certificates are still extracted from the APK Signing Block / META-INF PKCS#7) and debug-cert/allowlist/scheme rules still evaluate. Install JDK 21/build-tools and set `JAVA_HOME`/`ANDROID_HOME` for cryptographic verification.

### Test-suite

```bash
python3 -m unittest discover -s tests -v
# Ran 139 tests ... OK
```

Coverage highlights:

- **Parsers:** binary AXML vs `aapt2 dump xmltree`-verified expectations, AAB proto XML, DEX pools/class descriptors/MUTF-8, ELF `p_align`, DER X.509 / PKCS#7 / APK Signing Block / v1 entries, source manifest parsing.
- **Project model:** Kotlin DSL, Groovy DSL, `create()`/`getByName()` blocks, version catalogs/libraries/bundles/plugins, flavor candidates, namespace→applicationId defaulting, variable/literal resolution and `UNRESOLVED` handling, unpinned wrapper.
- **Rule engine:** all 63 catalog rules are asserted to be evaluated in full/source-only/artifact-only/no-artifact modes; PASS/FAIL/SKIP matrices for the real upstream and synthetic fixtures; policy thresholds/allowlists/overrides/`off`; `fail_on_warnings`; multi-artifact consistency; unreadable/missing artifacts; drift.
- **Google Play policy pack (`tests/test_play_policy.py`):** official threshold tables (apps vs games memory tiers/bitmap, dates), 64-bit ABI combinations, DEX threshold + metrics pass/fail/upcoming-date/override/app_type, Zero-Tap Sign-In source detection/restore/Block Store/regulatory exemption/game skip, vitals thresholds & invalid values, memory P90 validation across states/tiers, all 13 attestation areas + conditional families + freshness, Data safety/privacy/ads/account-deletion consistency, malformed evidence, CLI `--play-policy` and report overview.
- **Scenario regressions:** stale/reused `versionCode` vs last published baseline (equal baseline, 408 vs minimum 409, pass when newer, CLI/policy override), edge-to-edge theme opt-out (main manifest blocks, debug overlay ignored), missing insets handling signals blocking, signals resolving the rule, targetSdk < 35 skip, Flutter/cross-platform skip, checked-in demo policy waiver on the real upstream artifact.
- **Evidence/waivers:** JUnit pass/fail/malformed/empty, JaCoCo thresholds, mapping explicit/auto-discovery/invalid, approvals valid/stale/future/wrong-track/wrong-digest/bad-smoke/bad-rollback, valid/expired/unwaivable/malformed/digest-scoped waivers, configurable unwaivable list.
- **Reports/CLI:** console/JSON/Markdown/SARIF contracts incl. waiver suppressions, `init`/`rules`/`inspect`/`check`, exit codes 0/1/2, auto-discovered policy override, output files, `--source-only` conflicts.

Maintainer helpers: `scripts/build_test_fixtures.py` regenerates the tiny insecure APK fixtures with Android build-tools + JDK; `scripts/generate_rules_doc.py` regenerates `docs/rules.md`; `scripts/demo.sh` runs the full end-to-end demo.

---

## CI/CD integration

See **[docs/ci-integration.md](docs/ci-integration.md)** for runner requirements, environment variables, evidence recipes and troubleshooting. Examples:

- [`action.yml`](action.yml) — composite GitHub Action (`project`, `artifact`, `policy`, `track`, `test-report`, `coverage-xml`, `mapping`, `release-evidence`, `format`, `output`, `args`; outputs `decision`, `exit-code`).
- [`examples/ci/github-actions.yml`](examples/ci/github-actions.yml) — full workflow: build/sign, approval evidence, composite action, Markdown + SARIF reports, artifact upload, code-scanning upload.
- [`examples/ci/gitlab-ci.yml`](examples/ci/gitlab-ci.yml) — build job + lightweight `python:3.12-slim` gate job with JSON/Markdown artifacts.
- [`examples/ci/Jenkinsfile`](examples/ci/Jenkinsfile) — declarative pipeline capturing exit code, archiving reports, distinguishing BLOCKED from tool errors.

Minimal generic shell step:

```bash
python3 /opt/releasegate/releasegate check \
  --project . --policy releasegate.toml \
  --artifact app/build/outputs/bundle/release/app-release.aab \
  --test-report 'app/build/test-results/**/*.xml' \
  --coverage-xml app/build/reports/jacoco/**/*.xml \
  --mapping app/build/outputs/mapping/release/mapping.txt \
  --release-evidence release-evidence.json \
  --track production --format console
```

Typical pipeline: **PR source audit** (`--source-only`, fast) → **release candidate gate** (signed AAB + test/coverage/mapping/approval evidence, blocking) → publish exactly the artifact whose SHA-256 the gate evaluated.

---

## How it works (short version)

1. **Static Gradle model** (`gradle.py`): comment-stripping + brace-aware block tree parser for Kotlin/Groovy DSL; literal/variable resolver (`val`/`var`/`def`/`ext`, `gradle.properties`, simple Elvis); `libs.versions.toml` catalog resolver (libraries, bundles, plugins); module discovery; per-app-module SDK/version/namespace/buildTypes/flavors/signing/release flags; dependency parsing with release-shippability and dynamic versions; wrapper checks. Unresolvable values become `UNRESOLVED` and cause honest `SKIP`s.
2. **Source concept** (`project.py`): framework kind, languages, stack, tests/frameworks, baseline profile, CI, WebView/native code, edge-to-edge opt-out and WindowInsets handling signals (main sources, layouts, release values XML), source manifests and unsafe flags, dependency trackers → concept profile and deterministic insights.
3. **Artifact inspection** (`artifact.py`, `axml.py`, `protoxml.py`, `dex.py`, `signing.py`): pure-Python AXML and protobuf manifest decoders; DEX pools/types/classes; `apksigner`/`jarsigner` when available + DER/X.509/PKCS#7/APK Signing Block structural fallback; tracker and debug-library prefix detection; baseline profile, prohibited files, ELF/ZIP 16 KB alignment; fast literal-prefilter secret/URL/placeholder scanning with redaction.
4. **Rules** (`rules.py`, `checks_source.py`, `checks_artifact.py`, `checks_evidence.py`, `checks_play.py` + `play_policy.py`): 63 rules emitting one rich finding per scope, including the Google Play policy pack (`RG-PLAY-*`); policy severity overrides and disabled rules; duplicate-emission guard; catalog completeness tested.
5. **Waivers & decision** (`waivers.py`, `engine.py`): validate/apply waivers first, emit `RG-EVD-006`, compute blocking (`blocker`, or `warning` with fail-on-warnings), decision/exit code, reasons and summary.
6. **Reports** (`report.py`): console/JSON/Markdown/SARIF.

Deeper details (data flow, every module, adding a rule, design principles and limitations) are in **[docs/architecture.md](docs/architecture.md)**.

### Repository layout

```text
ReleaseGate/
├── releasegate                      # repo-local executable launcher (no install needed)
├── pyproject.toml                   # Python 3.11+ packaging; console script `releasegate`
├── action.yml                       # composite GitHub Action
├── README.md
├── LICENSE                          # Apache-2.0
├── NOTICE                           # Copyright and third-party notices
├── src/releasegate/                 # zero-dependency Python package (CLI, parsers, engine, rules, reports)
├── tests/                           # 139 unittest tests + fixtures (insecure APKs, bad-project, good-project)
├── scripts/                         # demo.sh, build_test_fixtures.py, generate_rules_doc.py
├── docs/                            # rules.md, play-policy.md, policy-reference.md, ci-integration.md, architecture.md, upstream-sample.md
└── examples/
    ├── upstream-sample/             # real GitHub Android project (shallow clone at 08d1c31) built for verification
    ├── artifacts/                   # debug APK, unsigned + signed release APK/AAB built from it
    ├── reports/                     # checked-in demo reports (console/JSON/Markdown/SARIF/inspect)
    ├── evidence/                    # JUnit/JaCoCo/mapping/play-policy demo evidence + approval template
    ├── ci/                          # GitHub Actions, GitLab CI, Jenkinsfile templates
    ├── releasegate.toml             # demo policy pinned to upstream app ID + signing digest
    └── releasegate-strict.toml      # strict evidence-required demo policy
```

---

## Honest limitations

- **No Gradle execution:** arbitrary Kotlin/Groovy logic, convention plugins or dynamically computed values are not evaluated; affected drift/source rules `SKIP` with an explanation. The parser targets standard Android DSL patterns and version catalogs.
- **Not a full security audit:** secret/URL/placeholder scans cover manifest values, DEX strings, text assets (≤4 MiB) and resource tables; binary assets, encrypted/obfuscated resources and deep code/taint analysis are out of scope. Tracker/debug-library detection uses known class prefixes.
- **Signature verification:** cryptographic verification needs `apksigner` (APK) or `jarsigner` (AAB); without a JVM/SDK, the structural fallback extracts certificates/schemes but does not verify signatures cryptographically and says so.
- **Manifest/resource limits:** Network Security Config *content* is not decoded; `RG-MAN-003` flags explicit `usesCleartextTraffic=true` even if an NSC overrides it (review/waive/downgrade when appropriate). AAB size is a ZIP-size budget proxy, not Play download size.
- **Play state is not fetched (versionCode reuse):** `RG-ART-016` blocks a stale/reused versionCode only when the live baseline is supplied via `android.last_published_version_code` or `--last-published-version-code` (or the Action input). Without it the rule `SKIP`s. ReleaseGate does not call the Play Developer API; look up the latest versionCode for the track in your pipeline (or use Play Console/API tooling) and pass it in. `android.min_version_code` remains a static floor for the valid range.
- **Edge-to-edge is a static readiness check:** `RG-SRC-010` inspects release `res/values*` XML for the theme opt-out and `RG-SRC-011` searches native main Kotlin/Java sources, layouts and release themes for common insets-handling signals. It is not a UI/rendering or device test, skips Flutter/React Native/Capacitor/Cordova/KMP, skips artifact-only runs, and skips `RG-SRC-011` when source targetSdk is below 35. Unusual or library-provided inset handling may require a reviewed waiver or a rule override; compiled resource/theme content is not decoded.
- **Google Play policy pack scope:** `RG-PLAY-001` (64-bit) and `RG-PLAY-002` (DEX size gate) are derived from the artifact/source; DEX optimization percentages, Android vitals, memory P90 metrics and Data safety declarations come from Play Console/Developer Reporting data supplied in `play-policy.json` — they are not measured on-device by ReleaseGate. Developer Policy attestations (`RG-PLAY-006`) are accountable human assertions (owner + reviewed_at), not automated proof of content/licensing/business compliance. `RG-PLAY-003` and `RG-PLAY-007` use source/dependency heuristics plus evidence overrides; cross-platform or external-auth apps should declare `has_user_sign_in`/`restore_credentials_*` explicitly. Policy dates/thresholds were reviewed against the linked Google Play pages on 2026-12-20 and live in `src/releasegate/play_policy.py`; Google may update requirements — re-review that module and `play_policy` config when policies change. This gate does not replace legal/compliance review or Play Console declarations.
- **No Play API / rollout automation:** ReleaseGate gates the candidate before upload; it does not upload, promote, schedule staged rollouts, query Android Vitals, or scan live CVE databases.
- **Python 3.11+** is required (standard library `tomllib`).

## License

ReleaseGate is free and open-source software released under the [Apache License, Version 2.0](LICENSE). You are free to use, modify, and distribute it — including for commercial purposes — provided you retain the copyright and license notices and comply with the license terms. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for details.
