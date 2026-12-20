# Policy reference

ReleaseGate is configured with a single policy file written in **TOML** (preferred) or **JSON**. Every key is optional; omitted keys fall back to the built-in defaults shown below. Generate a fully commented template with:

```bash
./releasegate init --project /path/to/android-app
```

Run `./releasegate rules` to list the catalog and `./releasegate rules <RULE_ID>` to explain a rule. The generated rule documentation lives in [rules.md](rules.md).

## 1. How a policy is chosen

| Situation | Policy used |
| --- | --- |
| `--policy PATH` is passed | That file. Missing/invalid file is an error (exit code 2). |
| `--no-policy` is passed | Built-in defaults, ignoring any project policy file. |
| Neither is passed, and `<project>/releasegate.toml` or `<project>/releasegate.json` exists | The auto-discovered project policy. |
| Neither is passed and no policy file exists | Built-in defaults. |

CLI overrides are applied last: `--track` overrides `gate.track`; `--fail-on-warnings` sets `gate.fail_on_warnings = true`; `--source-only` skips all artifact checks.

Validation is strict: unknown keys, wrong types, invalid rule IDs, invalid regexes, invalid SHA-256 digests, unknown tracker keys and out-of-range numbers all fail immediately with exit code 2, so a typo can never silently weaken a gate.

- TOML policy files are parsed with Python's standard `tomllib` (Python 3.11+).
- JSON policy files (`*.json`) accept the same structure.
- `schema = 1` is the only supported schema version.
- `policy_pack_version` is free-form metadata (built-in default `"2026.12"`); keep it in the policy to record which rule/Play policy pack the thresholds were reviewed against.

## 2. `[gate]` — gate behaviour

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `track` | `"internal" \| "alpha" \| "beta" \| "production"` | `"production"` | Target distribution track. Used by release approval binding (`RG-EVD-004`) and Play AAB enforcement (`RG-ART-008`). |
| `fail_on_warnings` | bool | `false` | Treat `warning`-severity failures as blocking (`info` failures stay advisory). |
| `require_artifact` | bool | `true` | A readable APK/AAB must be supplied (`RG-ART-001`). Set `false` only for intentional source-only runs with `check`. |
| `require_project` | bool | `false` | Fail `RG-PRJ-001` when no supported Gradle Android project is found. Default allows artifact-only CI jobs (e.g. a container with only the AAB). |
| `play_aab_only` | bool | `false` | When `true` and `track = "production"`, an `.aab` artifact is required (`RG-ART-008`). |
| `unwaivable_rules` | array of rule IDs | `RG-ART-001`, `RG-ART-004`, `RG-ART-005`, `RG-ART-015`, `RG-MAN-001`, `RG-MAN-002`, `RG-MAN-003`, `RG-MAN-011`, `RG-SEC-001`, `RG-SRC-002`, `RG-SRC-003`, `RG-SRC-008`, `RG-DRF-001`, `RG-DRF-002`, `RG-EVD-006` | Rules a waiver may never suppress. Set to `[]` to allow waiving anything. |

## 3. `[android]` — Android and Play thresholds

| Key | Type | Default | Used by | Description |
| --- | --- | --- | --- | --- |
| `min_target_sdk` | int 1–100 | `36` | `RG-MAN-011` | Minimum packaged `targetSdkVersion`. Policy pack `2026.12` uses API 36 (Android 16). |
| `min_supported_sdk` | int 1–100 | `23` | `RG-MAN-012` | Advisory floor for packaged `minSdk`. |
| `min_version_code` | int 1–2100000000 | `1` | `RG-ART-003` | Minimum valid `versionCode`. |
| `max_version_code` | int 1–2100000000 | `2100000000` | `RG-ART-003` | Maximum valid `versionCode`. `min_version_code` must be `<= max_version_code`. |
| `allowed_application_ids` | array of valid application IDs | `[]` | `RG-ART-002` | When non-empty, the packaged package name must be in this list. |
| `allowed_signing_digests` | array of SHA-256 hex digests (64 hex chars, colons optional) | `[]` | `RG-ART-006` | When non-empty, every signer certificate SHA-256 digest must be listed. Digests are normalised (lowercase, colons removed). |
| `require_16kb_alignment` | bool | `true` | `RG-ART-012` | Check native libraries for 16 KB page-size support (ELF `PT_LOAD p_align >= 0x4000`, and 16 KB ZIP alignment for uncompressed `.so` entries). |
| `last_published_version_code` | int 0–2100000000 (optional) | unset / `None` | `RG-ART-016` | Latest `versionCode` already published on the target track (e.g. from Google Play). When set, `RG-ART-016` fails unless the packaged `versionCode` is strictly greater; `--last-published-version-code` overrides it. Unset → rule `SKIP`s. |

### 3.1 Version code progression versus Play

`RG-ART-003` checks only the valid `versionCode` range and `RG-DRF-002` checks that the artifact matches the source module. Neither can detect that the branch still carries the version code already live on Google Play. Configure `android.last_published_version_code` (or pass `--last-published-version-code`, which overrides the policy; the composite Action exposes the same input) with the latest published code for the target track. Example: with baseline `408`, an artifact with `versionCode 408` fails `RG-ART-016` (*"not greater than the last published versionCode 408 … bump versionCode to at least 409"*), while `409` passes. When no baseline is configured the rule is reported as `SKIP` — ReleaseGate does not query the Play API itself. The generated `init` template includes a commented `# last_published_version_code = 408` example under `[android]`.

## 4. `[manifest]` — manifest posture

| Key | Type | Default | Used by | Description |
| --- | --- | --- | --- | --- |
| `backup_policy` | `"allow" \| "warn" \| "block"` | `"warn"` | `RG-MAN-004` | How to treat `android:allowBackup="true"` (or absent, since the platform default is true). `allow`: accept. `warn`: fail (warning) only when neither `dataExtractionRules` nor `fullBackupContent` is declared; when rules are declared, pass with a reminder to review them. `block`: always fail as a **forced blocker** when backup is enabled. |
| `require_network_security_config` | bool | `false` | `RG-MAN-009` | When `true`, `<application>` must declare `android:networkSecurityConfig`; when `false`, the rule is skipped. |

## 5. `[permissions]` — permission policy

| Key | Type | Default | Used by | Description |
| --- | --- | --- | --- | --- |
| `deny` | array of permission names or glob patterns (`*`, `?`) | `[]` | `RG-MAN-007` | Any packaged permission matching the list blocks release. Empty list → rule skipped. |
| `allow_only` | array of permission names or glob patterns | `[]` | `RG-MAN-008` | When non-empty, every packaged permission must match the list. Empty list → rule skipped. |
| `review_allow` | array of permission names | `[]` | `RG-MAN-006` | Restricted permissions explicitly approved by product/privacy owners; listed ones are removed from the warning. |

Built-in restricted/special-access permissions (warning `RG-MAN-006` unless listed in `review_allow`):

`QUERY_ALL_PACKAGES`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`, `MANAGE_EXTERNAL_STORAGE`, `READ_SMS`, `RECEIVE_SMS`, `SEND_SMS`, `READ_CALL_LOG`, `WRITE_CALL_LOG`, `PROCESS_OUTGOING_CALLS`, `ACCESS_BACKGROUND_LOCATION`, `SCHEDULE_EXACT_ALARM`, `USE_EXACT_ALARM`, `FOREGROUND_SERVICE_MEDIA_PROJECTION`, `USE_FULL_SCREEN_INTENT`, `BIND_ACCESSIBILITY_SERVICE`, `BIND_DEVICE_ADMIN`, `BIND_VPN_SERVICE`, `BIND_NOTIFICATION_LISTENER_SERVICE` (all under `android.permission.`).

## 6. `[security]` — secret, URL, placeholder and dependency policy

| Key | Type | Default | Used by | Description |
| --- | --- | --- | --- | --- |
| `placeholder_patterns` | array of strings | `localhost`, `127.0.0.1`, `0.0.0.0`, `10.0.2.2`, `example.com`, `example.org`, `changeme`, `your-api-key`, `your_api_key`, `dummy_api_key`, `test_api_key` | `RG-SEC-003` | Case-insensitive literal patterns searched in manifest string values, DEX strings, text assets and resources. **Setting this key replaces the default list** (the generated template includes the defaults explicitly). Identifier boundaries apply, so `LocalHostDefaultProvider` does not match `localhost`. |
| `http_url_allowlist` | array of `http://` prefixes | XML namespace/license prefixes: `http://schemas.android.com`, `http://www.w3.org`, `http://xml.org`, `http://java.sun.com`, `http://schemas.xmlsoap.org`, `http://www.apache.org`, `http://creativecommons.org`, `http://ns.adobe.com`, `http://purl.org`, `http://www.ietf.org`, `http://tools.ietf.org`, `http://json-schema.org`, `http://schemas.microsoft.com`, `http://schemas.openxmlformats.org` | `RG-SEC-002` | Matching `http://` URLs are not reported. **Setting this key replaces the default list.** Local hostnames (`localhost`, `127.0.0.1`, `0.0.0.0`, `10.0.2.2`, `::1`) are always excluded from `RG-SEC-002` and handled by `RG-SEC-003`. |
| `extra_secret_patterns` | array of regex strings | `[]` | `RG-SEC-001` | Additional Python regexes treated as secrets and appended to the built-in high-confidence patterns (AWS access key IDs, Google API keys, Stripe live secret keys, Slack tokens, GitHub tokens, Google OAuth client secrets, private key blocks). Invalid regexes fail policy loading. |
| `blocked_dependencies` | array of strings | `[]` | `RG-SRC-007` | Forbidden Gradle dependencies. Entries match `group:artifact` coordinates, a group/coordinate prefix (`com.example` or `com.example:lib`), or a glob (`com.example:*`). Matching is case-insensitive across all declared configurations. Empty list → rule skipped. |

Secret matches are **redacted** in all outputs (`first4…last2 (len=N)`); raw secret values never appear in console, JSON, Markdown or SARIF reports. Scanning covers manifest attribute values, all DEX string pools, text assets (≤4 MiB per file) and resource tables (`resources.arsc` in both latin-1/UTF-16LE; `resources.pb` in latin-1).

## 7. `[privacy]` — tracker inventory policy

| Key | Type | Default | Used by | Description |
| --- | --- | --- | --- | --- |
| `blocked_trackers` | array of tracker inventory keys | `[]` | `RG-SEC-004` | SDKs that must not be present in release DEX. Empty list → rule skipped. Unknown keys are a policy error. |

Known keys (see `src/releasegate/trackers.py`): `admob`, `applovin`, `ironsource`, `unity_ads`, `facebook_ads`, `vungle`, `mintegral`, `firebase_analytics`, `firebase_crashlytics`, `sentry`, `mixpanel`, `amplitude`, `segment`, `adjust`, `appsflyer`, `branch`, `onesignal`, `google_ump`.

The full detected inventory is always listed in the **Concept** section/report, even when `blocked_trackers` is empty.

## 8. `[size]` — artifact size budgets

| Key | Type | Default | Used by | Description |
| --- | --- | --- | --- | --- |
| `max_apk_mb` | number 0.01–10000 | `100.0` | `RG-ART-011` | Maximum APK size in MiB (1 MiB = 1024×1024 bytes). |
| `max_aab_mb` | number 0.01–10000 | `200.0` | `RG-ART-011` | Maximum AAB size in MiB (budget proxy for Play download size). |

## 9. `[evidence]` — test, coverage, mapping and approval evidence

| Key | Type | Default | Used by | Description |
| --- | --- | --- | --- | --- |
| `require_test_report` | bool | `false` | `RG-EVD-001` | When `true`, at least one `--test-report` JUnit XML must be supplied. Even when `false`, supplied reports are still validated and fail the rule on failures/errors. |
| `require_coverage` | bool | `false` | `RG-EVD-002` | When `true`, a `--coverage-xml` JaCoCo XML report is required. Supplied reports are always validated. |
| `min_coverage_percent` | number 0–100 | `80.0` | `RG-EVD-002` | Minimum aggregate LINE coverage percentage. |
| `require_mapping` | bool | `false` | `RG-EVD-003` | When `true`, a valid R8/ProGuard mapping is required (via `--mapping` or auto-discovered). An explicit `--mapping` path that is missing/invalid fails even when this flag is `false`. |
| `require_release_approval` | bool | `false` | `RG-EVD-004`, `RG-EVD-005` | When `true`, `--release-evidence` JSON is required. Supplied evidence is always validated, even when `false`. Recommended `true` for production. |
| `approval_max_age_hours` | number 0.01–8760 | `72.0` | `RG-EVD-004`, `RG-EVD-005` | Maximum age of `approved_at` and `smoke_tests.performed_at` relative to the run's UTC clock. |

### 9.1 JUnit XML (`--test-report`)

- Accepts a path, a shell-style glob (quoted, e.g. `'app/build/test-results/**/*.xml'`), and repeatable flags.
- Supported roots: `<testsuite>` or `<testsuites>` containing `<testsuite>` elements (nested wrappers are searched).
- The rule fails on parse errors, missing files, zero test cases, or any `failures`/`errors` counts or `<failure>`/`<error>` test cases. Failed case names/messages are listed (up to 25).
- `RG-EVD-001` passes with counts (tests, suites, skipped, failures, errors) in `observed`/`details`.

### 9.2 JaCoCo XML (`--coverage-xml`)

- Accepts a path/glob and is repeatable. XML counters are aggregated across reports.
- LINE counters are required; BRANCH counters are reported when present.
- Fails on parse errors, missing files, no executable LINE data, or line coverage below `min_coverage_percent`.

### 9.3 R8/ProGuard mapping (`--mapping`, auto-discovery)

- Validity: non-empty file with at least one top-level class mapping line containing ` -> ` (method lines start with whitespace and are not counted as classes). The class-mapping count and file size are reported.
- Auto-discovery (when `--mapping` is omitted) checks, for each artifact path, up to five parent directories for `mapping/release/mapping.txt`, and searches the project for `**/build/outputs/mapping/release/mapping.txt` and `**/build/outputs/mapping/*/mapping.txt`.
- If nothing is found: the rule is skipped when `require_mapping = false`, and fails when `require_mapping = true`.

### 9.4 Release approval JSON (`--release-evidence`)

```json
{
  "schema": 1,
  "approver": "release-captain@example.com",
  "approved_at": "2026-12-19T08:00:00Z",
  "track": "production",
  "artifact_sha256": [
    "fc4c86dff41a1475dcb0f2b3f6a9c3c1e0b0a1d2c3e4f5061728394a5b6c7d8e"
  ],
  "ticket": "REL-2026-0042",
  "smoke_tests": {
    "passed": true,
    "performed_at": "2026-12-19T07:15:00Z",
    "by": "qa-oncall@example.com",
    "notes": "Cold start, list load and crash-free smoke on emulator and physical device."
  },
  "rollback_plan": "Halt staged rollout in Play Console, keep the previous versionCode on the production track, and disable the remote feature flag via kill switch."
}
```

**`RG-EVD-004` validation** (approval):

- `schema` must be `1`.
- `approver` must be a non-empty string (email recommended).
- `approved_at` must be ISO-8601 (naive timestamps are treated as UTC); it fails if more than 5 minutes in the future or older than `approval_max_age_hours`.
- `track` must equal `gate.track` (after any `--track` override).
- `artifact_sha256` must be a SHA-256 hex string or a list of them (colons allowed). **Every readable artifact passed to the run must be covered** by the list. Invalid digest entries fail.
- At least one readable artifact must exist to bind the approval to.

**`RG-EVD-005` validation** (smoke tests and rollback):

- `smoke_tests` must be an object with `passed: true`, a valid `performed_at` timestamp (not in the future, not older than `approval_max_age_hours`) and a non-empty `by` string.
- `rollback_plan` must be a string of at least 10 characters.

If evidence is supplied but unreadable/malformed, `RG-EVD-004` fails and `RG-EVD-005` is skipped. If `require_release_approval = true` and no evidence is supplied, `RG-EVD-004` fails and `RG-EVD-005` is skipped. A ready-to-fill template lives in `examples/evidence/release-evidence.template.json`.

## 10. `[play_policy]` — Google Play policy checks

Controls the `RG-PLAY-001..007` Google Play policy pack. Full rule/threshold/schema documentation is in [play-policy.md](play-policy.md); the evidence file itself is passed with `--play-policy PATH` (composite Action input `play-policy`).

| Key | Type | Default | Used by | Description |
| --- | --- | --- | --- | --- |
| `enforce_upcoming` | bool | `false` | `RG-PLAY-002`, `003`, `005` | Treat upcoming requirements (DEX optimization & memory: 2027-02-15; Zero-Tap Sign-In: April 2027) as blockers before their effective dates. When `false`, failures are warnings before the date and automatically become blockers from the date onward (unless `[rules]` overrides the severity). |
| `app_type` | `"app" \| "game"` | `"app"` | `RG-PLAY-002`, `003`, `005` | Play Console store category used for DEX thresholds (10 MB vs 50 MB) and memory P90 tables. `play-policy.json` `app_type` overrides this. Games skip `RG-PLAY-003` (currently out of scope). |
| `require_policy_attestations` | bool | `false` | `RG-PLAY-006` | Require `--play-policy` JSON `attestations` for all required Developer Policy Center areas. |
| `require_data_safety` | bool | `false` | `RG-PLAY-007` | Require `--play-policy` JSON `data_safety` declarations. |
| `require_vitals` | bool | `false` | `RG-PLAY-004` | Require `vitals` metrics in `play-policy.json`. |
| `require_memory_metrics` | bool | `false` | `RG-PLAY-005` | Require `memory_usage` P90 observations in `play-policy.json`. |
| `attestation_max_age_days` | int 1–3650 | `365` | `RG-PLAY-006` | Maximum age of each attestation `reviewed_at` date relative to the run's UTC date. |
| `max_user_perceived_crash_rate` | number 0–100 | `1.09` | `RG-PLAY-004` | Overall user-perceived crash rate limit (percent). |
| `max_user_perceived_anr_rate` | number 0–100 | `0.47` | `RG-PLAY-004` | Overall user-perceived ANR rate limit (percent). |
| `max_excessive_partial_wake_lock_rate` | number 0–100 | `5.0` | `RG-PLAY-004` | Excessive partial wake lock rate limit (percent). |
| `dex_threshold_mb_app` | number ≥ 0.01 | `10.0` | `RG-PLAY-002` | Uncompressed DEX threshold (MB/MiB) above which apps need optimization metrics. |
| `dex_threshold_mb_game` | number ≥ 0.01 | `50.0` | `RG-PLAY-002` | Uncompressed DEX threshold above which games need optimization metrics. |
| `dex_min_metric_percent` | number 0–100 | `25.0` | `RG-PLAY-002` | Minimum coverage for each supplied obfuscation/optimization/shrinking metric. |
| `required_attestation_areas` | array of attestation keys | 13 Developer Policy Center areas | `RG-PLAY-006` | Areas requiring attestations. Unknown area keys fail validation. Allowed keys: `restricted_content`, `impersonation`, `intellectual_property`, `user_data_privacy`, `permissions_sensitive_apis`, `device_network_abuse`, `deceptive_behavior_misrepresentation`, `sdk_requirements`, `payments_subscriptions`, `ads`, `store_listing_metadata_content_ratings`, `spam_functionality_ux`, `malware_unwanted_software_ad_fraud`, `families` (also added automatically for `target_audience` children/mixed). |

## 11. `[rules]` — severity overrides and disabling

```toml
[rules]
"RG-SRC-001" = "blocker"   # raise disabled R8 minification from warning to blocker
"RG-SRC-004" = "off"       # disable the dynamic-dependency rule entirely
"RG-SRC-011" = "warning"   # example: make missing edge-to-edge handling advisory instead of a blocker
"RG-PLAY-002" = "warning"  # example: keep DEX optimization advisory even after 2027-02-15
"RG-PLAY-006" = "off"      # example: disable attestation checking
```

- Allowed values: `blocker`, `warning`, `info`, `off`.
- Overrides apply to every finding of that rule, including when `RG-EVD-006` reports unwaived state.
- Disabled rules are listed in `disabled_rules` in reports and counted in `summary.rules_disabled`; they do not appear in `findings`.
- Default catalog severities are listed in [rules.md](rules.md).

Edge-to-edge rules have no dedicated policy keys: `RG-SRC-010` (release themes must not set `android:windowOptOutEdgeToEdgeEnforcement=true`) and `RG-SRC-011` (native targetSdk 35+ apps must show at least one edge-to-edge/WindowInsets handling signal) can be raised, downgraded, disabled via `[rules]`, or waived like any other rule. `RG-SRC-011` also consults `android.min_target_sdk` only when the source targetSdk cannot be resolved statically (it triggers when that policy minimum is ≥ 35).

## 12. `[[waivers]]` — time-boxed risk acceptances

```toml
[[waivers]]
rule = "RG-SRC-001"
reason = "R8 rollout tracked in APP-123; reflection rules are being validated"
owner = "release-captain@example.com"
expires = "2027-03-31"
artifact_sha256 = ""   # optional: restrict to one artifact digest
```

A waiver is **valid** only when:

- `rule` names a rule in the catalog;
- `reason`, `owner` and `expires` are non-empty;
- `expires` is an ISO date `YYYY-MM-DD` and is **not before today's UTC date** (a waiver is valid through the end of its expiry date);
- `rule` is not listed in `gate.unwaivable_rules`;
- `artifact_sha256`, if present, is a 64-character hex SHA-256 digest.

Valid waivers turn matching `FAIL` findings into `WAIVED` findings (non-blocking; status `WAIVED`, waiver metadata attached: owner, reason, expires, digest, waiver index). Matching is by rule ID; if `artifact_sha256` is set, only findings whose `artifact_sha256` equals it are suppressed (artifact-scoped findings). Source/evidence findings have no artifact digest, so digest-scoped waivers do not apply to them.

Any malformed, expired, unknown-rule, unwaivable-rule or bad-digest waiver is reported by **`RG-EVD-006`** (blocker) and the gate is blocked. `RG-EVD-006` is itself unwaivable by default and cannot be suppressed by the config it is validating. Valid waivers that match no currently failing finding are harmless (count remains valid, `applied` empty).

## 13. Track semantics at a glance

| Track | Typical use | Track-specific gate behaviour |
| --- | --- | --- |
| `internal` | Internal QA / dogfood builds | Approval evidence can still be required if enabled; `play_aab_only` is not enforced on non-production tracks. `RG-ART-016` names the track in its message; pass/configure the baseline for that track. |
| `alpha` / `beta` | Closed/open testing | Same as internal; `track` in approval evidence must match the chosen track. |
| `production` | Store production release | `play_aab_only = true` requires an AAB; approval evidence must say `"track": "production"`; `RG-ART-016` should receive the production track's last published versionCode. |
