# Google Play policy checks (`RG-PLAY-*`)

ReleaseGate includes a **Google Play policy pack** that checks the technical/product requirements enforced (or being enforced) by Google Play and adds accountable evidence gates for Developer Policy Center declarations that cannot be verified from an APK.

Official sources used for this pack (reviewed **2026-12-20**):

- [Play Console technical quality requirements](https://support.google.com/googleplay/android-developer/answer/17492799?hl=en) — Zero-Tap Sign-In restoration, upcoming DEX/memory requirements, core vitals bad-behavior thresholds, 64-bit and 16 KB support.
- [Product Requirements: Memory Usage Optimization & DEX Code Optimization](https://support.google.com/googleplay/android-developer/answer/18852573?hl=en) — threshold tables and enforcement dates.
- [Google Play Target API Level policy](https://support.google.com/googleplay/android-developer/answer/11917020?hl=en) — covered by `RG-MAN-011`.
- [Google Play Developer Policy Center](https://play.google/developer-content-policy/) — content, privacy, SDK, ads, monetization, store-listing, spam/functionality and malware/unwanted-software policies.

Policy metadata, dates, attestation areas and threshold tables live in [`src/releasegate/play_policy.py`](../src/releasegate/play_policy.py). When Google updates a requirement, update that module, this document and the tests together.

---

## 1. Rules

| Rule | Default severity | Applies to | Requirement | What ReleaseGate checks |
| --- | --- | --- | --- | --- |
| `RG-PLAY-001` | blocker | artifact | **64-bit native support** (Play Console technical quality requirements) | If native libraries are packaged, every 32-bit ABI (`armeabi-v7a`, `x86`) must have its matching 64-bit ABI (`arm64-v8a`, `x86_64`). No native code → PASS (not applicable). Java/Kotlin-only apps are compatible by default. |
| `RG-PLAY-002` | blocker (warning before 2027-02-15 unless `enforce_upcoming=true`) | artifact | **DEX code optimization** — Product Requirements, effective **2027-02-15** | Computes uncompressed DEX size across `classes*.dex`. Apps above `dex_threshold_mb_app` (**10 MB**) or games above `dex_threshold_mb_game` (**50 MB**) must supply `dex_optimization` metrics in `play-policy.json` with each available metric ≥ `dex_min_metric_percent` (**25%**): `obfuscation_percent`, `optimization_percent`, `shrinking_percent` (only supplied/available metrics are evaluated, mirroring Play). Missing metrics fail. Below threshold → PASS. |
| `RG-PLAY-003` | blocker (warning before 2027-04-01 unless `enforce_upcoming=true`) | source + evidence | **Zero-Tap Sign-In restoration** — April 2027 | Detects user sign-in from source/dependency signals (Firebase Auth, Play Services Auth, CredentialManager/Auth0/Cognito/Supabase/Okta/etc.) or `has_user_sign_in` in `play-policy.json`. Games are out of scope. For sign-in apps requires Restore Credentials API integration (`RestoreCredential`, `CreateRestoreCredentialRequest`, `GetRestoreCredentialOption`, `createRestoreCredential`, `getRestoreCredential`) or `restore_credentials_integrated=true`, or a valid exemption (`regulatory` with reason, or `block_store` with `integrated_at <= 2026-09-30` and Block Store signals present). |
| `RG-PLAY-004` | blocker | evidence | **Core vitals bad-behavior thresholds** (current requirement) | Validates `play-policy.json vitals` against configurable overall thresholds: user-perceived crash rate ≤ **1.09%**, user-perceived ANR rate ≤ **0.47%**, excessive partial wake lock rate ≤ **5%**. Missing metrics → SKIP unless `play_policy.require_vitals=true`. |
| `RG-PLAY-005` | blocker (warning before 2027-02-15 unless `enforce_upcoming=true`) | evidence | **Memory usage optimization** — Product Requirements, effective **2027-02-15** | Validates `play-policy.json memory_usage` P90 observations against the official tables: Anonymous RSS + Swap per app/game, app state and device RAM tier, plus bitmap memory limits (user-perceived service 200 MB, background 200 MB, cached 400 MB; foreground N/A). Missing metrics → SKIP unless `play_policy.require_memory_metrics=true`. |
| `RG-PLAY-006` | blocker | evidence | **Developer Policy Center attestations** | Requires `play-policy.json attestations` for every area in `play_policy.required_attestation_areas` (13 areas by default, mirroring the Developer Policy Center) plus `families` automatically when `target_audience` is `children` or `mixed`. Each needs `compliant: true`, a named `owner` and a `reviewed_at` date not in the future and no older than `attestation_max_age_days` (default 365). Missing evidence → SKIP unless `require_policy_attestations=true`. |
| `RG-PLAY-007` | blocker | artifact + evidence | **Data safety, privacy policy, ads and account deletion declarations** | When `data_safety` is supplied (required with `require_data_safety=true`): `completed` must be true; `privacy_policy_url` must be a valid non-localhost HTTPS URL; `contains_ads` must be boolean and true when ad SDKs are detected in the artifact/source; if user sign-in/accounts exist (`has_user_sign_in` or static auth signals) then `account_deletion_in_app=true` and a valid HTTPS `account_deletion_web_url` are required. `target_audience` must be `general`, `children` or `mixed`. |

### Upcoming-requirement severity (date-aware)

`RG-PLAY-002`, `RG-PLAY-003` and `RG-PLAY-005` become enforced on their official dates:

- **Before** the effective date, a failure is emitted at **warning** severity (non-blocking unless `fail_on_warnings`), and the finding message states the effective date.
- **From** the effective date onward, failures are **blocker** severity automatically.
- `play_policy.enforce_upcoming = true` treats them as blockers immediately (used by `examples/releasegate-strict.toml`).
- An explicit `[rules]` override (for example `"RG-PLAY-002" = "warning"` or `"RG-PLAY-005" = "off"`) always wins over the date logic.

```console
# Example: real upstream sample, default policy, reviewed 2026-12-20
RG-PLAY-001  PASS   Native libraries satisfy the Google Play 64-bit requirement for ABIs arm64-v8a, armeabi-v7a, x86, x86_64
RG-PLAY-002  FAIL [warning, non-blocking]  Uncompressed DEX size 24.36 MiB exceeds the 10 MB threshold for apps and no Play DEX
             optimization metrics were supplied; ... upcoming requirement effective 2027-02-15
RG-PLAY-003..007  SKIP / PASS depending on evidence and app concept
```

### Coverage mapped to existing rules

| Google Play requirement | ReleaseGate rules |
| --- | --- |
| Target API Level policy | `RG-MAN-011` (`android.min_target_sdk`, default 36 for pack 2026.12) |
| 16 KB memory page size support | `RG-ART-012` (ELF `PT_LOAD p_align >= 0x4000` + ZIP alignment for stored `.so`) |
| 64-bit native support | `RG-PLAY-001` |
| Core vitals bad behavior | `RG-PLAY-004` |
| DEX code optimization (2027-02-15) | `RG-PLAY-002` |
| Memory usage optimization (2027-02-15) | `RG-PLAY-005` |
| Zero-Tap Sign-In restoration (April 2027) | `RG-PLAY-003` |
| Permissions & APIs accessing sensitive info | `RG-MAN-006` (restricted permission review), `RG-MAN-007` (`permissions.deny`), `RG-MAN-008` (`permissions.allow_only`) |
| User Data / Data safety / account deletion | `RG-PLAY-007`, `RG-MAN-004`, `RG-SEC-001` |
| Ads, SDK requirements and unwanted SDKs | `RG-SEC-004` (`privacy.blocked_trackers`), `RG-SRC-007` (`security.blocked_dependencies`), `RG-PLAY-006`, `RG-PLAY-007` |
| Developer Policy Center content/conduct policies | `RG-PLAY-006` attestations per area |
| App bundle / signing / upload integrity | `RG-ART-003` version fields, `RG-ART-004` valid signature, `RG-ART-005` not debug cert, `RG-ART-006` signer allowlist, `RG-ART-008` AAB for Play, `RG-ART-011` size budget, `RG-ART-016` versionCode newer than last published |

The JSON report includes a `play_policy` object with the official sources and a machine-readable `requirements` list (rule IDs, status, effective dates, URLs) from `PLAY_POLICY_REQUIREMENTS`.

---

## 2. `[play_policy]` configuration

All keys are optional; defaults are below and in the `releasegate init` template.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enforce_upcoming` | bool | `false` | Treat upcoming failures (`RG-PLAY-002`, `003`, `005`) as blockers before their effective dates. |
| `app_type` | `"app" \| "game"` | `"app"` | Play Console category used for DEX and memory thresholds. `play-policy.json` `app_type` overrides it. |
| `require_policy_attestations` | bool | `false` | Require `play-policy.json` attestations (`RG-PLAY-006`). |
| `require_data_safety` | bool | `false` | Require `play-policy.json data_safety` (`RG-PLAY-007`). |
| `require_vitals` | bool | `false` | Require Android vitals metrics (`RG-PLAY-004`). |
| `require_memory_metrics` | bool | `false` | Require memory P90 observations (`RG-PLAY-005`). |
| `attestation_max_age_days` | int 1–3650 | `365` | Freshness limit for each attestation `reviewed_at`. |
| `max_user_perceived_crash_rate` | number 0–100 | `1.09` | Overall user-perceived crash rate threshold (percent). |
| `max_user_perceived_anr_rate` | number 0–100 | `0.47` | Overall user-perceived ANR rate threshold (percent). |
| `max_excessive_partial_wake_lock_rate` | number 0–100 | `5.0` | Excessive partial wake lock rate threshold (percent). |
| `dex_threshold_mb_app` | number ≥ 0.01 | `10.0` | Uncompressed DEX size above which apps must meet optimization thresholds. |
| `dex_threshold_mb_game` | number ≥ 0.01 | `50.0` | Uncompressed DEX size above which games must meet optimization thresholds. |
| `dex_min_metric_percent` | number 0–100 | `25.0` | Minimum coverage per supplied obfuscation/optimization/shrinking metric. |
| `required_attestation_areas` | array of known area keys | 13 areas (see below) | Developer Policy Center areas requiring attestation. Unknown keys fail policy validation. |

When `play_policy.json` is supplied but malformed (unparseable, not an object, or `schema != 1`), every evidence-dependent Play rule (`RG-PLAY-002` when above DEX threshold, `RG-PLAY-003`…`007`) fails so broken evidence cannot silently pass.

---

## 3. `play-policy.json` evidence schema

Pass with `--play-policy PATH` on `check` (and the `play-policy` input of the composite GitHub Action). All sections are optional unless made mandatory with the `require_*` flags or needed by a rule that has real work to do (e.g. `RG-PLAY-002` when DEX exceeds the threshold). A complete illustrative file is checked in at [`examples/evidence/play-policy.json`](../examples/evidence/play-policy.json).

```json
{
  "schema": 1,
  "reviewed_at": "2026-12-19",
  "app_type": "app",
  "target_audience": "general",
  "has_user_sign_in": false,
  "dex_optimization": {
    "dex_size_mb": 24.36,
    "obfuscation_percent": 31.0,
    "optimization_percent": 28.0,
    "shrinking_percent": 26.0,
    "source": "Play Console App Bundle Explorer"
  },
  "vitals": {
    "user_perceived_crash_rate_percent": 0.41,
    "user_perceived_anr_rate_percent": 0.09,
    "excessive_partial_wake_lock_rate_percent": 1.6,
    "observed_over_days": 7
  },
  "memory_usage": [
    {"app_state": "foreground", "ram_tier_gb": 4, "anonymous_rss_plus_swap_p90_mb": 1280.0},
    {"app_state": "background", "ram_tier_gb": 4, "anonymous_rss_plus_swap_p90_mb": 640.0, "bitmap_p90_mb": 120.0},
    {"app_state": "cached", "bitmap_p90_mb": 180.0}
  ],
  "data_safety": {
    "completed": true,
    "privacy_policy_url": "https://example.com/privacy",
    "contains_ads": false,
    "account_deletion_in_app": false,
    "account_deletion_web_url": null
  },
  "attestations": {
    "restricted_content": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "impersonation": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "intellectual_property": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "user_data_privacy": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "permissions_sensitive_apis": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "device_network_abuse": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "deceptive_behavior_misrepresentation": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "sdk_requirements": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "payments_subscriptions": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "ads": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "store_listing_metadata_content_ratings": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "spam_functionality_ux": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"},
    "malware_unwanted_software_ad_fraud": {"compliant": true, "owner": "policy-owner@example.com", "reviewed_at": "2026-12-01"}
  }
}
```

### Field reference

| Field | Used by | Notes |
| --- | --- | --- |
| `schema` | all | Must be `1`. |
| `reviewed_at` | informational | Optional ISO date recording when the evidence pack was reviewed. |
| `app_type` | `002`, `003`, `005` | `"app"` or `"game"`; overrides `play_policy.app_type`. |
| `target_audience` | `006`, `007` | `"general"`, `"children"` or `"mixed"`. Children/mixed automatically requires the `families` attestation. |
| `has_user_sign_in` | `003`, `007` | Boolean. Overrides static sign-in detection (useful for cross-platform/external auth); `false` makes `RG-PLAY-003` SKIP. |
| `restore_credentials_integrated` | `003` | Boolean. `true` asserts Restore Credentials is bridged/implemented even when static scan cannot see it (e.g. Flutter/React Native). |
| `restore_credentials_exemption` | `003` | Object: `{"type": "regulatory", "reason": "..."}` or `{"type": "block_store", "reason": "...", "integrated_at": "YYYY-MM-DD"}`. Block Store requires `integrated_at <= 2026-09-30` and Block Store signals in source/dependencies. |
| `dex_optimization` | `002` | Object with any of `obfuscation_percent`, `optimization_percent`, `shrinking_percent` (numbers 0–100; values below the threshold fail) and optional `dex_size_mb`/`source` metadata. At least one metric is required when DEX exceeds the size threshold. |
| `vitals` | `004` | Object with any of `user_perceived_crash_rate_percent`, `user_perceived_anr_rate_percent`, `excessive_partial_wake_lock_rate_percent` (numbers 0–100, compared to thresholds) and optional `observed_over_days` (> 0). |
| `memory_usage` | `005` | Non-empty list of observations: `app_state` (`foreground`, `user_perceived_service`, `background`, `cached`); `ram_tier_gb` (`4`, `6`, `8`, `12`, `16`) required for Anonymous RSS + Swap; `anonymous_rss_plus_swap_p90_mb` and/or `bitmap_p90_mb` non-negative numbers. |
| `data_safety` | `007` | `completed` (must be `true`), `privacy_policy_url` (HTTPS, non-localhost), `contains_ads` (boolean; must be `true` if ad SDKs detected), `account_deletion_in_app` (bool) and `account_deletion_web_url` (HTTPS) required when sign-in/accounts exist. |
| `attestations` | `006` | Object keyed by attestation area; each entry `{ "compliant": true, "owner": "<name/email>", "reviewed_at": "YYYY-MM-DD" }`. Unknown extra areas are ignored; required areas are in `play_policy.required_attestation_areas` (+ conditional `families`). |

### Attestation area keys

`restricted_content`, `impersonation`, `intellectual_property`, `user_data_privacy`, `permissions_sensitive_apis`, `device_network_abuse`, `deceptive_behavior_misrepresentation`, `sdk_requirements`, `payments_subscriptions`, `ads`, `store_listing_metadata_content_ratings`, `spam_functionality_ux`, `malware_unwanted_software_ad_fraud`, and conditional `families`. Each area maps to its Developer Policy Center URL in `play_policy.ATTESTATION_AREAS`.

---

## 4. Official threshold tables used

### 4.1 DEX code optimization (effective 2027-02-15)

- Apps with **> 10 MB** DEX code and games with **> 50 MB** DEX code must reach **≥ 25%** coverage across each applicable metric: **Obfuscation**, **Optimization**, **Shrinking**.
- ReleaseGate measures uncompressed DEX bytes inside the APK/AAB (`classes*.dex` uncompressed sizes) and compares against the threshold. Percentages come from Play Console App Bundle Explorer (or equivalent) via `play-policy.json dex_optimization`.

### 4.2 Memory usage optimization (effective 2027-02-15)

Anonymous RSS + Swap, P90 MiB limits (converted from the official GiB table, 1 GiB = 1024 MiB):

| Physical RAM tier | Apps: Foreground | Apps: user-perceived service / background | Games: Foreground | Games: user-perceived service / background |
| --- | ---: | ---: | ---: | ---: |
| 0–4 GB | N/A | N/A | N/A | N/A |
| 4 GB | 2048 | 1024 | 2304 | 2048 |
| 6 GB | 2304 | 1280 | 2816 | 2560 |
| 8 GB | 2304 | 1536 | 3584 | 2816 |
| 12 GB | 3328 | 1792 | 4096 | 3276.8 (3.2 GB) |
| 16 GB | 4352 | 2048 | 5120 | 3584 |
| 16 GB+ | N/A | N/A | N/A | N/A |

Cached state has no Anonymous RSS + Swap limit. Bitmap P90 limits (MiB): foreground **N/A**, user-perceived service **200**, background **200**, cached **400**.

### 4.3 Core vitals / bad behavior (current)

| Metric | Threshold (overall) | Config key |
| --- | ---: | --- |
| User-perceived crash rate | 1.09% | `play_policy.max_user_perceived_crash_rate` |
| User-perceived ANR rate | 0.47% | `play_policy.max_user_perceived_anr_rate` |
| Excessive partial wake locks | 5% | `play_policy.max_excessive_partial_wake_lock_rate` |

The technical quality page also lists per-device-model thresholds (e.g. 8% crash / 8% ANR per phone model, 4% / 5% per watch model, 1% battery usage per watch model); these are detailed in Android vitals and are not part of the current `vitals` schema.

---

## 5. What is automated vs. what needs evidence

| Requirement | Automated from code/artifact | Needs `play-policy.json` / human evidence |
| --- | --- | --- |
| 64-bit support | ABI coverage from artifact | — |
| 16 KB page size | `RG-ART-012` ELF/ZIP alignment | — |
| Target API level | `RG-MAN-011` packaged targetSdk | — |
| VersionCode renewal | `RG-ART-016` with baseline passed in | Play lookup of last published versionCode (`--last-published-version-code`) |
| DEX threshold | DEX size from artifact, source minify state | Optimization/shrinking/obfuscation percentages from Play Console |
| Zero-Tap Sign-In | Sign-in / Restore Credentials / Block Store signals in source & dependencies | `has_user_sign_in` / `restore_credentials_integrated` / exemptions |
| Vitals | — (server-side Play data) | `vitals` from Play Console/Developer Reporting API |
| Memory usage | — (runtime/server-side Play data) | `memory_usage` P90 observations from Play Console/Developer Reporting API |
| Data safety | Ad SDKs detected in artifact/source; sign-in signals | `data_safety` declarations copied from Play Console |
| Content/conduct policies | — | `attestations` with accountable owner and `reviewed_at` |

---

## 6. Production rollout recipe

1. Run `./releasegate init --project .` and review the `[play_policy]` section.
2. Start with automated checks: `RG-PLAY-001`, DEX size (`RG-PLAY-002`), Zero-Tap detection (`RG-PLAY-003`), Data safety consistency (`RG-PLAY-007`) by supplying a `play-policy.json` built by your release tooling.
3. In CI, collect before the gate:
   - latest Android vitals (crash/ANR/wake-lock) and memory P90 metrics from Play Console or the Google Play Developer Reporting API → `vitals`, `memory_usage`;
   - DEX optimization metrics from Play Console App Bundle Explorer for the candidate bundle → `dex_optimization`;
   - Data safety / declarations maintained by the policy owner → `data_safety`;
   - current Developer Policy attestations (owner + review date) → `attestations`.
4. Turn on `require_policy_attestations`, `require_data_safety`, `require_vitals`, `require_memory_metrics` and `enforce_upcoming` (see `examples/releasegate-strict.toml`).
5. Pass the file: `--play-policy play-policy.json` (local/raw CI) or `play-policy: play-policy.json` (GitHub Action).
6. Waivers remain time-boxed and auditable; `RG-PLAY-*` rules are not in the default `gate.unwaivable_rules` list, so teams can waive or downgrade them explicitly via `[rules]`/`[[waivers]]` when policy owners accept a risk.

---

## 7. Limitations

- ReleaseGate does not call Google Play APIs. Vitals, memory P90, DEX optimization percentages and Play Console declarations must be exported/entered into `play-policy.json`. `RG-ART-016` last-published versionCode lookup is supplied by the pipeline via `--last-published-version-code`.
- Attestations are assertions by accountable owners; the gate enforces completeness, freshness and explicit responsibility, not the truth of the underlying content.
- `RG-PLAY-003` sign-in detection is heuristic (dependency/SDK tokens and source tokens in main Kotlin/Java); declare `has_user_sign_in` and `restore_credentials_*` in `play-policy.json` for cross-platform (Flutter/React Native), external auth SDKs or unusual implementations. Games are skipped as currently out of scope per Google's FAQ.
- `RG-PLAY-007` ad detection uses the known tracker inventory (artifact DEX class prefixes + declared release dependencies); ads delivered purely from a WebView/server without an SDK require manual `contains_ads=true` and review.
- DEX threshold units: Google's page states MB; ReleaseGate compares uncompressed DEX MiB against the configured MB thresholds (defaults 10 and 50) consistently. Near the boundary, confirm in Play Console App Bundle Explorer.
- Memory threshold tiers and dates were transcribed from the official pages on 2026-12-20. Google may update them; update `src/releasegate/play_policy.py`, this document and `tests/test_play_policy.py`.
- This pack is a release-gate aid, not legal advice or a guarantee of Play policy approval. Always complete the actual Play Console declarations and consult the linked policies.
