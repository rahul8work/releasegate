# CI/CD integration

ReleaseGate is a plain command-line program with a strict exit-code contract, so it works in any CI system that can run Python 3.11+.

## 1. Exit-code contract

| Exit code | Decision | Meaning |
| --- | --- | --- |
| `0` | `PASS` | No blocking findings. Warnings/advisory findings may still be present (run with `--format json` or `--fail-on-warnings` if your stage must be stricter). |
| `1` | `BLOCKED` | At least one blocking finding (blocker-severity failure, or warning-severity failure when `fail_on_warnings`/`--fail-on-warnings` is active). |
| `2` | — | Usage, policy, configuration or internal tool error (for example unknown policy key, missing `--project`, or `--source-only` combined with `--artifact`). Never treat this as a pass. |

Reports are written to stdout by default, or to a file with `--output PATH` (`--format console|json|markdown|sarif`). When `--output` is used, a one-line decision summary is printed to stderr.

## 2. Requirements on runners

- **Required:** Python 3.11+ (standard library only; no `pip install`, no network).
- **Optional (recommended) for cryptographic signature verification:**
  - Android SDK build-tools containing `apksigner` (found through `ANDROID_HOME`, `ANDROID_SDK_ROOT`, common SDK paths, or `PATH`), with a working Java runtime reachable by `apksigner` (`JAVA_HOME`/`PATH`).
  - A JDK with `jarsigner` for verifying AAB JAR signatures.
  - Without these tools ReleaseGate falls back to structural inspection: it extracts signer certificates and signature schemes from the APK Signing Block / META-INF PKCS#7 and still evaluates debug-certificate, signer-allowlist and scheme rules, but reports verification as structural only.

### Environment variables

| Variable | Purpose |
| --- | --- |
| `ANDROID_HOME` / `ANDROID_SDK_ROOT` | Locate `build-tools/*/apksigner`. |
| `JAVA_HOME` | Locate `jarsigner`; also required by the `apksigner` shell wrapper. |
| `RELEASEGATE_APKSIGNER` | Explicit path to an `apksigner` binary, overriding discovery. |
| `NO_COLOR` | Disable ANSI colors in console output. |
| `RELEASEGATE_DEBUG` | Show a Python traceback for unexpected internal errors. |

> On macOS, `/usr/bin/jarsigner` is a stub unless a JDK is installed; point `JAVA_HOME` at a JDK (21 is recommended for modern AGP) or let ReleaseGate fall back to structural verification.

## 3. GitHub Actions

The repository ships a composite action in [`action.yml`](../action.yml). Publish/fork this repository, or check it out next to your app and reference it locally.

### 3.1 Composite action inputs/outputs

| Input | Default | Description |
| --- | --- | --- |
| `project` | `.` | Gradle project root. |
| `artifact` | — | APK/AAB path or glob. Put **one path per line** to gate multiple artifacts (for example an AAB and an APK). |
| `policy` | — | Policy file path; empty auto-discovers `releasegate.toml`/`.json` in `project`, else built-in defaults. |
| `no-policy` | `false` | Ignore project policy and use defaults. |
| `source-only` | `false` | Skip all artifact checks (no `artifact` allowed). |
| `track` | — | Override `gate.track`. |
| `fail-on-warnings` | `false` | Treat warnings as blocking. |
| `last-published-version-code` | — | Latest `versionCode` already live on the target track; `RG-ART-016` (version progression) fails unless the artifact `versionCode` is greater. |
| `test-report` | — | JUnit XML path/glob, one per line. |
| `coverage-xml` | — | JaCoCo XML path/glob, one per line. |
| `mapping` | — | R8 `mapping.txt` path (auto-discovered when empty). |
| `release-evidence` | — | Release approval JSON path. |
| `play-policy` | — | Google Play policy evidence JSON (`attestations`, `data_safety`, `dex_optimization`, `vitals`, `memory_usage`, `app_type`, `has_user_sign_in`, `restore_credentials_*`). |
| `format` | `console` | `console`, `json`, `markdown` or `sarif`. |
| `output` | `-` | Report path; `-` writes to stdout. |
| `verbose` | `false` | Show passed/skipped details. |
| `args` | — | Extra space-separated arguments appended to `check`. |

Outputs: `decision` (`pass`, `blocked`, `error`) and `exit-code`.

### 3.2 Minimal workflow

```yaml
name: Android Release Gate
on:
  workflow_dispatch:
  push:
    tags: ["v*"]

permissions:
  contents: read
  security-events: write

jobs:
  release-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: "21"

      - uses: gradle/actions/setup-gradle@v4

      - name: Build release candidate and run tests
        run: ./gradlew --no-daemon :app:bundleRelease :app:testReleaseUnitTest

      - name: Checkout ReleaseGate
        uses: actions/checkout@v4
        with:
          repository: your-org/releasegate
          ref: v1.0.0
          path: releasegate-tool

      - name: ReleaseGate
        uses: ./releasegate-tool
        with:
          project: .
          artifact: app/build/outputs/bundle/release/app-release.aab
          policy: releasegate.toml
          test-report: |
            app/build/test-results/testReleaseUnitTest/*.xml
          release-evidence: release-evidence.json
          format: console

      - name: Write Markdown and SARIF reports
        if: always()
        run: |
          python3 releasegate-tool/releasegate check --project . --policy releasegate.toml \
            --artifact app/build/outputs/bundle/release/app-release.aab \
            --format markdown --output release-gate.md || true
          python3 releasegate-tool/releasegate check --project . --policy releasegate.toml \
            --artifact app/build/outputs/bundle/release/app-release.aab \
            --format sarif --output release-gate.sarif || true

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: releasegate-reports
          path: release-gate.*
          if-no-files-found: ignore

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: release-gate.sarif
          category: releasegate
```

A complete copy-and-adapt workflow (including signed build secrets placeholders and approval evidence generation) is in [`examples/ci/github-actions.yml`](../examples/ci/github-actions.yml).

**SARIF + code scanning:** `--format sarif` emits SARIF 2.1.0 with rule metadata, `error`/`warning`/`note` levels, remediation help and `suppressions` for waived findings, so blocked releases and warnings appear in GitHub code scanning / Security tab. Uploading requires `security-events: write`; many teams upload with `if: always()` so blocked runs are visible.

**PR comments:** write a Markdown report (`--format markdown --output release-gate.md`) and post it with your preferred comment action or `gh pr comment --body-file release-gate.md`. Markdown reports include decision, reasons, concept, artifact table, blocking/warning/advisory/waived tables and collapsed skipped/passed details.

## 4. GitLab CI

See [`examples/ci/gitlab-ci.yml`](../examples/ci/gitlab-ci.yml). The gate job only needs a `python:3.12-slim` image and the AAB/evidence artifacts from the build job; it exposes JSON and Markdown reports as job artifacts.

```yaml
release-gate:
  stage: gate
  image: python:3.12-slim
  needs: [build-release, fetch-releasegate]
  script:
    - python3 releasegate-tool/releasegate check --project . --policy releasegate.toml
        --artifact app/build/outputs/bundle/release/app-release.aab
        --test-report 'app/build/test-results/testReleaseUnitTest/*.xml'
        --format markdown --output release-gate.md
  artifacts:
    when: always
    paths: [release-gate.md]
```

Quoting globs (`'...*.xml'`) is important so the shell does not expand them before ReleaseGate can handle them.

## 5. Jenkins

See [`examples/ci/Jenkinsfile`](../examples/ci/Jenkinsfile). Capture the exit code with `returnStatus: true`; archive `release-gate.{json,md,txt}` with `archiveArtifacts ... allowEmptyArchive: true` before calling `error()` so engineers can inspect why the gate blocked.

## 6. Bitrise / CircleCI / generic shell

Any runner works:

```bash
git clone --depth 1 --branch v1.0.0 https://github.com/your-org/releasegate.git /opt/releasegate
export ANDROID_HOME="$HOME/Library/Android/sdk"   # optional, for apksigner
export JAVA_HOME="$(/usr/libexec/java_home -v 21)" # optional, for apksigner/jarsigner

/opt/releasegate/releasegate check \
  --project . \
  --policy releasegate.toml \
  --artifact app/build/outputs/bundle/release/app-release.aab \
  --test-report 'app/build/test-results/**/*.xml' \
  --coverage-xml app/build/reports/jacoco/**/*.xml \
  --mapping app/build/outputs/mapping/release/mapping.txt \
  --release-evidence release-evidence.json \
  --play-policy play-policy.json \
  --format console
```

Install permanently with `pipx install .` / `pip install .` (the `releasegate` console script is created), or vendor the repository launcher (`releasegate` + `src/`) in your tools directory.

## 7. Recommended pipeline layout

| Stage | When | Command | Typical policy |
| --- | --- | --- | --- |
| Fast source audit | Every pull request | `releasegate check --project . --source-only --format markdown` | Defaults or project policy; no artifact needed. Catches debuggable release flags, debug signing, disabled minify, dynamic deps, unpinned wrapper, missing tests/profile. |
| Release candidate gate | Before uploading to Play / distribution | `releasegate check --project . --artifact <aab> [--test-report ... --coverage-xml ... --mapping ... --release-evidence ...]` | Project `releasegate.toml`, typically with `play_aab_only = true`, `allowed_application_ids`, `allowed_signing_digests`, and evidence requirements. |
| Promote / publish | After the gate passes | Upload the exact artifact whose SHA-256 the gate evaluated. | Keep the artifact and reports together as release evidence. |

**Source-only vs artifact-only:**

- `--source-only` skips all artifact rules (they are reported as `SKIP`); use it for PRs where building a signed AAB is too slow.
- If the gate runs in a job that only downloads the AAB (no source checkout), pass `--project <empty dir>` (default `require_project=false` runs source rules as `SKIP`); all artifact rules and drift rules run as far as possible. Set `require_project=true` if a source checkout must be mandatory.
- Passing two artifacts (`--artifact app.aab --artifact app.apk`) evaluates every artifact rule per artifact and adds `RG-ART-009` to verify they share the same applicationId, versionCode and targetSdk.

## 8. Feeding Play's latest versionCode

`RG-ART-016` catches the classic "branch still says versionCode 408, Play already has 408" mistake, but ReleaseGate never calls Google Play itself. Supply the live baseline from your pipeline in either place:

- **Policy:** `[android] last_published_version_code = 408` (auto-update it as part of your release tooling), or
- **CLI / composite Action input:** `--last-published-version-code 408` (overrides the policy; Action input is also named `last-published-version-code`).

Look up the latest versionCode on the target track before running the gate using your Play publishing tooling (Play Developer API `edits.tracks.list` / `bundles.list`, or a helper around your Play upload tool) and pass it in:

```bash
# PLAY_LAST_VERSION_CODE is exported by your Play lookup step, e.g. 408
./releasegate check --project . --policy releasegate.toml \
  --artifact app/build/outputs/bundle/release/app-release.aab \
  --track production \
  --last-published-version-code "$PLAY_LAST_VERSION_CODE"
```

If the artifact still has `versionCode 408`, `RG-ART-016` fails as a blocker (*"not greater than the last published versionCode 408 … bump versionCode to at least 409"*); `409` passes. If no baseline is configured/provided the rule is `SKIP` and version reuse is **not** caught by `RG-ART-003` (range) or `RG-DRF-002` (artifact equals source). `android.min_version_code` remains available as a static floor if you prefer bumping a policy value each release.

## 9. Producing evidence in Gradle / Android CI

| Evidence | How to produce | Flag |
| --- | --- | --- |
| Unit test results (JUnit XML) | `./gradlew :app:testReleaseUnitTest` (results under `app/build/test-results/testReleaseUnitTest/`) or Robolectric tests via the same task. | `--test-report 'app/build/test-results/testReleaseUnitTest/*.xml'` (repeatable / glob) |
| Instrumented test results | Run `connectedAndroidTest` on an emulator or device farm; export the JUnit XML (Gradle managed devices, Firebase Test Lab, etc.). | `--test-report path/to/results/*.xml` |
| JaCoCo coverage XML | Apply the JaCoCo Gradle plugin and create the XML report for the release/unit-test variant (e.g. `createReleaseUnitTestCoverageReport` in the JaCoCo Android plugin setups). ReleaseGate reads standard JaCoCo XML `<counter type="LINE">`. | `--coverage-xml path/to/jacoco.xml` |
| R8 mapping | Emitted by AGP when minification is enabled: `app/build/outputs/mapping/release/mapping.txt`. ReleaseGate auto-discovers this file relative to the artifact path (bundle/release → outputs/mapping/release). | `--mapping path/to/mapping.txt` or rely on auto-discovery |
| Release approval + smoke test + rollback plan | Generate JSON in a protected job (GitHub Environment with required reviewers, GitLab protected environment, Jenkins input/manual approval) after smoke tests on the exact artifact. Include every artifact SHA-256 you pass to the gate. | `--release-evidence release-evidence.json` |
| Google Play policy evidence | Maintain `play-policy.json` from Play Console/Developer Reporting data: DEX optimization metrics (App Bundle Explorer), Android vitals, memory P90 observations, Data safety declarations, and current Developer Policy attestations (owner + reviewed_at). See [play-policy.md](play-policy.md). | `--play-policy play-policy.json` (Action input `play-policy`) |
| Play last published versionCode | Look up the current versionCode on the target Play track with your Play API/publishing helper and pass it as a baseline. | `--last-published-version-code N` (Action input `last-published-version-code`) |

ReleaseGate does not create signatures, run Gradle, or upload to Play. It evaluates the result; pair it with your existing build and Play publishing steps (Gradle Play Publisher, fastlane, `r0adkll/upload-google-play`, etc.) and run the gate before publishing.

## 10. Working with tracks and staged rollout

- Use `--track internal` (or `track = "internal"` in a staging policy) while iterating; approval binding requires the evidence JSON `track` to match the gate track.
- Use `track = "production"` with `play_aab_only = true` and `require_release_approval = true` for production candidates.
- ReleaseGate evaluates the candidate **before** upload. For post-upload staged rollout control (advance percentages on a schedule, halt on alerts), use a complementary rollout tool.

## 11. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| Exit code 2 with `Unknown key(s) in [...]` | Policy typo; run `./releasegate init --project <dir> --force` to compare with the documented template, or check [policy-reference.md](policy-reference.md). |
| `RG-ART-004` says "structural inspection" | `apksigner`/`jarsigner` was not runnable (no Java runtime or SDK on the runner). Install JDK 21 and/or Android build-tools and set `JAVA_HOME`/`ANDROID_HOME` for cryptographic verification. |
| `RG-DRF-*` rules are `SKIP` | The relevant Gradle value is computed dynamically (e.g. `versionCode` from `-P` properties, `libs.versions...get()`), or the module uses convention plugins hiding the `android {}` block. Drift checks intentionally skip instead of guessing; make the version static or rely on artifact rules. |
| A placeholder like `localhost` is flagged from a third-party library | Real finding at warning severity (`RG-SEC-003`). Remove it, narrow `security.placeholder_patterns`, lower the rule, or add a time-boxed waiver with owner/reason/expiry. |
| `--test-report` found nothing | Quote globs so the shell does not expand them; pass one pattern per `--test-report`; use `**` with `--test-report 'app/build/test-results/**/*.xml'`. |
| Play production step rejects APK | Set `gate.play_aab_only = true` and pass the `.aab`. |
| Evidence fails with "does not cover supplied artifact digest" | The artifact was rebuilt after the approval was generated. Regenerate approval evidence for the exact SHA-256 printed by the gate/report. |
| `RG-ART-016` is `SKIP` | No Play baseline is configured. Set `[android] last_published_version_code` or pass `--last-published-version-code` (Action input `last-published-version-code`) with the versionCode currently live on the target track. |
| `RG-ART-016` blocks with "not greater than the last published versionCode N" | The artifact/branch reuses a versionCode already published. Increment `versionCode` to at least `N + 1` in the app module, rebuild and rerun. |
| `RG-SRC-011` blocks an app that handles insets in an unusual way (or `RG-SRC-010` on legacy code) | The edge-to-edge checks are static heuristics (see [architecture.md §5.3](architecture.md#53-edge-to-edge-readiness)). Add/migrate to standard insets handling, downgrade the rule in `[rules]`, or add a time-boxed waiver with owner/reason/expiry. Cross-platform apps and source targetSdk < 35 skip `RG-SRC-011` automatically. |
| `RG-PLAY-002` fails with `dex_optimization` / DEX size | Uncompressed DEX exceeds 10 MB (apps) / 50 MB (games). Supply Play Console App Bundle Explorer metrics (≥ 25% each) in `play-policy.json` or reduce DEX with R8. Before 2027-02-15 this is a non-blocking warning unless `play_policy.enforce_upcoming=true` or `fail_on_warnings`. |
| `RG-PLAY-006` fails on missing/stale attestations | Every required Developer Policy Center area needs `{compliant: true, owner, reviewed_at}`; the `families` area is added for children/mixed audiences. Update `play-policy.json`, or toggle `play_policy.require_policy_attestations=false` outside production. |
| `RG-PLAY-003` flags sign-in without Restore Credentials | Integrate the Credential Manager Restore Credentials API, or for cross-platform/external auth declare `restore_credentials_integrated=true` / `restore_credentials_exemption` in `play-policy.json`. Games skip this rule. |
| `RG-PLAY-007` says ad SDKs detected but `contains_ads` is false | Align the Data safety form and `play-policy.json data_safety.contains_ads` with the ad SDKs actually packaged (e.g. AppLovin/AdMob). |
| ANSI colors in logs | Set `NO_COLOR=1` or pass `--no-color` (colors are also disabled automatically when output is not a TTY). |
