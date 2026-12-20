# ReleaseGate documentation

| Document | Contents |
| --- | --- |
| [Rule catalog](rules.md) | All 63 built-in rules: default severity, scope, summary, rationale, remediation and policy keys. Generated from `src/releasegate/rules.py`. |
| [Google Play policy checks](play-policy.md) | `RG-PLAY-001..007` mapped to Google Play technical quality requirements, Product Requirements, Target API Level and the Developer Policy Center; official threshold tables and dates; `[play_policy]` config; `play-policy.json` evidence schema; automated vs evidence checks; limitations. |
| [Policy reference](policy-reference.md) | Every policy key and default, policy discovery/validation, rule overrides, waiver semantics, `[play_policy]` keys, evidence schemas (JUnit, JaCoCo, mapping, release approval, `play-policy.json`) and track behaviour. |
| [CI/CD integration](ci-integration.md) | Exit-code contract, runner requirements, environment variables, GitHub Actions composite action, GitLab/Jenkins examples, evidence recipes, pipeline layout, troubleshooting. |
| [Architecture and design](architecture.md) | Pipeline, Python modules, static Gradle model, source concept analysis, artifact parsers (AXML, proto XML, DEX, signing, ELF, scans), rule engine, decisions, report contracts, adding a rule, limitations. |
| [Upstream GitHub sample](upstream-sample.md) | Provenance and build steps for the real APK/AAB artifacts, demo result matrix, synthetic fixtures. |

Start with the [README](../README.md) for quick start and an overview.
