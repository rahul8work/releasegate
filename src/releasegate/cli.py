"""Command-line interface for ReleaseGate."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import TOOL_NAME, __version__
from .engine import EngineError, inspect_candidate, run_gate
from .model import CATEGORY_LABELS
from .policy import Policy, PolicyError, clone_policy, load_policy, render_default_policy
from .report import render_console, render_json, render_markdown, render_sarif
from .rules import RULES, RULES_BY_ID, rules_markdown

EXIT_OK = 0
EXIT_BLOCKED = 1
EXIT_ERROR = 2


def _colors_enabled(args: argparse.Namespace, stream: Any = None) -> bool:
    stream = stream or sys.stdout
    if getattr(args, "no_color", False):
        return False
    if os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def _write_output(text: str, output: str | None, *, quiet_notice: bool = False) -> None:
    if output in (None, "-"):
        sys.stdout.write(text)
        return
    path = Path(output).expanduser()
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if not quiet_notice:
        sys.stderr.write(f"releasegate: report written to {path}\n")


def _resolve_policy(args: argparse.Namespace) -> Policy:
    project = Path(getattr(args, "project", ".")).expanduser()
    policy: Policy
    if getattr(args, "no_policy", False):
        policy = Policy()
    elif getattr(args, "policy", None):
        policy = load_policy(args.policy)
    else:
        auto = None
        for name in ("releasegate.toml", "releasegate.json"):
            candidate = project / name
            if candidate.is_file():
                auto = candidate
                break
        policy = load_policy(auto) if auto is not None else Policy()
    policy = clone_policy(policy)
    if getattr(args, "track", None):
        policy.gate.track = args.track
    if getattr(args, "fail_on_warnings", False):
        policy.gate.fail_on_warnings = True
    if getattr(args, "last_published_version_code", None) is not None:
        value = args.last_published_version_code
        if value < 0 or value > 2_100_000_000:
            raise PolicyError("--last-published-version-code must be between 0 and 2100000000")
        policy.android.last_published_version_code = value
    return policy


# ---------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------

def _cmd_check(args: argparse.Namespace) -> int:
    policy = _resolve_policy(args)
    report = run_gate(
        project_path=args.project,
        policy=policy,
        artifacts=list(args.artifact or []),
        source_only=bool(args.source_only),
        test_reports=list(args.test_report or []),
        coverage_reports=list(args.coverage_xml or []),
        mapping=args.mapping,
        release_evidence=args.release_evidence,
        play_policy=args.play_policy,
    )
    output = args.output or "-"
    if args.format == "json":
        text = render_json(report)
    elif args.format == "markdown":
        text = render_markdown(report, verbose=bool(args.verbose))
    elif args.format == "sarif":
        text = render_sarif(report)
    else:
        color = _colors_enabled(args) and output == "-"
        text = render_console(report, verbose=bool(args.verbose), color=color)
        if output not in (None, "-") and not text.endswith("\n"):
            text += "\n"
    if output not in (None, "-"):
        _write_output(text, output, quiet_notice=False)
        sys.stderr.write(
            f"releasegate: {report.decision.upper()} (exit {report.exit_code}) — "
            f"{report.summary['blockers']} blocker(s), {report.summary['warnings']} warning(s), "
            f"{report.summary['info']} advisory\n"
        )
    else:
        sys.stdout.write(text)
    return report.exit_code


# ---------------------------------------------------------------------------
# inspect
# ---------------------------------------------------------------------------

def _render_inspect_console(data: dict[str, Any], *, color: bool = False) -> str:
    use_color = color
    bold = (lambda s: f"\033[1m{s}\033[0m") if use_color else (lambda s: s)
    dim = (lambda s: f"\033[2m{s}\033[0m") if use_color else (lambda s: s)
    lines: list[str] = []
    lines.append("")
    lines.append(f"{bold('ReleaseGate')} {data['tool']['version']}  ·  INSPECT")
    lines.append(dim("─" * 78))
    lines.append(f"  Project  {data['project_path']}")
    lines.append("")
    project = data.get("project")
    lines.append(bold("Project concept"))
    for insight in data.get("concept", {}).get("insights", []):
        lines.append("  • " + insight)
    if not data.get("concept", {}).get("insights"):
        lines.append("  (none)")
    lines.append("")
    if project:
        lines.append(bold("Source model"))
        lines.append(
            f"  Android project: {project.get('is_android_project')} · kind: {project.get('kind_label')} · "
            f"languages: {', '.join(project.get('languages') or []) or '-'}"
        )
        lines.append(
            f"  AGP: {project.get('agp_version') or '?'} · Kotlin: {project.get('kotlin_version') or '?'} · "
            f"Gradle wrapper: {project.get('gradle_wrapper', {}).get('version') or '?'} "
            f"(pinned={project.get('gradle_wrapper', {}).get('pinned')})"
        )
        lines.append(f"  Stack: {', '.join(project.get('stack') or []) or '-'}")
        for module in project.get("app_modules", []):
            rel = module.get("release", {})
            lines.append(f"  {bold('App module')} {module.get('path')} [{module.get('type')}]  ({module.get('directory')})")
            lines.append(
                f"    namespace={module.get('namespace')} · applicationId={module.get('application_id')} · "
                f"version={module.get('version_name')} ({module.get('version_code')}) · "
                f"SDK min/target/compile={module.get('min_sdk')}/{module.get('target_sdk')}/{module.get('compile_sdk')}"
            )
            lines.append(
                f"    flavors={module.get('flavors') or 'none'} · buildTypes={module.get('build_types') or 'default'} · "
                f"signingConfigs={module.get('signing_configs') or 'none'}"
            )
            lines.append(
                f"    release: minify={rel.get('minify')} debuggable={rel.get('debuggable')} "
                f"shrinkResources={rel.get('shrink_resources')} debugSigning={rel.get('uses_debug_signing')} "
                f"signingConfig={rel.get('signing_config')}"
            )
            if module.get("notes"):
                for note in module["notes"]:
                    lines.append(dim("    note: " + note))
        if project.get("library_modules"):
            lines.append("  Library/feature modules: " + ", ".join(
                f"{m.get('path')} [{m.get('type')}]" for m in project["library_modules"]
            ))
        tests = project.get("tests", {})
        lines.append(
            f"  Tests: {tests.get('unit_files', 0)} unit file(s) · {tests.get('instrumented_files', 0)} instrumented file(s) · "
            f"frameworks: {', '.join(tests.get('frameworks') or []) or '-'}"
        )
        lines.append(
            f"  Baseline profile configured: {project.get('baseline_profile_configured')} "
            + (f"({', '.join(project.get('baseline_profile_evidence') or [])})" if project.get("baseline_profile_configured") else "")
        )
        lines.append(
            f"  WebView usage: {project.get('uses_webview')} · native code: {project.get('has_native_code')} · "
            f"CI: {', '.join(project.get('ci_files') or []) or 'none detected'}"
        )
        lines.append(
            f"  Source permissions: {', '.join(project.get('source_permissions') or []) or 'none'}"
        )
        for note in project.get("notes") or []:
            lines.append(dim("  note: " + note))
        lines.append("")
    for art in data.get("artifacts", []):
        lines.append(bold("Artifact"))
        if not art.get("readable", True):
            lines.append(f"  {art.get('path')}  ERROR: {art.get('error')}")
            lines.append("")
            continue
        lines.append(f"  {art['path']}  ({art['type']}, {art['size_mb']} MiB, sha256 {art['sha256']})")
        lines.append(
            f"  package={art.get('package')} · version={art.get('version_name')} ({art.get('version_code')}) · "
            f"SDK min/target/compile={art.get('min_sdk')}/{art.get('target_sdk')}/{art.get('compile_sdk')} · "
            f"framework={art.get('framework')} · compose={art.get('compose')}"
        )
        lines.append(
            f"  DEX files={len(art.get('dex_files') or [])} · classes={art.get('class_count')} · "
            f"methods={art.get('method_count')} · strings={art.get('string_count')} · "
            f"app-package classes={art.get('app_class_count')} · feature modules={art.get('feature_modules') or 'none'}"
        )
        lines.append(
            f"  ABIs={', '.join(art.get('abis') or []) or 'none'} · native libs={art.get('native_libs_count', 0)} · "
            f"baseline profile packaged={art.get('baseline_profile_packaged')} · "
            f"trackers={', '.join((art.get('trackers') or {}).keys()) or 'none'}"
        )
        signing = art.get("signing", {})
        lines.append(
            f"  Signing: verified={signing.get('verified')} tool={signing.get('verification_tool')} "
            f"present={signing.get('present')} schemes={signing.get('schemes')}"
            + (f" error={signing.get('verification_error')}" if signing.get("verification_error") else "")
        )
        for cert in signing.get("certs", []):
            lines.append(f"    signer: {cert.get('subject')} · SHA-256 {cert.get('sha256')} · debug={cert.get('is_debug')}")
        for nlib in art.get("native_libs") or []:
            lines.append(
                f"    lib: {(nlib.get('module') + '/') if nlib.get('module') else ''}{nlib.get('abi')}/{nlib.get('name')} "
                f"· ELF p_align={[hex(a) for a in nlib.get('load_aligns') or []]} · zip_stored={nlib.get('stored')} "
                f"· zip_aligned_16k={nlib.get('zip_aligned_16k')} · aligned={nlib.get('aligned')}"
            )
        if art.get("debug_libs"):
            lines.append(f"  Debug/test libs packaged: {', '.join(sorted(art['debug_libs']))}")
        if art.get("prohibited_files"):
            lines.append(f"  Prohibited files: {', '.join(art['prohibited_files'])}")
        lines.append(
            f"  String scan: secrets={art.get('secret_count', 0)} · http URLs={art.get('http_url_count', 0)} · "
            f"placeholders={art.get('placeholder_count', 0)} · text assets scanned={art.get('scanned_text_files', 0)}"
        )
        for hit in (art.get("secrets") or [])[:5]:
            lines.append(f"    secret: {hit.get('pattern')} · {hit.get('value')} · {hit.get('source')}")
        for hit in (art.get("http_urls") or [])[:5]:
            lines.append(f"    http: {hit.get('url')} · {hit.get('source')}")
        for hit in (art.get("placeholders") or [])[:5]:
            lines.append(f"    placeholder: {hit.get('pattern')} ×{hit.get('occurrences')} · {hit.get('source')}")
        for note in art.get("inspection_notes") or []:
            lines.append(dim("  note: " + note))
        lines.append("")
    return "\n".join(lines)


def _cmd_inspect(args: argparse.Namespace) -> int:
    data = inspect_candidate(args.project, list(args.artifact or []))
    output = args.output or "-"
    if args.format == "json":
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    else:
        text = _render_inspect_console(data, color=_colors_enabled(args) and output == "-")
    if output in (None, "-"):
        sys.stdout.write(text)
    else:
        _write_output(text, output)
    return EXIT_OK


# ---------------------------------------------------------------------------
# rules
# ---------------------------------------------------------------------------

def _rule_json(rule: Any, policy: Policy) -> dict[str, Any]:
    return {
        "id": rule.id,
        "title": rule.title,
        "category": rule.category,
        "default_severity": rule.default_severity,
        "effective_severity": policy.effective_severity(rule.id),
        "applies_to": rule.applies,
        "summary": rule.summary,
        "rationale": rule.rationale,
        "remediation": rule.remediation,
        "config_keys": list(rule.config_keys),
    }


def _cmd_rules(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy) if args.policy else Policy()
    selected = list(RULES)
    if args.category:
        selected = [r for r in selected if r.category == args.category]
    if args.rule_id:
        if args.rule_id not in RULES_BY_ID:
            raise EngineError(f"Unknown rule ID: {args.rule_id}")
        selected = [RULES_BY_ID[args.rule_id]]

    if args.format == "json":
        payload = [_rule_json(r, policy) for r in selected]
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return EXIT_OK
    if args.format == "markdown" and not args.rule_id and not args.category:
        sys.stdout.write(rules_markdown() + "\n")
        return EXIT_OK

    lines: list[str] = []
    if len(selected) == 1 and args.rule_id:
        r = selected[0]
        effective = policy.effective_severity(r.id)
        lines.append(f"{r.id} — {r.title}")
        lines.append("=" * (len(r.id) + 3 + len(r.title)))
        lines.append(f"Category:        {r.category} ({CATEGORY_LABELS.get(r.category, r.category)})")
        lines.append(f"Applies to:      {r.applies}")
        lines.append(f"Severity:        {effective}" + (f" (default {r.default_severity})" if effective != r.default_severity else " (default)"))
        if r.config_keys:
            lines.append("Policy keys:     " + ", ".join(r.config_keys))
        lines.append("")
        lines.append("Summary:     " + r.summary)
        lines.append("")
        lines.append("Why it matters: " + r.rationale)
        lines.append("")
        lines.append("Remediation: " + r.remediation)
        sys.stdout.write("\n".join(lines) + "\n")
        return EXIT_OK

    id_w = max(len(r.id) for r in selected) if selected else 5
    lines.append(f"{'RULE':<{id_w}}  {'SEVERITY':<10} {'DEFAULT':<8} {'APPLIES':<9} {'CATEGORY':<14} TITLE")
    lines.append("-" * (id_w + 2 + 10 + 1 + 8 + 1 + 9 + 1 + 14 + 1 + 40))
    for r in selected:
        effective = policy.effective_severity(r.id)
        sev_txt = effective if effective == r.default_severity else f"{effective}*"
        lines.append(
            f"{r.id:<{id_w}}  {sev_txt:<10} {r.default_severity:<8} {r.applies:<9} {r.category:<14} {r.title}"
        )
    lines.append("")
    lines.append(f"{len(selected)} rule(s). * = overridden by policy. Run `releasegate rules <RULE_ID>` for details.")
    sys.stdout.write("\n".join(lines) + "\n")
    return EXIT_OK


# ---------------------------------------------------------------------------
# init
# ---------------------------------------------------------------------------

def _cmd_init(args: argparse.Namespace) -> int:
    project = Path(args.project).expanduser()
    if not project.exists() or not project.is_dir():
        raise EngineError(f"Project directory does not exist: {project}")
    target = project / "releasegate.toml"
    if target.exists() and not args.force:
        raise EngineError(f"{target} already exists (use --force to overwrite)")
    target.write_text(render_default_policy(), encoding="utf-8")
    sys.stdout.write(
        f"Created {target}\n\n"
        "Next steps:\n"
        "  1. Review and customise policy values (thresholds, permissions, blocked SDKs, evidence requirements).\n"
        "  2. Build a release artifact and run:\n"
        f"       releasegate check --project {args.project} --artifact app/build/outputs/bundle/release/app-release.aab\n"
        "  3. For production, enable evidence checks in [evidence] and pass --test-report / --coverage-xml /\n"
        "     --mapping / --release-evidence from CI.\n"
    )
    return EXIT_OK


# ---------------------------------------------------------------------------
# argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="releasegate",
        description=(
            f"{TOOL_NAME} {__version__} — a context-aware Android release gate for CI/CD: "
            "static Gradle project concept analysis, APK/AAB inspection (manifest, signing, DEX, native libs, "
            "secrets, trackers), policy enforcement, evidence binding and CI reports."
        ),
        epilog=(
            "Examples:\n"
            "  releasegate init --project .\n"
            "  releasegate inspect --project . --artifact app/build/outputs/bundle/release/app-release.aab\n"
            "  releasegate check --project . --artifact app/build/outputs/bundle/release/app-release.aab\n"
            "  releasegate check --project . --artifact app-release.aab --format markdown --output release-gate.md\n"
            "  releasegate rules RG-MAN-011\n"
            "Exit codes: 0 = PASS, 1 = BLOCKED, 2 = usage/policy/internal error.\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    # check
    p_check = sub.add_parser(
        "check",
        help="Run the release gate against a project and APK/AAB artifact(s)",
        description="Run the release gate: source concept checks, artifact inspection checks, drift checks, evidence checks and waivers.",
    )
    p_check.add_argument("--project", default=".", help="Gradle project root (default: .)")
    p_check.add_argument("--policy", default=None, help="Policy file (TOML/JSON). Default: releasegate.toml in project if present, else built-in defaults")
    p_check.add_argument("--no-policy", action="store_true", help="Ignore project policy file and use built-in defaults")
    p_check.add_argument("--artifact", action="append", default=[], metavar="PATH", help="Release APK/AAB path or glob; repeatable (APK+AAB can be passed together)")
    p_check.add_argument("--source-only", action="store_true", help="Audit project source only; skip all artifact checks (no --artifact)")
    p_check.add_argument("--test-report", action="append", default=[], metavar="PATH", help="JUnit XML test report path/glob; repeatable (enables RG-EVD-001)")
    p_check.add_argument("--coverage-xml", action="append", default=[], metavar="PATH", help="JaCoCo XML coverage report path/glob; repeatable (enables RG-EVD-002)")
    p_check.add_argument("--mapping", default=None, metavar="PATH", help="R8/ProGuard mapping.txt (default: auto-discover from build outputs)")
    p_check.add_argument("--release-evidence", default=None, metavar="PATH", help="Release approval JSON (approver, approved_at, track, artifact_sha256, smoke_tests, rollback_plan)")
    p_check.add_argument("--play-policy", default=None, metavar="PATH", help="Google Play policy evidence JSON: attestations, data_safety, dex_optimization, vitals, memory_usage, app_type, has_user_sign_in")
    p_check.add_argument("--format", choices=("console", "json", "markdown", "sarif"), default="console", help="Report format (default: console)")
    p_check.add_argument("--output", default="-", metavar="PATH", help="Write report to PATH instead of stdout (default: -)")
    p_check.add_argument("--track", choices=("internal", "alpha", "beta", "production"), default=None, help="Override gate.track from policy")
    p_check.add_argument("--last-published-version-code", type=int, default=None, metavar="N", help="Latest versionCode already published on the target track (e.g. from Play); RG-ART-016 fails unless the artifact versionCode is greater. Overrides android.last_published_version_code")
    p_check.add_argument("--fail-on-warnings", action="store_true", help="Treat warning-severity failures as blocking (overrides policy)")
    p_check.add_argument("--verbose", action="store_true", help="Show passed/skipped rule details and remediation for warnings")
    p_check.add_argument("--no-color", action="store_true", help="Disable ANSI colors in console output")
    p_check.set_defaults(func=_cmd_check)

    # inspect
    p_inspect = sub.add_parser(
        "inspect",
        help="Show project concept and detailed artifact inspection without gating",
        description="Analyse the project concept and inspect artifacts (manifest, signing, DEX, native libs, strings, SDK inventory) without passing or blocking.",
    )
    p_inspect.add_argument("--project", default=".", help="Gradle project root (default: .)")
    p_inspect.add_argument("--artifact", action="append", default=[], metavar="PATH", help="APK/AAB path or glob; repeatable")
    p_inspect.add_argument("--format", choices=("console", "json"), default="console", help="Output format (default: console)")
    p_inspect.add_argument("--output", default="-", metavar="PATH", help="Write output to PATH instead of stdout")
    p_inspect.add_argument("--no-color", action="store_true", help="Disable ANSI colors in console output")
    p_inspect.set_defaults(func=_cmd_inspect)

    # rules
    p_rules = sub.add_parser(
        "rules",
        help="List or explain rules in the catalog",
        description="Show the built-in rule catalog, optionally with effective severities from a policy file, or explain one rule.",
    )
    p_rules.add_argument("rule_id", nargs="?", default=None, help="Show detailed documentation for one rule ID (e.g. RG-MAN-011)")
    p_rules.add_argument("--policy", default=None, help="Policy file used to compute effective severities")
    p_rules.add_argument("--category", default=None, help="Filter rules by category (e.g. manifest, signing, security, evidence)")
    p_rules.add_argument("--format", choices=("table", "markdown", "json"), default="table", help="Output format (default: table)")
    p_rules.set_defaults(func=_cmd_rules)

    # init
    p_init = sub.add_parser(
        "init",
        help="Create a commented releasegate.toml policy template in a project",
        description="Write a fully commented releasegate.toml with all defaults and customization points.",
    )
    p_init.add_argument("--project", default=".", help="Project directory (default: .)")
    p_init.add_argument("--force", action="store_true", help="Overwrite an existing releasegate.toml")
    p_init.set_defaults(func=_cmd_init)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_OK
    try:
        return int(args.func(args))
    except (PolicyError, EngineError) as exc:
        sys.stderr.write(f"releasegate: error: {exc}\n")
        return EXIT_ERROR
    except BrokenPipeError:  # e.g. `releasegate ... | head`
        try:
            sys.stdout.close()
        except Exception:
            pass
        return EXIT_OK
    except KeyboardInterrupt:
        sys.stderr.write("releasegate: interrupted\n")
        return 130
    except Exception as exc:  # pragma: no cover - defensive CLI boundary
        if os.environ.get("RELEASEGATE_DEBUG"):
            raise
        sys.stderr.write(f"releasegate: internal error: {type(exc).__name__}: {exc}\n")
        sys.stderr.write("Set RELEASEGATE_DEBUG=1 to show a traceback.\n")
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
