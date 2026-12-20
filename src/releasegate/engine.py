"""Gate orchestration: inspect artifact(s), load project/evidence, run all rule groups, apply waivers, decide."""

from __future__ import annotations

import glob
import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from . import TOOL_NAME, __version__
from .artifact import ArtifactError, ScanConfig, inspect_artifact
from .checks_artifact import run_artifact_checks
from .checks_evidence import run_evidence_checks
from .checks_play import run_play_artifact_checks, run_play_global_checks
from .checks_source import DRIFT_RULE_IDS, run_drift_checks, run_source_checks
from .evidence import (
    load_play_policy_evidence,
    load_release_evidence,
    parse_coverage_reports,
    parse_junit_reports,
    inspect_mapping,
    utc_now,
)
from .model import (
    SEVERITY_OFF,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_SKIP,
    STATUS_WAIVED,
    Report,
)
from .play_policy import (
    PLAY_DEVELOPER_POLICY_URL,
    PLAY_PRODUCT_REQUIREMENTS_URL,
    PLAY_POLICY_REQUIREMENTS,
    PLAY_TARGET_API_URL,
    PLAY_TECH_QUALITY_URL,
)
from .policy import Policy, is_hex_digest, normalize_digest
from .project import build_concept_insights, facts_to_dict, load_project_context
from .rules import ARTIFACT_RULE_IDS, RULES_BY_ID
from .runtime import ArtifactResult, GateState, Recorder
from .waivers import apply_waivers


class EngineError(RuntimeError):
    """Fatal configuration or environment error (CLI exit code 2)."""


# Artifact-catalog rules evaluated per artifact (drift rules are handled separately once).
_DIRECT_ARTIFACT_RULE_IDS: tuple[str, ...] = tuple(
    rid for rid in ARTIFACT_RULE_IDS if not rid.startswith("RG-DRF-") and rid not in ("RG-ART-001", "RG-ART-009")
)


def expand_patterns(patterns: list[str]) -> list[str]:
    """Expand shell-style globs (including **) for artifact/evidence paths; keep unmatched patterns."""
    expanded: list[str] = []
    for pattern in patterns:
        if any(ch in pattern for ch in "*?["):
            matches = sorted(m for m in glob.glob(pattern, recursive=True) if os.path.isfile(m))
            if matches:
                for m in matches:
                    if m not in expanded:
                        expanded.append(m)
                continue
        if pattern not in expanded:
            expanded.append(pattern)
    return expanded


def _evidence_summary(state: GateState, raw_artifact_args: list[str]) -> dict[str, Any]:
    return {
        "test_evidence": state.test_evidence.to_dict(),
        "coverage_evidence": state.coverage_evidence.to_dict(),
        "mapping_evidence": state.mapping_evidence.to_dict(),
        "approval_evidence": state.approval_evidence.to_dict(),
        "play_policy_evidence": state.play_policy_evidence.to_dict(),
        "source_only": state.source_only,
        "requested_artifacts": [r.requested for r in state.artifact_results],
        "requested_artifact_args": list(raw_artifact_args),
    }


def run_gate(
    project_path: str | Path,
    policy: Policy,
    *,
    artifacts: list[str] | None = None,
    source_only: bool = False,
    test_reports: list[str] | None = None,
    coverage_reports: list[str] | None = None,
    mapping: str | None = None,
    release_evidence: str | None = None,
    play_policy: str | None = None,
    now: datetime | None = None,
) -> Report:
    """Run the full Android release gate and return a structured Report."""
    raw_artifact_args = list(artifacts or [])
    if source_only and raw_artifact_args:
        raise EngineError("--source-only cannot be combined with --artifact; omit one of them")
    now = now or utc_now()
    today = now.date()
    project_root = Path(project_path).expanduser().resolve()
    if not project_root.exists() or not project_root.is_dir():
        raise EngineError(f"Project path is not an existing directory: {project_root}")

    ctx = load_project_context(project_root)
    recorder = Recorder(policy)
    state = GateState(
        policy=policy, project=ctx, source_only=source_only, recorder=recorder, now=now, today=today,
    )

    # ------------------------------------------------------------------ evidence inputs
    test_paths = expand_patterns(list(test_reports or []))
    cov_paths = expand_patterns(list(coverage_reports or []))
    artifact_paths = [] if source_only else expand_patterns(raw_artifact_args)
    state.test_evidence = parse_junit_reports(test_paths)
    state.coverage_evidence = parse_coverage_reports(cov_paths)
    state.mapping_evidence = inspect_mapping(mapping, ctx.root, artifact_paths)
    state.approval_evidence = load_release_evidence(release_evidence)
    state.play_policy_evidence = load_play_policy_evidence(play_policy)

    # ------------------------------------------------------------------ artifacts
    if not source_only:
        scan_cfg = ScanConfig(
            placeholder_patterns=list(policy.security.placeholder_patterns),
            http_url_allowlist=list(policy.security.http_url_allowlist),
            extra_secret_patterns=list(policy.security.extra_secret_patterns),
        )
        for requested in artifact_paths:
            try:
                info = inspect_artifact(requested, scan_cfg)
                state.artifact_results.append(ArtifactResult(requested=requested, info=info, error=None))
            except ArtifactError as exc:
                state.artifact_results.append(ArtifactResult(requested=requested, info=None, error=str(exc)))
            except Exception as exc:  # defensive: one malformed artifact must not crash the whole gate
                state.artifact_results.append(
                    ArtifactResult(requested=requested, info=None, error=f"Unexpected inspection error: {exc}")
                )

    # ------------------------------------------------------------------ source, artifact, evidence rules
    run_source_checks(state)

    if source_only:
        recorder.skipped("RG-ART-001", "Source-only mode (--source-only); artifact checks skipped")
        for rid in _DIRECT_ARTIFACT_RULE_IDS:
            recorder.skipped(rid, "Source-only mode (--source-only); artifact check skipped")
        recorder.skipped("RG-ART-009", "Source-only mode (--source-only); artifact checks skipped")
    elif not state.artifact_results:
        if policy.gate.require_artifact:
            recorder.failed(
                "RG-ART-001",
                "No artifact supplied: pass --artifact path/to/app-release.aab (or .apk), or use --source-only for a source audit",
                expected="one readable APK or AAB artifact",
                remediation=(
                    "Build the release candidate first (e.g. ./gradlew bundleRelease) and pass its path with "
                    "--artifact. Use --source-only only for pre-build audits where artifact absence is intentional."
                ),
            )
        else:
            recorder.skipped(
                "RG-ART-001",
                "No artifact supplied and gate.require_artifact=false; artifact-only checks skipped",
            )
        for rid in _DIRECT_ARTIFACT_RULE_IDS:
            recorder.skipped(rid, "No artifact supplied; artifact check skipped")
        recorder.skipped("RG-ART-009", "No artifacts supplied to compare")
    else:
        for result in state.artifact_results:
            if result.info is None:
                recorder.failed(
                    "RG-ART-001",
                    f"Artifact could not be inspected: {result.error}",
                    observed={"requested": result.requested},
                    expected="existing, readable APK or AAB artifact",
                    location=result.requested,
                    artifact=result.requested,
                    details={"error": result.error},
                )
                for rid in _DIRECT_ARTIFACT_RULE_IDS:
                    recorder.skipped(
                        rid, "Artifact could not be inspected (see RG-ART-001)",
                        location=result.requested, artifact=result.requested,
                    )
                continue
            art = result.info
            recorder.passed(
                "RG-ART-001",
                f"Valid {art.type.upper()} artifact inspected: {art.size_mb:.2f} MiB, {art.entries_count} entries, "
                f"manifest decoded via {art.manifest_source}",
                observed={"type": art.type, "size_bytes": art.size_bytes, "entries": art.entries_count},
                expected="readable APK or AAB artifact",
                location=art.path,
                artifact=art.path,
                artifact_sha=art.sha256,
                details={
                    "sha256": art.sha256,
                    "dex_files_parsed": len(art.dex_files),
                    "dex_parse_errors": list(art.dex_parse_errors),
                    "inspection_notes": list(art.inspection_notes),
                },
            )
            run_artifact_checks(state, art)
            run_play_artifact_checks(state, art)

        readable = state.artifacts
        if len(readable) >= 2:
            keys = [(a.app_id, a.version_code, a.target_sdk) for a in readable]
            details = [
                {"path": a.path, "type": a.type, "package": a.app_id, "version_code": a.version_code,
                 "target_sdk": a.target_sdk}
                for a in readable
            ]
            if len(set(keys)) == 1:
                recorder.passed(
                    "RG-ART-009",
                    f"All {len(readable)} artifacts describe the same release (package {keys[0][0]}, "
                    f"versionCode {keys[0][1]}, targetSdk {keys[0][2]})",
                    details={"artifacts": details},
                )
            else:
                recorder.failed(
                    "RG-ART-009",
                    "Supplied artifacts describe different releases: "
                    + "; ".join(f"{d['path']} → package={d['package']} versionCode={d['version_code']} targetSdk={d['target_sdk']}" for d in details),
                    observed=details,
                    expected="identical applicationId, versionCode and targetSdk across all artifacts",
                    details={"artifacts": details},
                )
        else:
            reason = "Need at least two readable artifacts to compare" if state.artifact_results else "No readable artifacts supplied"
            recorder.skipped("RG-ART-009", reason)

    run_drift_checks(state)
    run_evidence_checks(state)
    run_play_global_checks(state)

    # ------------------------------------------------------------------ waivers + RG-EVD-006
    unwaivable = list(policy.gate.unwaivable_rules)
    outcome = apply_waivers(recorder.findings, policy.waivers, unwaivable, today)
    if outcome.issues:
        recorder.failed(
            "RG-EVD-006",
            f"{len(outcome.issues)} invalid waiver(s): " + "; ".join(outcome.issues[:3])
            + (" …" if len(outcome.issues) > 3 else ""),
            observed={"issues": outcome.issues, "valid_waivers": outcome.valid_count},
            expected="all waivers valid, unexpired, targeting waivable rules with well-formed fields",
            details={"issues": outcome.issues, "applied": outcome.applied, "valid_waivers": outcome.valid_count},
        )
    elif policy.waivers:
        recorder.passed(
            "RG-EVD-006",
            f"All {len(policy.waivers)} waiver(s) are valid and unexpired ({outcome.applied_count} failed finding(s) waived)",
            details={"valid_waivers": outcome.valid_count, "applied": outcome.applied},
        )
    else:
        recorder.passed("RG-EVD-006", "No waivers configured", details={"valid_waivers": 0, "applied": []})

    # ------------------------------------------------------------------ decision
    fail_on_warnings = policy.gate.fail_on_warnings
    for finding in recorder.findings:
        if finding.status == STATUS_FAIL:
            finding.blocking = finding.severity == "blocker" or (fail_on_warnings and finding.severity == "warning")
        else:
            finding.blocking = False

    counts = {STATUS_PASS: 0, STATUS_FAIL: 0, STATUS_SKIP: 0, STATUS_WAIVED: 0}
    severity_fail_counts = {"blocker": 0, "warning": 0, "info": 0}
    for finding in recorder.findings:
        counts[finding.status] = counts.get(finding.status, 0) + 1
        if finding.status == STATUS_FAIL and finding.severity in severity_fail_counts:
            severity_fail_counts[finding.severity] += 1
    blocking_findings = [f for f in recorder.findings if f.blocking]
    blocked = bool(blocking_findings)
    decision = "blocked" if blocked else "pass"
    exit_code = 1 if blocked else 0

    reasons: list[str] = []
    if blocked:
        n_blockers = sum(1 for f in blocking_findings if f.severity == "blocker")
        n_warnings = sum(1 for f in blocking_findings if f.severity == "warning")
        if n_blockers:
            reasons.append(f"{n_blockers} blocker-severity finding(s)")
        if n_warnings:
            reasons.append(f"{n_warnings} warning-severity finding(s) treated as blocking by fail_on_warnings")
        ids = []
        for f in blocking_findings:
            if f.rule_id not in ids:
                ids.append(f.rule_id)
        reasons.append("Blocking rules: " + ", ".join(ids))
    else:
        reasons.append("No blocking findings")
        if severity_fail_counts["warning"]:
            reasons.append(
                f"{severity_fail_counts['warning']} warning-severity finding(s) are non-blocking "
                "(fail_on_warnings is false)"
            )
        if severity_fail_counts["info"]:
            reasons.append(f"{severity_fail_counts['info']} advisory finding(s)")

    summary = {
        "total": len(recorder.findings),
        "passed": counts[STATUS_PASS],
        "failed": counts[STATUS_FAIL],
        "skipped": counts[STATUS_SKIP],
        "waived": counts[STATUS_WAIVED],
        "blocking": len(blocking_findings),
        "blockers": severity_fail_counts["blocker"],
        "warnings": severity_fail_counts["warning"],
        "info": severity_fail_counts["info"],
        "rules_evaluated": len(recorder.recorded_rule_ids),
        "rules_disabled": len(recorder.disabled_rule_ids),
        "fail_on_warnings": fail_on_warnings,
    }

    artifact_entries: list[dict[str, Any]] = []
    for result in state.artifact_results:
        if result.info is not None:
            entry = result.info.to_summary_dict()
            entry["readable"] = True
            artifact_entries.append(entry)
        else:
            artifact_entries.append({
                "path": result.requested, "readable": False, "error": result.error,
            })

    project_profile = facts_to_dict(ctx) if ctx.model.is_android_project else None
    concept_insights = build_concept_insights(ctx, state.artifacts, policy)

    report = Report(
        tool_name=TOOL_NAME,
        tool_version=__version__,
        generated_at=now.isoformat().replace("+00:00", "Z"),
        decision=decision,
        exit_code=exit_code,
        reasons=reasons,
        track=policy.gate.track,
        policy_path=policy.path,
        policy_pack_version=policy.pack_version,
        project_path=str(ctx.root),
        project_profile=project_profile,
        artifacts=artifact_entries,
        concept_insights=concept_insights,
        findings=list(recorder.findings),
        waivers=[w.to_dict() for w in policy.waivers],
        disabled_rules=list(recorder.disabled_rule_ids),
        summary=summary,
        policy_summary=policy.summary_dict(),
        play_policy_overview={
            "sources": [
                {"id": "technical_quality_requirements", "title": "Play Console technical quality requirements", "url": PLAY_TECH_QUALITY_URL},
                {"id": "product_requirements", "title": "Google Play Product Requirements (memory usage, DEX optimization)", "url": PLAY_PRODUCT_REQUIREMENTS_URL},
                {"id": "target_api_level", "title": "Google Play Target API Level policy", "url": PLAY_TARGET_API_URL},
                {"id": "developer_content_policy", "title": "Google Play Developer Policy Center", "url": PLAY_DEVELOPER_POLICY_URL},
            ],
            "requirements": [dict(r) for r in PLAY_POLICY_REQUIREMENTS],
        },
        evidence_inputs=_evidence_summary(state, raw_artifact_args),
        errors=[],
    )
    return report


def inspect_candidate(project_path: str | Path, artifacts: list[str] | None = None) -> dict[str, Any]:
    """Return the Project Concept + detailed artifact inspection without evaluating gate rules."""
    project_root = Path(project_path).expanduser().resolve()
    if not project_root.exists() or not project_root.is_dir():
        raise EngineError(f"Project path is not an existing directory: {project_root}")
    ctx = load_project_context(project_root)
    expansion = expand_patterns(list(artifacts or []))
    infos: list[Any] = []
    artifact_entries: list[dict[str, Any]] = []
    for requested in expansion:
        try:
            info = inspect_artifact(requested)
            infos.append(info)
            entry = info.to_detail_dict()
            entry["readable"] = True
            artifact_entries.append(entry)
        except ArtifactError as exc:
            artifact_entries.append({"path": requested, "readable": False, "error": str(exc)})
    insights = build_concept_insights(ctx, infos, None)
    return {
        "tool": {"name": TOOL_NAME, "version": __version__},
        "project_path": str(ctx.root),
        "project": facts_to_dict(ctx) if (ctx.model.is_android_project or ctx.has_project_markers) else None,
        "project_detected": ctx.model.is_android_project,
        "concept": {"insights": insights},
        "artifacts": artifact_entries,
    }
