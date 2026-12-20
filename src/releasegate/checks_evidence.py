"""Evidence and governance checks (RG-EVD-001..005); RG-EVD-006 is emitted by the engine after waivers are applied."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from .evidence import parse_iso_utc
from .policy import is_hex_digest, normalize_digest
from .runtime import GateState


def run_evidence_checks(state: GateState) -> None:
    rec = state.recorder
    assert rec is not None
    policy = state.policy

    # ------------------------------------------------------------------ RG-EVD-001
    tests = state.test_evidence
    if not tests.provided:
        if policy.evidence.require_test_report:
            rec.failed(
                "RG-EVD-001",
                "evidence.require_test_report is true, but no JUnit XML report was supplied via --test-report",
                expected="one or more JUnit XML reports with zero failures/errors",
            )
        else:
            rec.skipped(
                "RG-EVD-001",
                "No --test-report supplied and evidence.require_test_report is false; test evidence not enforced",
            )
    elif tests.parse_errors:
        rec.failed(
            "RG-EVD-001",
            "Test evidence could not be parsed: " + "; ".join(tests.parse_errors[:3]),
            details=tests.to_dict(),
        )
    elif tests.tests == 0:
        rec.failed(
            "RG-EVD-001",
            "Supplied JUnit XML report(s) contain zero test cases; empty test evidence cannot prove release quality",
            observed={"tests": 0}, expected="at least one executed test case", details=tests.to_dict(),
        )
    elif tests.failed_cases or tests.failures or tests.errors:
        rec.failed(
            "RG-EVD-001",
            f"Test evidence reports failures: {tests.failures} failure(s), {tests.errors} error(s) "
            f"out of {tests.tests} test(s)",
            observed={"tests": tests.tests, "failures": tests.failures, "errors": tests.errors,
                      "failed_cases": tests.failed_cases, "paths": tests.paths},
            expected="zero test failures and zero errors",
            details=tests.to_dict(),
        )
    else:
        rec.passed(
            "RG-EVD-001",
            f"Test evidence passed: {tests.tests} test(s) in {tests.suites} suite(s), "
            f"{tests.skipped} skipped, 0 failures, 0 errors",
            observed={"tests": tests.tests, "failures": 0, "errors": 0, "skipped": tests.skipped},
            details=tests.to_dict(),
        )

    # ------------------------------------------------------------------ RG-EVD-002
    cov = state.coverage_evidence
    threshold = policy.evidence.min_coverage_percent
    if not cov.provided:
        if policy.evidence.require_coverage:
            rec.failed(
                "RG-EVD-002",
                "evidence.require_coverage is true, but no JaCoCo XML coverage report was supplied via --coverage-xml",
                expected=f"JaCoCo XML report with line coverage >= {threshold}%",
            )
        else:
            rec.skipped(
                "RG-EVD-002",
                "No --coverage-xml supplied and evidence.require_coverage is false; coverage threshold not enforced",
            )
    elif cov.parse_errors:
        rec.failed(
            "RG-EVD-002",
            "Coverage evidence could not be parsed: " + "; ".join(cov.parse_errors[:3]),
            details=cov.to_dict(),
        )
    elif cov.line_percent is None:
        rec.failed(
            "RG-EVD-002",
            "Coverage report contains no executable LINE counter data",
            details=cov.to_dict(),
        )
    elif cov.line_percent + 1e-9 < threshold:
        rec.failed(
            "RG-EVD-002",
            f"Line coverage {cov.line_percent:.2f}% is below the required {threshold}%",
            observed=round(cov.line_percent, 2), expected=f">= {threshold}%",
            details=cov.to_dict(),
        )
    else:
        rec.passed(
            "RG-EVD-002",
            f"Line coverage {cov.line_percent:.2f}% meets the required {threshold}% "
            f"({cov.line_covered} covered, {cov.line_missed} missed)",
            observed=round(cov.line_percent, 2), expected=f">= {threshold}%",
            details=cov.to_dict(),
        )

    # ------------------------------------------------------------------ RG-EVD-003
    mapping = state.mapping_evidence
    required_mapping = policy.evidence.require_mapping
    if mapping.valid:
        rec.passed(
            "RG-EVD-003",
            f"R8 mapping archived ({mapping.source or 'file'}): {mapping.path} "
            f"({mapping.class_mappings} class mappings, {mapping.size_bytes} bytes)",
            observed={"path": mapping.path, "class_mappings": mapping.class_mappings},
            details=mapping.to_dict(),
        )
    elif required_mapping or mapping.source == "explicit":
        rec.failed(
            "RG-EVD-003",
            mapping.error or "Required R8 mapping file is missing or invalid",
            observed=mapping.to_dict(),
            expected="non-empty R8/ProGuard mapping.txt with class mappings",
            details=mapping.to_dict(),
        )
    else:
        rec.skipped(
            "RG-EVD-003",
            "No R8 mapping was supplied via --mapping or discovered in build outputs, and evidence.require_mapping is false",
            details=mapping.to_dict(),
        )

    # ------------------------------------------------------------------ RG-EVD-004 / 005
    approval = state.approval_evidence
    required_approval = policy.evidence.require_release_approval
    art_digests = [a.sha256 for a in state.artifacts]
    now = state.now
    assert now is not None
    max_age = timedelta(hours=policy.evidence.approval_max_age_hours)

    if not approval.provided and not required_approval:
        rec.skipped(
            "RG-EVD-004",
            "evidence.require_release_approval is false and no --release-evidence was supplied; approval check skipped",
        )
        rec.skipped(
            "RG-EVD-005",
            "evidence.require_release_approval is false and no --release-evidence was supplied; smoke/rollback evidence check skipped",
        )
        return

    if approval.parse_error or approval.data is None:
        rec.failed(
            "RG-EVD-004",
            "Release approval evidence is missing or unreadable: "
            + (approval.parse_error or "no --release-evidence JSON supplied"),
            observed={"path": approval.path, "parse_error": approval.parse_error},
            expected="readable release-evidence JSON bound to artifact SHA-256 digests",
        )
        rec.skipped(
            "RG-EVD-005",
            "No readable release-evidence JSON available; smoke-test and rollback evidence could not be validated",
        )
        return

    data: dict[str, Any] = approval.data
    issues: list[str] = []
    if data.get("schema") != 1:
        issues.append(f"schema must be 1 (got {data.get('schema')!r})")
    approver = data.get("approver")
    if not isinstance(approver, str) or not approver.strip():
        issues.append("approver must be a non-empty string identifying the accountable person")
    approved_at = parse_iso_utc(data.get("approved_at"))
    if approved_at is None:
        issues.append("approved_at must be an ISO-8601 timestamp with timezone (e.g. 2026-12-19T08:00:00Z)")
    else:
        if approved_at > now + timedelta(minutes=5):
            issues.append(f"approved_at {data.get('approved_at')} is in the future")
        elif now - approved_at > max_age:
            age_h = (now - approved_at).total_seconds() / 3600.0
            issues.append(
                f"approval is stale: {age_h:.1f}h old, maximum allowed is {policy.evidence.approval_max_age_hours}h"
            )
    track = data.get("track")
    if not isinstance(track, str) or track != policy.gate.track:
        issues.append(f"track must match gate.track '{policy.gate.track}' (got {track!r})")
    raw_hashes = data.get("artifact_sha256")
    if isinstance(raw_hashes, str):
        hash_list = [raw_hashes]
    elif isinstance(raw_hashes, list):
        hash_list = [h for h in raw_hashes if isinstance(h, str)]
        if len(hash_list) != len(raw_hashes):
            issues.append("artifact_sha256 list contains non-string entries")
    else:
        hash_list = []
        issues.append("artifact_sha256 must be a SHA-256 hex string or a list of them")
    normalized_hashes: set[str] = set()
    for h in hash_list:
        if not is_hex_digest(h):
            issues.append(f"artifact_sha256 entry {h!r} is not a valid SHA-256 hex digest")
        else:
            normalized_hashes.add(normalize_digest(h))
    if not art_digests:
        issues.append("no readable artifacts are available to bind the approval to")
    else:
        for d in art_digests:
            if d not in normalized_hashes:
                issues.append(
                    f"approval artifact_sha256 does not cover supplied artifact digest {d} ({d[:16]}…)"
                )

    if issues:
        rec.failed(
            "RG-EVD-004",
            "Release approval evidence is not valid: " + "; ".join(issues[:4]),
            observed={
                "approver": approver, "approved_at": data.get("approved_at"), "track": track,
                "artifact_sha256": hash_list, "issues": issues,
            },
            expected=(
                f"schema=1, named approver, approved_at within {policy.evidence.approval_max_age_hours}h, "
                f"track='{policy.gate.track}', artifact_sha256 covering all {len(art_digests)} artifact digest(s)"
            ),
            details={"issues": issues, "evidence_path": approval.path},
        )
    else:
        rec.passed(
            "RG-EVD-004",
            f"Release approved by {approver.strip()} at {data.get('approved_at')} for track '{track}', bound to "
            f"{len(art_digests)} artifact digest(s)",
            observed={
                "approver": approver.strip(), "approved_at": data.get("approved_at"), "track": track,
                "artifact_sha256": sorted(normalized_hashes),
            },
            details={"evidence_path": approval.path},
        )

    # RG-EVD-005 smoke tests + rollback plan
    issues5: list[str] = []
    smoke = data.get("smoke_tests")
    if not isinstance(smoke, dict):
        issues5.append("smoke_tests must be an object with passed, performed_at and by")
    else:
        if smoke.get("passed") is not True:
            issues5.append(f"smoke_tests.passed must be true (got {smoke.get('passed')!r})")
        smoke_at = parse_iso_utc(smoke.get("performed_at"))
        if smoke_at is None:
            issues5.append("smoke_tests.performed_at must be an ISO-8601 timestamp with timezone")
        else:
            if smoke_at > now + timedelta(minutes=5):
                issues5.append("smoke_tests.performed_at is in the future")
            elif now - smoke_at > max_age:
                age_h = (now - smoke_at).total_seconds() / 3600.0
                issues5.append(f"smoke test is stale: {age_h:.1f}h old, maximum allowed is {policy.evidence.approval_max_age_hours}h")
        by = smoke.get("by")
        if not isinstance(by, str) or not by.strip():
            issues5.append("smoke_tests.by must identify who performed the smoke test")
    rollback = data.get("rollback_plan")
    if not isinstance(rollback, str) or len(rollback.strip()) < 10:
        issues5.append("rollback_plan must be a non-empty documented plan (at least 10 characters)")
    if issues5:
        rec.failed(
            "RG-EVD-005",
            "Smoke-test/rollback evidence is not valid: " + "; ".join(issues5[:4]),
            observed={"smoke_tests": smoke, "rollback_plan": rollback, "issues": issues5},
            expected="passing recent smoke test with performer/timestamp and a concrete rollback plan",
            details={"issues": issues5, "evidence_path": approval.path},
        )
    else:
        rec.passed(
            "RG-EVD-005",
            f"Smoke test passed (by {smoke.get('by').strip()} at {smoke.get('performed_at')}) and rollback plan is documented",
            observed={"smoke_tests": smoke, "rollback_plan": rollback},
            details={"evidence_path": approval.path},
        )
