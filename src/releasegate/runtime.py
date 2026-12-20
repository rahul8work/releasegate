"""Shared runtime state and the finding recorder used by check modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any

from .artifact import ArtifactInfo
from .evidence import (
    ApprovalEvidence,
    CoverageEvidence,
    MappingEvidence,
    PlayPolicyEvidence,
    TestEvidence,
)
from .model import (
    SEVERITY_OFF,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_SKIP,
    STATUS_WAIVED,
    Finding,
)
from .policy import Policy
from .project import ProjectContext
from .rules import RULES_BY_ID


@dataclass
class ArtifactResult:
    requested: str
    info: ArtifactInfo | None = None
    error: str | None = None

    @property
    def readable(self) -> bool:
        return self.info is not None


@dataclass
class GateState:
    policy: Policy
    project: ProjectContext
    source_only: bool
    artifact_results: list[ArtifactResult] = field(default_factory=list)
    test_evidence: TestEvidence = field(default_factory=TestEvidence)
    coverage_evidence: CoverageEvidence = field(default_factory=CoverageEvidence)
    mapping_evidence: MappingEvidence = field(default_factory=MappingEvidence)
    approval_evidence: ApprovalEvidence = field(default_factory=ApprovalEvidence)
    play_policy_evidence: PlayPolicyEvidence = field(default_factory=PlayPolicyEvidence)
    now: datetime | None = None
    today: date | None = None
    recorder: "Recorder | None" = None

    @property
    def artifacts(self) -> list[ArtifactInfo]:
        return [r.info for r in self.artifact_results if r.info is not None]

    @property
    def primary_artifact(self) -> ArtifactInfo | None:
        arts = self.artifacts
        return arts[0] if arts else None


class Recorder:
    """Collects findings, applies rule severity overrides and enforces one finding per scope."""

    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self.findings: list[Finding] = []
        self.recorded_rule_ids: set[str] = set()
        self.disabled_rule_ids: list[str] = []
        self._disabled_seen: set[str] = set()
        self._keys: set[tuple[str, str]] = set()

    def _emit(self, rule_id: str, status: str, message: str, *, observed: Any = None,
              expected: Any = None, location: str | None = None, details: dict[str, Any] | None = None,
              artifact: str | None = None, artifact_sha: str | None = None,
              severity_override: str | None = None, remediation: str | None = None) -> Finding | None:
        if rule_id not in RULES_BY_ID:
            raise KeyError(f"Unknown rule id {rule_id}")
        rule = RULES_BY_ID[rule_id]
        effective = self.policy.effective_severity(rule_id)
        if effective == SEVERITY_OFF:
            if rule_id not in self._disabled_seen:
                self._disabled_seen.add(rule_id)
                self.disabled_rule_ids.append(rule_id)
            return None
        key = (rule_id, artifact or "")
        if key in self._keys:
            raise RuntimeError(f"Duplicate finding emission for rule {rule_id} (artifact={artifact!r})")
        self._keys.add(key)
        self.recorded_rule_ids.add(rule_id)
        severity = severity_override or effective
        finding = Finding(
            rule_id=rule_id,
            title=rule.title,
            category=rule.category,
            status=status,
            severity=severity,
            default_severity=rule.default_severity,
            message=message,
            observed=observed,
            expected=expected,
            location=location,
            remediation=remediation if remediation is not None else rule.remediation,
            details=details or {},
            artifact=artifact,
            artifact_sha256=artifact_sha,
            waiver=None,
            blocking=False,
        )
        self.findings.append(finding)
        return finding

    def passed(self, rule_id: str, message: str, **kwargs: Any) -> Finding | None:
        return self._emit(rule_id, STATUS_PASS, message, **kwargs)

    def failed(self, rule_id: str, message: str, **kwargs: Any) -> Finding | None:
        return self._emit(rule_id, STATUS_FAIL, message, **kwargs)

    def skipped(self, rule_id: str, message: str, **kwargs: Any) -> Finding | None:
        finding = self._emit(rule_id, STATUS_SKIP, message, **kwargs)
        if finding is not None:
            finding.remediation = None
        return finding


def _unused(*args: Any) -> None:  # pragma: no cover - keep linters quiet about imports
    _ = args


def relative_location(root: Path, path: Path | str) -> str:
    try:
        return str(Path(path).resolve().relative_to(root.resolve()))
    except (ValueError, OSError):
        return str(path)


# Re-export statuses for check modules
__all__ = [
    "ArtifactResult", "GateState", "Recorder", "STATUS_FAIL", "STATUS_PASS", "STATUS_SKIP",
    "STATUS_WAIVED", "relative_location",
]
