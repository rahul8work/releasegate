"""Core data model for ReleaseGate: rules, findings, waivers and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Effective severities a rule can be configured with. "off" disables a rule.
SEVERITIES = ("blocker", "warning", "info")
SEVERITY_OFF = "off"
SEVERITY_RANK = {"blocker": 0, "warning": 1, "info": 2}

STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_SKIP = "SKIP"
STATUS_WAIVED = "WAIVED"

CATEGORY_LABELS = {
    "project": "Project",
    "source": "Source",
    "drift": "Source / Artifact Drift",
    "artifact": "Artifact",
    "manifest": "Manifest",
    "signing": "Signing",
    "security": "Security",
    "privacy": "Privacy",
    "size": "Size",
    "performance": "Performance",
    "optimization": "Optimization",
    "evidence": "Evidence",
    "governance": "Governance",
    "android-policy": "Android policy",
    "ui": "UI / Edge-to-edge",
    "play-policy": "Google Play policy",
}


@dataclass(frozen=True)
class RuleDef:
    """Static metadata for a single rule (the rule catalog entry)."""

    id: str
    title: str
    category: str
    default_severity: str
    applies: str  # "source" | "artifact" | "evidence"
    summary: str
    rationale: str
    remediation: str
    config_keys: tuple[str, ...] = ()


@dataclass
class Finding:
    """One rule evaluation against the project, an artifact, or evidence."""

    rule_id: str
    title: str
    category: str
    status: str
    severity: str  # effective severity after policy [rules] overrides
    default_severity: str
    message: str
    observed: Any = None
    expected: Any = None
    location: str | None = None
    remediation: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    artifact: str | None = None
    artifact_sha256: str | None = None
    waiver: dict[str, Any] | None = None
    blocking: bool = False

    @property
    def failed(self) -> bool:
        return self.status == STATUS_FAIL

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "status": self.status,
            "severity": self.severity,
            "default_severity": self.default_severity,
            "blocking": self.blocking,
            "message": self.message,
            "observed": self.observed,
            "expected": self.expected,
            "location": self.location,
            "remediation": self.remediation,
            "details": self.details,
            "artifact": self.artifact,
            "artifact_sha256": self.artifact_sha256,
            "waiver": self.waiver,
        }


@dataclass
class Waiver:
    rule: str
    reason: str
    owner: str
    expires: str  # ISO date YYYY-MM-DD
    artifact_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "reason": self.reason,
            "owner": self.owner,
            "expires": self.expires,
            "artifact_sha256": self.artifact_sha256,
        }


@dataclass
class Report:
    """Top-level gate report consumed by all output formats."""

    tool_name: str
    tool_version: str
    generated_at: str
    decision: str  # "pass" | "blocked"
    exit_code: int
    reasons: list[str]
    track: str
    policy_path: str | None
    policy_pack_version: str
    project_path: str
    project_profile: dict[str, Any] | None
    artifacts: list[dict[str, Any]]
    concept_insights: list[str]
    findings: list[Finding]
    waivers: list[dict[str, Any]]
    disabled_rules: list[str]
    summary: dict[str, Any]
    policy_summary: dict[str, Any] = field(default_factory=dict)
    play_policy_overview: dict[str, Any] = field(default_factory=dict)
    evidence_inputs: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "tool": {"name": self.tool_name, "version": self.tool_version},
            "generated_at": self.generated_at,
            "decision": self.decision,
            "exit_code": self.exit_code,
            "reasons": self.reasons,
            "track": self.track,
            "policy": {
                "path": self.policy_path,
                "pack_version": self.policy_pack_version,
                "effective": self.policy_summary,
            },
            "project": {
                "path": self.project_path,
                "profile": self.project_profile,
            },
            "artifacts": self.artifacts,
            "concept": {"insights": self.concept_insights},
            "play_policy": self.play_policy_overview,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "waivers": self.waivers,
            "disabled_rules": self.disabled_rules,
            "evidence_inputs": self.evidence_inputs,
            "errors": self.errors,
        }
