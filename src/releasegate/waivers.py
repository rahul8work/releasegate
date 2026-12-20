"""Waiver validation and application to FAIL findings."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date

from .model import STATUS_FAIL, STATUS_WAIVED, Finding, Waiver
from .rules import RULES_BY_ID

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


@dataclass
class WaiverOutcome:
    valid_count: int = 0
    applied_count: int = 0
    issues: list[str] = field(default_factory=list)
    applied: list[dict] = field(default_factory=list)
    valid: list[Waiver] = field(default_factory=list)


def apply_waivers(findings: list[Finding], waivers: list[Waiver], unwaivable_rules: list[str],
                  today: date) -> WaiverOutcome:
    """Validate each waiver, suppress matching FAIL findings and return issues for RG-EVD-006.

    A waiver is valid only when:
      * rule, reason, owner and expires are non-empty strings
      * rule exists in the catalog and is not listed in gate.unwaivable_rules
      * expires is an ISO date (YYYY-MM-DD) and is not before today (UTC)
      * artifact_sha256, when present, is a 64-character hex SHA-256 digest
    Valid waivers turn matching FAIL findings into WAIVED (non-blocking) findings.
    """
    outcome = WaiverOutcome()
    unwaivable = set(unwaivable_rules)
    for idx, waiver in enumerate(waivers, start=1):
        problems: list[str] = []
        rule_id = (waiver.rule or "").strip()
        reason = (waiver.reason or "").strip()
        owner = (waiver.owner or "").strip()
        expires_raw = (waiver.expires or "").strip()
        digest = (waiver.artifact_sha256 or "").strip().lower() or None

        if not rule_id:
            problems.append("missing 'rule'")
        elif rule_id not in RULES_BY_ID:
            problems.append(f"unknown rule ID '{rule_id}'")
        if not reason:
            problems.append("missing 'reason'")
        if not owner:
            problems.append("missing 'owner'")
        if not expires_raw:
            problems.append("missing 'expires'")
        else:
            try:
                expires_date = date.fromisoformat(expires_raw)
                if expires_date < today:
                    problems.append(f"expired on {expires_raw} (today is {today.isoformat()} UTC)")
            except ValueError:
                problems.append(f"'expires' must be an ISO date YYYY-MM-DD, got '{expires_raw}'")
        if rule_id and rule_id in unwaivable:
            problems.append(f"rule {rule_id} is listed in gate.unwaivable_rules and cannot be waived")
        if digest is not None and not _HEX64.fullmatch(digest):
            problems.append("artifact_sha256 must be a 64-character SHA-256 hex digest")

        if problems:
            rule_part = f" ({rule_id})" if rule_id else ""
            outcome.issues.append(f"waiver #{idx}{rule_part}: " + "; ".join(problems))
            continue

        outcome.valid_count += 1
        outcome.valid.append(waiver)
        for finding in findings:
            if finding.status != STATUS_FAIL or finding.rule_id != rule_id:
                continue
            if digest is not None and finding.artifact_sha256 != digest:
                continue
            finding.status = STATUS_WAIVED
            finding.waiver = {
                "owner": owner,
                "reason": reason,
                "expires": expires_raw,
                "artifact_sha256": digest,
                "waiver_index": idx,
            }
            finding.blocking = False
            outcome.applied_count += 1
            outcome.applied.append({
                "rule": rule_id,
                "owner": owner,
                "reason": reason,
                "expires": expires_raw,
                "artifact": finding.artifact,
                "finding_message": finding.message,
            })
    return outcome
