"""Report renderers: console (ANSI), JSON, Markdown and SARIF 2.1.0."""

from __future__ import annotations

import json
import os
from collections import OrderedDict
from pathlib import Path
from typing import Any

from .model import (
    CATEGORY_LABELS,
    SEVERITY_RANK,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_SKIP,
    STATUS_WAIVED,
    Finding,
    Report,
)
from .rules import RULES, RULES_BY_ID

# ---------------------------------------------------------------------------
# ANSI helpers
# ---------------------------------------------------------------------------

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_BLUE = "\033[34m"
_CYAN = "\033[36m"


def _colorize(text: str, code: str, color: bool) -> str:
    return f"{code}{text}{_RESET}" if color else text


def _short_sha(sha: str | None, length: int = 12) -> str:
    if not sha:
        return "-"
    return sha if len(sha) <= length else sha[:length] + "…"


def _sort_failed(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.rule_id, f.artifact or ""))


def _classify(report: Report) -> dict[str, list[Finding]]:
    blocking = _sort_failed([f for f in report.findings if f.status == STATUS_FAIL and f.blocking])
    warnings = _sort_failed([f for f in report.findings if f.status == STATUS_FAIL and not f.blocking and f.severity == "warning"])
    advisory = _sort_failed([f for f in report.findings if f.status == STATUS_FAIL and not f.blocking and f.severity == "info"])
    waived = [f for f in report.findings if f.status == STATUS_WAIVED]
    passed = [f for f in report.findings if f.status == STATUS_PASS]
    skipped = [f for f in report.findings if f.status == STATUS_SKIP]
    return {
        "blocking": blocking,
        "warnings": warnings,
        "advisory": advisory,
        "waived": waived,
        "passed": passed,
        "skipped": skipped,
    }


# ---------------------------------------------------------------------------
# Console
# ---------------------------------------------------------------------------

def render_console(report: Report, *, verbose: bool = False, color: bool = False) -> str:
    lines: list[str] = []
    b = lambda s: _colorize(s, _BOLD, color)
    dim = lambda s: _colorize(s, _DIM, color)
    groups = _classify(report)

    if report.decision == "pass":
        verdict = _colorize("PASS", _GREEN + _BOLD, color)
        symbol = _colorize("✔", _GREEN, color)
    else:
        verdict = _colorize("BLOCKED", _RED + _BOLD, color)
        symbol = _colorize("✘", _RED, color)

    lines.append("")
    lines.append(f"{b('ReleaseGate')} {report.tool_version}  ·  {verdict}  {dim('(exit ' + str(report.exit_code) + ')')}")
    lines.append(dim("─" * 78))
    project_label = report.project_path
    if report.project_profile and report.project_profile.get("name"):
        project_label += f" ({report.project_profile['name']})"
    lines.append(f"  Project   {project_label}")
    lines.append(f"  Track     {report.track}   ·   Policy pack {report.policy_pack_version}"
                 + (f"   ·   Policy file {report.policy_path}" if report.policy_path else "   ·   built-in defaults"))
    if report.artifacts:
        for idx, art in enumerate(report.artifacts):
            prefix = "  Artifact  " if idx == 0 else "            "
            if art.get("readable", True):
                lines.append(
                    f"{prefix}{art['path']}  ({art['type']}, {art['size_mb']} MiB, sha256 {_short_sha(art.get('sha256'))})"
                )
            else:
                lines.append(f"{prefix}{art['path']}  " + _colorize(f"UNREADABLE: {art.get('error')}", _RED, color))
    else:
        lines.append("  Artifact  " + dim("none supplied" + (" (source-only)" if report.evidence_inputs.get("source_only") else "")))
    if report.waivers:
        lines.append(f"  Waivers   {len(report.waivers)} configured")
    lines.append("")

    if report.concept_insights:
        lines.append(b("Project concept"))
        for insight in report.concept_insights:
            lines.append("  • " + insight)
        lines.append("")

    def finding_lines(f: Finding, icon: str, icon_color: str, show_remediation: bool = True) -> None:
        sev = f.severity
        sev_color = _RED if sev == "blocker" and f.blocking else (_YELLOW if sev == "warning" else _CYAN)
        head = (
            f"  {_colorize(icon, icon_color, color)} {b(f.rule_id)}  {f.title}  "
            f"{_colorize('[' + sev + ']', sev_color, color)}"
        )
        if f.artifact and len(report.artifacts) > 1:
            head += dim(f"  ·  {Path(f.artifact).name}")
        lines.append(head)
        for msg_line in f.message.splitlines():
            lines.append("      " + msg_line)
        if f.waiver:
            lines.append(
                "      " + dim(
                    f"WAIVED by {f.waiver.get('owner')} until {f.waiver.get('expires')}: {f.waiver.get('reason')}"
                )
            )
        if show_remediation and f.remediation and not f.waiver:
            lines.append("      " + dim("Fix: " + f.remediation.replace("\n", " ")))
        if verbose and f.location:
            lines.append("      " + dim("Location: " + str(f.location)))

    lines.append(b("Findings"))
    if not any(groups[k] for k in ("blocking", "warnings", "advisory", "waived")):
        lines.append("  " + _colorize("No failed or waived findings.", _GREEN, color))
    if groups["blocking"]:
        lines.append(_colorize(f"  Blocking ({len(groups['blocking'])})", _RED + _BOLD, color))
        for f in groups["blocking"]:
            finding_lines(f, "✗", _RED, show_remediation=True)
    if groups["warnings"]:
        lines.append("")
        lines.append(_colorize(f"  Warnings — non-blocking ({len(groups['warnings'])})", _YELLOW + _BOLD, color))
        for f in groups["warnings"]:
            finding_lines(f, "!", _YELLOW, show_remediation=verbose)
    if groups["advisory"]:
        lines.append("")
        lines.append(_colorize(f"  Advisory ({len(groups['advisory'])})", _CYAN + _BOLD, color))
        for f in groups["advisory"]:
            finding_lines(f, "i", _CYAN, show_remediation=verbose)
    if groups["waived"]:
        lines.append("")
        lines.append(_colorize(f"  Waived ({len(groups['waived'])})", _YELLOW + _BOLD, color))
        for f in groups["waived"]:
            finding_lines(f, "≈", _YELLOW, show_remediation=False)
    if verbose:
        if groups["passed"]:
            lines.append("")
            lines.append(_colorize(f"  Passed ({len(groups['passed'])})", _GREEN + _BOLD, color))
            for f in groups["passed"]:
                lines.append(f"  {_colorize('✓', _GREEN, color)} {f.rule_id}  {f.title} — {f.message.splitlines()[0]}")
        if groups["skipped"]:
            lines.append("")
            lines.append(dim(f"  Skipped ({len(groups['skipped'])})"))
            for f in groups["skipped"]:
                lines.append(dim(f"  - {f.rule_id}  {f.title} — {f.message}"))
    else:
        if groups["passed"]:
            lines.append("")
            lines.append(dim("  Passed: " + ", ".join(f.rule_id for f in groups["passed"]) + f"  ({len(groups['passed'])})"))
        if groups["skipped"]:
            lines.append(dim("  Skipped: " + ", ".join(f.rule_id for f in groups["skipped"]) + f"  ({len(groups['skipped'])})"))
        if groups["passed"] or groups["skipped"]:
            lines.append(dim("  Use --verbose to list passed/skipped details."))
    if report.disabled_rules:
        lines.append(dim("  Disabled by policy: " + ", ".join(report.disabled_rules)))

    s = report.summary
    lines.append("")
    lines.append(dim("─" * 78))
    lines.append(
        f"  {b('Summary')}  {s['passed']} passed · {s['failed']} failed · {s['skipped']} skipped · {s['waived']} waived"
        f"  |  {s['rules_evaluated']} rules evaluated ({s['rules_disabled']} disabled)"
    )
    lines.append(
        f"  {b('Failed by severity')}  blockers: {s['blockers']} · warnings: {s['warnings']} · advisory: {s['info']}"
        f"  |  fail_on_warnings: {str(s['fail_on_warnings']).lower()}"
    )
    if report.decision == "pass":
        lines.append("  " + _colorize("Decision: PASS", _GREEN + _BOLD, color) + " — " + "; ".join(report.reasons))
    else:
        lines.append("  " + _colorize("Decision: BLOCKED", _RED + _BOLD, color) + " — " + "; ".join(report.reasons))
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def render_json(report: Report, *, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

def _md_escape(text: Any) -> str:
    s = "" if text is None else str(text)
    return s.replace("|", "\\|").replace("\n", "<br>")


def _md_code(value: Any) -> str:
    s = "" if value is None else str(value)
    if "`" in s:
        return "``" + s + "``"
    return "`" + s + "`"


def render_markdown(report: Report, *, verbose: bool = False) -> str:
    groups = _classify(report)
    s = report.summary
    decision_icon = "✅" if report.decision == "pass" else "⛔"
    lines: list[str] = []
    lines.append(f"# ReleaseGate report — {report.decision.upper()} {decision_icon}")
    lines.append("")
    lines.append(f"**Decision:** `{report.decision.upper()}` (exit {report.exit_code}) · **Track:** `{report.track}` · "
                 f"**Policy pack:** `{report.policy_pack_version}` · **Generated:** {report.generated_at}")
    if report.policy_path:
        lines.append(f"**Policy:** `{report.policy_path}`")
    lines.append(f"**Reasons:** " + "; ".join(report.reasons))
    lines.append("")
    if report.artifacts:
        lines.append("| Artifact | Type | Size | Package | Version | min/target SDK | SHA-256 | Signing |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for art in report.artifacts:
            if not art.get("readable", True):
                lines.append(f"| `{_md_escape(art.get('path'))}` | — | — | — | — | — | — | ❌ {_md_escape(art.get('error'))} |")
                continue
            signing = art.get("signing", {})
            if signing.get("verified") is True:
                sign_txt = f"verified ({signing.get('verification_tool')}; {', '.join(signing.get('schemes') or [])})"
            elif signing.get("verified") is False:
                sign_txt = "invalid/unsigned"
            elif signing.get("present"):
                sign_txt = "structural only"
            else:
                sign_txt = "unsigned/unknown"
            lines.append(
                f"| `{_md_escape(art.get('path'))}` | {art.get('type')} | {art.get('size_mb')} MiB | "
                f"`{_md_escape(art.get('package'))}` | {_md_escape(art.get('version_name'))} ({art.get('version_code')}) | "
                f"{art.get('min_sdk')}/{art.get('target_sdk')} | `{_short_sha(art.get('sha256'), 16)}` | {_md_escape(sign_txt)} |"
            )
        lines.append("")
    if report.concept_insights:
        lines.append("## Project concept")
        lines.append("")
        for insight in report.concept_insights:
            lines.append(f"- {insight}")
        lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Passed | Failed | Skipped | Waived | Blocking | Blockers | Warnings | Advisory | Rules evaluated |")
    lines.append("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    lines.append(
        f"| {s['passed']} | {s['failed']} | {s['skipped']} | {s['waived']} | {s['blocking']} | {s['blockers']} | "
        f"{s['warnings']} | {s['info']} | {s['rules_evaluated']} (disabled: {s['rules_disabled']}) |"
    )
    lines.append("")

    def section(title: str, items: list[Finding], show_waiver: bool = False) -> None:
        if not items:
            return
        lines.append(f"## {title} ({len(items)})")
        lines.append("")
        lines.append("| Rule | Title | Severity | Message | Fix / Waiver |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in items:
            if show_waiver and f.waiver:
                tail = f"WAIVED by {f.waiver.get('owner')} until {f.waiver.get('expires')}: {f.waiver.get('reason')}"
            else:
                tail = f.remediation or ""
            lines.append(
                f"| `{f.rule_id}` | {_md_escape(f.title)} | {f.severity} | {_md_escape(f.message)} | {_md_escape(tail)} |"
            )
        lines.append("")

    section("Blocking findings", groups["blocking"])
    section("Warnings (non-blocking)", groups["warnings"])
    section("Advisory findings", groups["advisory"])
    section("Waived findings", groups["waived"], show_waiver=True)

    if groups["skipped"]:
        lines.append("<details><summary>Skipped rules (" + str(len(groups["skipped"])) + ")</summary>")
        lines.append("")
        lines.append("| Rule | Message |")
        lines.append("| --- | --- |")
        for f in groups["skipped"]:
            lines.append(f"| `{f.rule_id}` | {_md_escape(f.message)} |")
        lines.append("")
        lines.append("</details>")
        lines.append("")
    if verbose and groups["passed"]:
        lines.append("<details open><summary>Passed rules (" + str(len(groups["passed"])) + ")</summary>")
        lines.append("")
        lines.append("| Rule | Title | Result |")
        lines.append("| --- | --- | --- |")
        for f in groups["passed"]:
            lines.append(f"| `{f.rule_id}` | {_md_escape(f.title)} | {_md_escape(f.message)} |")
        lines.append("")
        lines.append("</details>")
        lines.append("")
    if report.disabled_rules:
        lines.append("Disabled by policy: " + ", ".join(f"`{r}`" for r in report.disabled_rules))
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------

_SARIF_LEVEL = {"blocker": "error", "warning": "warning", "info": "note"}


def _sarif_uri(location: str | None, project_path: str) -> str:
    if not location:
        return Path(project_path).as_posix()
    loc = str(location)
    try:
        p = Path(loc)
        if p.is_absolute():
            return p.as_posix()
    except OSError:
        pass
    return loc.replace("\\", "/")


def render_sarif(report: Report) -> str:
    included_statuses = {STATUS_FAIL, STATUS_WAIVED}
    findings = [f for f in report.findings if f.status in included_statuses]
    # Deterministic ordering: failed before waived, blockers first, then rule id.
    findings.sort(key=lambda f: (0 if f.status == STATUS_FAIL else 1, SEVERITY_RANK.get(f.severity, 9), f.rule_id, f.artifact or ""))
    used_rule_ids: list[str] = []
    for f in findings:
        if f.rule_id not in used_rule_ids:
            used_rule_ids.append(f.rule_id)

    rules_payload: list[dict[str, Any]] = []
    for rule_id in used_rule_ids:
        r = RULES_BY_ID[rule_id]
        effective = report.policy_summary.get("rule_overrides", {}).get(rule_id, r.default_severity)
        if effective == "off":
            effective = r.default_severity
        rules_payload.append({
            "id": r.id,
            "name": r.title.replace(" ", ""),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": f"{r.summary} {r.rationale}"},
            "help": {
                "text": f"{r.remediation} (Category: {CATEGORY_LABELS.get(r.category, r.category)}; policy keys: {', '.join(r.config_keys) or 'none'})",
                "markdown": f"**Why it matters:** {r.rationale}\n\n**Remediation:** {r.remediation}",
            },
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(effective, "warning")},
            "properties": {
                "category": r.category,
                "defaultSeverity": r.default_severity,
                "appliesTo": r.applies,
            },
        })

    results: list[dict[str, Any]] = []
    for f in findings:
        uri = _sarif_uri(f.location, report.project_path)
        msg = f.message
        if f.artifact and f.artifact not in msg:
            msg = f"[{Path(f.artifact).name}] {msg}"
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "ruleIndex": used_rule_ids.index(f.rule_id),
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                },
            }],
            "properties": {
                "status": f.status,
                "blocking": f.blocking,
                "severity": f.severity,
                "category": f.category,
                "artifact": f.artifact,
                "artifactSha256": f.artifact_sha256,
                "observed": f.observed,
                "expected": f.expected,
                "remediation": f.remediation,
            },
        }
        if f.status == STATUS_WAIVED and f.waiver:
            result["suppressions"] = [{
                "kind": "external",
                "status": "accepted",
                "justification": f"Waived by {f.waiver.get('owner')} until {f.waiver.get('expires')}: {f.waiver.get('reason')}",
            }]
        results.append(result)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": report.tool_name,
                    "version": report.tool_version,
                    "semanticVersion": report.tool_version,
                    "informationUri": "https://github.com/your-org/releasegate",
                    "rules": rules_payload,
                },
            },
            "automationDetails": {"id": f"releasegate/{report.track}"},
            "invocations": [{
                "executionSuccessful": True,
                "exitCode": report.exit_code,
                "properties": {"decision": report.decision},
            }],
            "properties": {
                "decision": report.decision,
                "track": report.track,
                "policyPackVersion": report.policy_pack_version,
                "summary": report.summary,
                "reasons": report.reasons,
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
