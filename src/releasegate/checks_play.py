"""Google Play policy / product requirement checks (RG-PLAY-001..007).

See play_policy.py for sources, enforcement dates, attestation areas and threshold tables.
"""

from __future__ import annotations

from datetime import date
from typing import Any
from urllib.parse import urlparse

from .artifact import ArtifactInfo
from .evidence import parse_iso_date
from .play_policy import (
    ATTESTATION_AREAS,
    BITMAP_LIMITS_MB,
    BLOCK_STORE_INTEGRATION_CUTOFF,
    DEX_METRIC_KEYS,
    DEX_OPTIMIZATION_EFFECTIVE_DATE,
    MEMORY_APP_STATES,
    MEMORY_OPTIMIZATION_EFFECTIVE_DATE,
    MEMORY_RAM_TIERS,
    PLAY_DEVELOPER_POLICY_URL,
    PLAY_PRODUCT_REQUIREMENTS_URL,
    PLAY_RESTORE_CREDENTIALS_DOC_URL,
    PLAY_TECH_QUALITY_URL,
    ZERO_TAP_SIGN_IN_EFFECTIVE_DATE,
    memory_bitmap_limit_mb,
    memory_rss_limit_mb,
    required_attestation_areas,
)
from .runtime import GateState


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _valid_https_url(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        parsed = urlparse(value.strip())
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    if parsed.hostname.lower() in ("localhost", "127.0.0.1", "0.0.0.0", "10.0.2.2", "::1"):
        return False
    return True


def _artifact_kwargs(art: ArtifactInfo) -> dict[str, Any]:
    return {"artifact": art.path, "artifact_sha": art.sha256, "location": art.path}


def _upcoming_severity(state: GateState, rule_id: str, effective_date: date) -> str | None:
    """Dynamic severity for upcoming requirements.

    Explicit [rules] overrides always win (return None so Recorder uses the policy value).
    Otherwise failures are warnings before the effective date (or blockers when
    play_policy.enforce_upcoming=true) and blockers from the effective date onward.
    """
    if rule_id in state.policy.rule_overrides:
        return None
    today = state.today or date.today()
    enforced = today >= effective_date or state.policy.play_policy.enforce_upcoming
    return "blocker" if enforced else "warning"


def _enforcement_note(state: GateState, effective_date: date) -> tuple[bool, str]:
    today = state.today or date.today()
    pp = state.policy.play_policy
    if today >= effective_date:
        return True, f"enforced since {effective_date.isoformat()}"
    if pp.enforce_upcoming:
        return True, f"upcoming requirement effective {effective_date.isoformat()} (treated as blocking by play_policy.enforce_upcoming=true)"
    return False, f"upcoming requirement effective {effective_date.isoformat()} (warning severity until then; set play_policy.enforce_upcoming=true to block early)"


def _effective_app_type(state: GateState) -> tuple[str, str | None]:
    pp = state.policy.play_policy
    ev = state.play_policy_evidence
    if ev.valid and ev.data is not None and "app_type" in ev.data:
        value = ev.data.get("app_type")
        if value in ("app", "game"):
            return value, None
        return pp.app_type, f"play-policy app_type must be 'app' or 'game' (got {value!r})"
    return pp.app_type, None


def _source_minify_state(state: GateState) -> list[dict[str, Any]]:
    model = state.project.model
    if not model.is_android_project:
        return []
    out: list[dict[str, Any]] = []
    for module in model.app_modules:
        if module.android_found:
            out.append({"module": module.path, "minify": module.release.minify, "resolved": module.release.resolved})
    return out


# ---------------------------------------------------------------------------
# Artifact-scoped Play checks
# ---------------------------------------------------------------------------

def run_play_artifact_checks(state: GateState, art: ArtifactInfo) -> None:
    rec = state.recorder
    assert rec is not None
    ak = _artifact_kwargs(art)
    pp = state.policy.play_policy
    ev = state.play_policy_evidence
    ev_ak = {**ak, "location": ev.path or art.path}
    today = state.today or date.today()

    # ------------------------------------------------------------------ RG-PLAY-001
    abis = set(art.abis)
    if not art.native_libs:
        rec.passed(
            "RG-PLAY-001",
            "No native libraries are packaged; the Google Play 64-bit requirement is not applicable",
            observed={"abis": []},
            expected="no native code, or 64-bit libraries for every 32-bit ABI",
            details={"policy": {"source": "Google Play technical quality requirements: 64-bit support", "url": PLAY_TECH_QUALITY_URL}},
            **ak,
        )
    else:
        missing: list[str] = []
        if "armeabi-v7a" in abis and "arm64-v8a" not in abis:
            missing.append("arm64-v8a (required alongside armeabi-v7a)")
        if "x86" in abis and "x86_64" not in abis:
            missing.append("x86_64 (required alongside x86)")
        if missing:
            rec.failed(
                "RG-PLAY-001",
                f"Artifact has 32-bit native libraries without matching 64-bit ABI(s): {', '.join(missing)} "
                f"(packaged ABIs: {', '.join(sorted(abis))})",
                observed={"abis": sorted(abis), "native_libs": len(art.native_libs)},
                expected="arm64-v8a for armeabi-v7a and x86_64 for x86 (or no 32-bit native libraries)",
                details={"policy": {"source": "Google Play technical quality requirements: 64-bit support", "url": PLAY_TECH_QUALITY_URL}},
                **ak,
            )
        else:
            rec.passed(
                "RG-PLAY-001",
                f"Native libraries satisfy the Google Play 64-bit requirement for packaged ABI(s): {', '.join(sorted(abis))}",
                observed={"abis": sorted(abis)},
                expected="64-bit ABI present for every packaged 32-bit ABI",
                details={"policy": {"source": "Google Play technical quality requirements: 64-bit support", "url": PLAY_TECH_QUALITY_URL}},
                **ak,
            )

    # ------------------------------------------------------------------ RG-PLAY-002
    app_type, app_type_error = _effective_app_type(state)
    if app_type_error:
        rec.failed(
            "RG-PLAY-002",
            f"Invalid play-policy evidence: {app_type_error}",
            observed=ev.to_dict(),
            expected="play-policy.json app_type is 'app' or 'game'",
            **ev_ak,
        )
    else:
        threshold_mb = pp.dex_threshold_mb_app if app_type == "app" else pp.dex_threshold_mb_game
        dex_mb = art.dex_uncompressed_bytes / (1024 * 1024)
        enforced, enforcement_note = _enforcement_note(state, DEX_OPTIMIZATION_EFFECTIVE_DATE)
        upcoming_sev = _upcoming_severity(state, "RG-PLAY-002", DEX_OPTIMIZATION_EFFECTIVE_DATE)
        policy_meta = {
            "source": "Google Play Product Requirements: DEX code optimization",
            "url": PLAY_PRODUCT_REQUIREMENTS_URL,
            "effective_date": DEX_OPTIMIZATION_EFFECTIVE_DATE.isoformat(),
            "enforced": enforced,
        }
        base_details = {
            "policy": policy_meta,
            "app_type": app_type,
            "dex_size_mb": round(dex_mb, 2),
            "threshold_mb": threshold_mb,
            "min_metric_percent": pp.dex_min_metric_percent,
        }
        if dex_mb <= threshold_mb + 1e-9:
            rec.passed(
                "RG-PLAY-002",
                f"Uncompressed DEX size {dex_mb:.2f} MiB is within the {threshold_mb:g} MB threshold for {app_type}s; "
                "DEX code optimization metrics are not required (enforcement date "
                f"{DEX_OPTIMIZATION_EFFECTIVE_DATE.isoformat()})",
                observed={"dex_size_mb": round(dex_mb, 2)},
                expected=f"<= {threshold_mb:g} MB or >= {pp.dex_min_metric_percent:g}% optimization/shrinking/obfuscation coverage",
                details=base_details, **ak,
            )
        elif ev.provided and ev.parse_error:
            rec.failed(
                "RG-PLAY-002",
                f"Uncompressed DEX size {dex_mb:.2f} MiB exceeds the {threshold_mb:g} MB threshold for {app_type}s, "
                f"and play-policy evidence is unreadable: {ev.parse_error}",
                observed={"dex_size_mb": round(dex_mb, 2), "evidence_error": ev.parse_error},
                expected="valid play-policy.json dex_optimization metrics (or reduce DEX below threshold)",
                details=base_details, **ev_ak,
            )
        else:
            metrics = ev.data.get("dex_optimization") if (ev.valid and ev.data is not None) else None
            min_pct = pp.dex_min_metric_percent
            if not isinstance(metrics, dict):
                minify_state = _source_minify_state(state)
                minify_note = ""
                disabled = [m["module"] for m in minify_state if m["resolved"] and m["minify"] is False]
                if disabled:
                    minify_note = f"; source release minification is disabled in {', '.join(disabled)}"
                rec.failed(
                    "RG-PLAY-002",
                    f"Uncompressed DEX size {dex_mb:.2f} MiB exceeds the {threshold_mb:g} MB threshold for {app_type}s "
                    f"and no Play DEX optimization metrics were supplied (dex_optimization in play-policy.json){minify_note}. "
                    f"Minimum {min_pct:g}% coverage is required across applicable metrics; {enforcement_note}",
                    observed={"dex_size_mb": round(dex_mb, 2), "dex_bytes": art.dex_uncompressed_bytes,
                              "metrics": None, "source_minify": minify_state},
                    expected=f"uncompressed DEX <= {threshold_mb:g} MB or >= {min_pct:g}% for obfuscation/optimization/shrinking metrics in play-policy.json",
                    severity_override=upcoming_sev,
                    details={**base_details, "enforcement": enforcement_note, "source_minify": minify_state},
                    remediation=(
                        f"Enable R8 minification/shrinking, then record Play Console App Bundle Explorer metrics "
                        f"(obfuscation_percent, optimization_percent, shrinking_percent >= {min_pct:g}%) in play-policy.json "
                        f"dex_optimization. This is an upcoming Google Play requirement effective "
                        f"{DEX_OPTIMIZATION_EFFECTIVE_DATE.isoformat()}."
                    ),
                    **ak,
                )
            else:
                parsed: dict[str, float] = {}
                issues: list[str] = []
                for key in DEX_METRIC_KEYS:
                    if key in metrics and metrics[key] is not None:
                        val = _as_number(metrics[key])
                        if val is None or val < 0 or val > 100:
                            issues.append(f"{key} must be a number between 0 and 100 (got {metrics[key]!r})")
                        else:
                            parsed[key] = val
                if not issues and not parsed:
                    issues.append("no obfuscation_percent, optimization_percent or shrinking_percent values supplied")
                if issues:
                    rec.failed(
                        "RG-PLAY-002",
                        "Invalid play-policy.json dex_optimization metrics: " + "; ".join(issues),
                        observed={"dex_size_mb": round(dex_mb, 2), "dex_optimization": metrics, "issues": issues},
                        expected=f"numeric percentages 0-100 for {', '.join(DEX_METRIC_KEYS)}",
                        details={**base_details, "issues": issues}, **ev_ak,
                    )
                else:
                    failing = {k: v for k, v in parsed.items() if v + 1e-9 < min_pct}
                    if failing:
                        desc = ", ".join(f"{k}={v:g}% (<{min_pct:g}%)" for k, v in sorted(failing.items()))
                        rec.failed(
                            "RG-PLAY-002",
                            f"DEX code optimization metrics are below the {min_pct:g}% minimum for DEX size "
                            f"{dex_mb:.2f} MiB ({app_type} threshold {threshold_mb:g} MB): {desc}; {enforcement_note}",
                            observed={"dex_size_mb": round(dex_mb, 2), "metrics": parsed, "failing": failing},
                            expected=f">= {min_pct:g}% for each supplied metric ({', '.join(DEX_METRIC_KEYS)})",
                            severity_override=upcoming_sev,
                            details={**base_details, "enforcement": enforcement_note, "metrics": parsed},
                            **ak,
                        )
                    else:
                        summary = ", ".join(f"{k}={v:g}%" for k, v in sorted(parsed.items()))
                        rec.passed(
                            "RG-PLAY-002",
                            f"DEX code optimization meets the {min_pct:g}% minimum for {len(parsed)} supplied metric(s) "
                            f"({summary}); DEX size {dex_mb:.2f} MiB ({app_type} threshold {threshold_mb:g} MB, "
                            f"{enforcement_note})",
                            observed={"dex_size_mb": round(dex_mb, 2), "metrics": parsed},
                            expected=f">= {min_pct:g}% for each supplied metric",
                            details={**base_details, "enforcement": enforcement_note, "metrics": parsed},
                            **ak,
                        )

    # ------------------------------------------------------------------ RG-PLAY-007
    ds_kw = {**ak, "location": ev.path or art.path}
    if ev.provided and ev.parse_error:
        rec.failed(
            "RG-PLAY-007",
            f"Play policy evidence could not be parsed: {ev.parse_error}",
            observed=ev.to_dict(), expected="valid play-policy.json with data_safety declarations",
            **ds_kw,
        )
        return
    data = ev.data if (ev.valid and ev.data is not None) else None
    if data is None:
        if pp.require_data_safety:
            rec.failed(
                "RG-PLAY-007",
                "play_policy.require_data_safety is true, but no play-policy.json with data_safety declarations was supplied",
                expected="play-policy.json data_safety: completed, privacy_policy_url, contains_ads and (for sign-in apps) account deletion fields",
                **ak,
            )
        else:
            rec.skipped(
                "RG-PLAY-007",
                "No --play-policy supplied and play_policy.require_data_safety is false; Data safety declaration consistency not enforced",
                **ak,
            )
        return
    ds = data.get("data_safety")
    if ds is None:
        if pp.require_data_safety:
            rec.failed(
                "RG-PLAY-007",
                "play_policy.require_data_safety is true, but play-policy.json has no data_safety object",
                observed={"top_level_keys": sorted(data.keys())},
                expected="data_safety declarations in play-policy.json",
                **ds_kw,
            )
        else:
            rec.skipped(
                "RG-PLAY-007",
                "play-policy.json has no data_safety object and play_policy.require_data_safety is false; declaration consistency not evaluated",
                **ak,
            )
        return
    if not isinstance(ds, dict):
        rec.failed(
            "RG-PLAY-007",
            "Invalid play-policy.json data_safety: must be an object",
            observed={"data_safety": ds}, expected="data_safety object",
            details={"policy": {"source": "Google Play User Data / Data safety policy", "url": ATTESTATION_AREAS["user_data_privacy"]["url"]}},
            **ds_kw,
        )
        return

    issues: list[str] = []
    if ds.get("completed") is not True:
        issues.append(f"data_safety.completed must be true (got {ds.get('completed')!r})")
    if not _valid_https_url(ds.get("privacy_policy_url")):
        issues.append("data_safety.privacy_policy_url must be a valid https:// URL (non-localhost)")
    contains_ads = ds.get("contains_ads")
    if not isinstance(contains_ads, bool):
        issues.append(f"data_safety.contains_ads must be true or false (got {contains_ads!r})")
    ad_keys = sorted(
        {k for k, v in art.trackers.items() if v.get("category") == "ads"}
        | {k for k, v in state.project.facts.trackers_from_deps.items() if v.get("category") == "ads"}
    )
    if isinstance(contains_ads, bool) and ad_keys and contains_ads is not True:
        issues.append(f"ad SDKs detected ({', '.join(ad_keys)}) but data_safety.contains_ads is not true")
    declared_signin = data.get("has_user_sign_in")
    if declared_signin is not None and not isinstance(declared_signin, bool):
        issues.append(f"has_user_sign_in must be true or false (got {declared_signin!r})")
    sign_in = declared_signin if isinstance(declared_signin, bool) else bool(state.project.facts.auth_signals)
    if sign_in:
        if ds.get("account_deletion_in_app") is not True:
            issues.append("user sign-in/accounts present but data_safety.account_deletion_in_app is not true")
        if not _valid_https_url(ds.get("account_deletion_web_url")):
            issues.append("user sign-in/accounts present but data_safety.account_deletion_web_url is not a valid https:// URL")
    target_audience = data.get("target_audience")
    if target_audience is not None and target_audience not in ("general", "children", "mixed"):
        issues.append(f"target_audience must be 'general', 'children' or 'mixed' (got {target_audience!r})")
    policy_meta = {
        "source": "Google Play User Data, Data safety and account deletion policy",
        "url": ATTESTATION_AREAS["user_data_privacy"]["url"],
    }
    if issues:
        rec.failed(
            "RG-PLAY-007",
            f"{len(issues)} Data safety declaration issue(s): " + "; ".join(issues[:4]),
            observed={"issues": issues, "data_safety": ds, "ad_sdks_detected": ad_keys, "has_user_sign_in": sign_in},
            expected="completed=true, HTTPS privacy_policy_url, contains_ads consistent with ad SDKs, and in-app + web account deletion for sign-in apps",
            details={"policy": policy_meta, "issues": issues, "ad_sdks_detected": ad_keys},
            **ds_kw,
        )
    else:
        rec.passed(
            "RG-PLAY-007",
            "Data safety declarations are complete and consistent: completed=true, HTTPS privacy policy, "
            f"contains_ads={str(contains_ads).lower()} (ad SDKs detected: {', '.join(ad_keys) or 'none'})"
            + (", account deletion in-app + web declared" if sign_in else ""),
            observed={"contains_ads": contains_ads, "ad_sdks_detected": ad_keys, "has_user_sign_in": sign_in},
            expected="completed=true, HTTPS privacy_policy_url, contains_ads consistent with detected ad SDKs",
            details={"policy": policy_meta, "ad_sdks_detected": ad_keys},
            **ds_kw,
        )


# ---------------------------------------------------------------------------
# Global (source + evidence) Play checks
# ---------------------------------------------------------------------------

def run_play_global_checks(state: GateState) -> None:
    rec = state.recorder
    assert rec is not None
    pp = state.policy.play_policy
    ev = state.play_policy_evidence
    today = state.today or date.today()
    ev_kwargs: dict[str, Any] = {"location": ev.path} if ev.path else {}
    data = ev.data if (ev.valid and ev.data is not None) else None

    # ------------------------------------------------------------------ RG-PLAY-003
    zero_tap_enforced, zero_tap_note = _enforcement_note(state, ZERO_TAP_SIGN_IN_EFFECTIVE_DATE)
    zero_tap_sev = _upcoming_severity(state, "RG-PLAY-003", ZERO_TAP_SIGN_IN_EFFECTIVE_DATE)
    zero_tap_policy = {
        "source": "Google Play technical quality requirements: Zero-Tap Sign-In restoration",
        "url": PLAY_TECH_QUALITY_URL,
        "effective_date": ZERO_TAP_SIGN_IN_EFFECTIVE_DATE.isoformat(),
        "docs": PLAY_RESTORE_CREDENTIALS_DOC_URL,
        "enforced": zero_tap_enforced,
    }
    if ev.provided and ev.parse_error:
        rec.failed(
            "RG-PLAY-003",
            f"Play policy evidence could not be parsed: {ev.parse_error}",
            observed=ev.to_dict(), expected="valid play-policy.json (or omit it when not required)",
            details={"policy": zero_tap_policy}, **ev_kwargs,
        )
    else:
        app_type, app_type_error = _effective_app_type(state)
        if app_type_error:
            rec.failed("RG-PLAY-003", f"Invalid play-policy evidence: {app_type_error}",
                       observed=ev.to_dict(), expected="play-policy.json app_type is 'app' or 'game'", details={"policy": zero_tap_policy})
        elif app_type == "game":
            rec.skipped(
                "RG-PLAY-003",
                "Games are currently out of scope for the Zero-Tap Sign-In restoration requirement",
                details={"policy": zero_tap_policy, "app_type": app_type},
            )
        else:
            facts = state.project.facts
            declared = data.get("has_user_sign_in") if data is not None else None
            if isinstance(declared, bool):
                has_sign_in = declared
                basis = "play-policy.json has_user_sign_in"
            elif declared is not None:
                has_sign_in = bool(facts.auth_signals)
                basis = "source/dependency sign-in signals (declared has_user_sign_in invalid)"
            else:
                has_sign_in = bool(facts.auth_signals)
                basis = "source/dependency sign-in signals" if has_sign_in else "no sign-in signals detected or declared"
            if declared is not None and not isinstance(declared, bool):
                rec.failed(
                    "RG-PLAY-003",
                    f"Invalid play-policy evidence: has_user_sign_in must be true or false (got {declared!r})",
                    observed={"has_user_sign_in": declared}, expected="boolean has_user_sign_in",
                    details={"policy": zero_tap_policy}, **ev_kwargs,
                )
            elif not has_sign_in:
                rec.skipped(
                    "RG-PLAY-003",
                    "No user sign-in detected or declared; the Zero-Tap Sign-In restoration requirement does not apply "
                    "(declare has_user_sign_in=true in play-policy.json for cross-platform or externally provided auth)",
                    details={"policy": zero_tap_policy, "basis": basis},
                )
            else:
                exemption = data.get("restore_credentials_exemption") if data is not None else None
                if exemption is not None:
                    ex_issues: list[str] = []
                    if not isinstance(exemption, dict):
                        ex_issues.append("restore_credentials_exemption must be an object")
                    else:
                        etype = exemption.get("type")
                        reason = exemption.get("reason")
                        if etype not in ("block_store", "regulatory"):
                            ex_issues.append("type must be 'block_store' or 'regulatory'")
                        if not isinstance(reason, str) or not reason.strip():
                            ex_issues.append("reason must explain the exemption")
                        if etype == "block_store":
                            raw_date = exemption.get("integrated_at") or exemption.get("production_date")
                            integrated = parse_iso_date(raw_date)
                            if integrated is None:
                                ex_issues.append("block_store exemption requires integrated_at as YYYY-MM-DD")
                            elif integrated > BLOCK_STORE_INTEGRATION_CUTOFF:
                                ex_issues.append(
                                    f"block_store integrated_at {integrated.isoformat()} is after the "
                                    f"{BLOCK_STORE_INTEGRATION_CUTOFF.isoformat()} cutoff"
                                )
                            elif not facts.block_store_signals:
                                ex_issues.append("block_store exemption declared but no Block Store integration signals were found in source/dependencies")
                    if ex_issues:
                        rec.failed(
                            "RG-PLAY-003",
                            "Restore Credentials exemption is invalid: " + "; ".join(ex_issues[:3]),
                            observed=exemption,
                            expected="valid block_store exemption (integrated_at <= 2026-09-30, Block Store signals present) or regulatory exemption with reason",
                            details={"policy": zero_tap_policy, "issues": ex_issues, "block_store_signals": facts.block_store_signals},
                            **ev_kwargs,
                        )
                    else:
                        rec.passed(
                            "RG-PLAY-003",
                            f"Zero-Tap Sign-In restoration requirement exempted ({exemption.get('type')}): {str(exemption.get('reason')).strip()}",
                            observed=exemption,
                            details={"policy": zero_tap_policy, "basis": basis},
                            **ev_kwargs,
                        )
                else:
                    declared_integrated = data.get("restore_credentials_integrated") if data is not None else None
                    if declared_integrated is not None and not isinstance(declared_integrated, bool):
                        rec.failed(
                            "RG-PLAY-003",
                            f"Invalid play-policy evidence: restore_credentials_integrated must be true or false (got {declared_integrated!r})",
                            observed={"restore_credentials_integrated": declared_integrated},
                            expected="boolean restore_credentials_integrated",
                            details={"policy": zero_tap_policy}, **ev_kwargs,
                        )
                    elif facts.restore_credential_signals or declared_integrated is True:
                        sources = facts.restore_credential_signals[:3] if facts.restore_credential_signals else []
                        if declared_integrated is True:
                            sources.append("play-policy.json restore_credentials_integrated=true")
                        rec.passed(
                            "RG-PLAY-003",
                            "Zero-Tap Sign-In restoration supported: Restore Credentials integration detected ("
                            + ", ".join(sources[:4]) + f"); {zero_tap_note}",
                            observed={"restore_credentials_signals": sources, "basis": basis},
                            expected="Restore Credentials API integration for sign-in apps",
                            details={"policy": zero_tap_policy, "basis": basis,
                                     "auth_signals": facts.auth_signals[:8], "block_store_signals": facts.block_store_signals},
                            **ev_kwargs,
                        )
                    else:
                        rec.failed(
                            "RG-PLAY-003",
                            f"App supports user sign-in ({basis}) but no Restore Credentials API integration was detected; "
                            "from 2027-04-01 apps with sign-in must support Zero-Tap Sign-In restoration across device setup "
                            f"and backup ({zero_tap_note})",
                            observed={"has_user_sign_in": True, "basis": basis, "auth_signals": facts.auth_signals[:8],
                                      "restore_credential_signals": [], "effective_date": ZERO_TAP_SIGN_IN_EFFECTIVE_DATE.isoformat()},
                            expected="Restore Credentials API usage (CreateRestoreCredentialRequest / RestoreCredential) or a valid exemption in play-policy.json",
                            severity_override=zero_tap_sev,
                            details={"policy": zero_tap_policy, "basis": basis, "auth_signals": facts.auth_signals,
                                     "block_store_signals": facts.block_store_signals, "enforcement": zero_tap_note},
                            remediation=(
                                "Integrate the Android Restore Credentials API from Credential Manager: create a restore key on "
                                "app startup and after sign-in, delete it on sign-out, and test device-to-device/cloud restore. "
                                "Federated login or passkeys alone do not satisfy Zero-Tap Sign-In. For cross-platform apps set "
                                "restore_credentials_integrated=true in play-policy.json when bridged, or declare a valid "
                                "restore_credentials_exemption (block_store before 2026-09-30 or regulatory). "
                                f"Docs: {PLAY_RESTORE_CREDENTIALS_DOC_URL}"
                            ),
                            **ev_kwargs,
                        )

    # ------------------------------------------------------------------ RG-PLAY-004
    vitals_policy = {
        "source": "Google Play technical quality requirements: Core vitals and stability",
        "url": PLAY_TECH_QUALITY_URL,
    }
    if ev.provided and ev.parse_error:
        rec.failed(
            "RG-PLAY-004",
            f"Play policy evidence could not be parsed: {ev.parse_error}",
            observed=ev.to_dict(), expected="valid play-policy.json with vitals metrics (or omit when not required)",
            details={"policy": vitals_policy}, **ev_kwargs,
        )
    else:
        vitals = data.get("vitals") if data is not None else None
        if vitals is None:
            if pp.require_vitals:
                rec.failed(
                    "RG-PLAY-004",
                    "play_policy.require_vitals is true, but play-policy.json has no vitals metrics",
                    expected="vitals: user_perceived_crash_rate_percent, user_perceived_anr_rate_percent, excessive_partial_wake_lock_rate_percent",
                    details={"policy": vitals_policy}, **ev_kwargs,
                )
            else:
                rec.skipped(
                    "RG-PLAY-004",
                    "No Play Android vitals metrics supplied (play-policy.json vitals); bad-behavior thresholds not evaluated "
                    "(set play_policy.require_vitals=true to make them mandatory)",
                    details={"policy": vitals_policy},
                )
        elif not isinstance(vitals, dict):
            rec.failed(
                "RG-PLAY-004",
                "Invalid play-policy.json vitals: must be an object with metric percentages",
                observed={"vitals": vitals}, expected="vitals metrics object",
                details={"policy": vitals_policy}, **ev_kwargs,
            )
        else:
            metric_specs: list[tuple[str, str, float]] = [
                ("user_perceived_crash_rate_percent", "user-perceived crash rate", pp.max_user_perceived_crash_rate),
                ("user_perceived_anr_rate_percent", "user-perceived ANR rate", pp.max_user_perceived_anr_rate),
                ("excessive_partial_wake_lock_rate_percent", "excessive partial wake lock rate", pp.max_excessive_partial_wake_lock_rate),
            ]
            evaluated: dict[str, dict[str, Any]] = {}
            issues: list[str] = []
            violations: list[str] = []
            for key, label, limit in metric_specs:
                if key not in vitals or vitals[key] is None:
                    continue
                val = _as_number(vitals[key])
                if val is None or val < 0 or val > 100:
                    issues.append(f"{key} must be a number between 0 and 100 (got {vitals[key]!r})")
                    continue
                evaluated[key] = {"label": label, "value_percent": val, "threshold_percent": limit}
                if val > limit + 1e-9:
                    violations.append(f"{label} {val:g}% exceeds threshold {limit:g}%")
            if "observed_over_days" in vitals and vitals["observed_over_days"] is not None:
                days = _as_number(vitals["observed_over_days"])
                if days is None or days <= 0:
                    issues.append(f"observed_over_days must be a positive number (got {vitals['observed_over_days']!r})")
            thresholds = {
                "user_perceived_crash_rate_percent": pp.max_user_perceived_crash_rate,
                "user_perceived_anr_rate_percent": pp.max_user_perceived_anr_rate,
                "excessive_partial_wake_lock_rate_percent": pp.max_excessive_partial_wake_lock_rate,
            }
            if issues:
                rec.failed(
                    "RG-PLAY-004",
                    "Invalid play-policy.json vitals metrics: " + "; ".join(issues),
                    observed={"vitals": vitals, "issues": issues}, expected="numeric metric percentages between 0 and 100",
                    details={"policy": vitals_policy, "issues": issues, "thresholds": thresholds}, **ev_kwargs,
                )
            elif not evaluated:
                rec.failed(
                    "RG-PLAY-004",
                    "play-policy.json vitals contains no recognized metrics; cannot evaluate Play bad-behavior thresholds",
                    observed={"vitals": vitals},
                    expected="at least one of user_perceived_crash_rate_percent, user_perceived_anr_rate_percent, excessive_partial_wake_lock_rate_percent",
                    details={"policy": vitals_policy, "thresholds": thresholds}, **ev_kwargs,
                )
            elif violations:
                rec.failed(
                    "RG-PLAY-004",
                    "Android vitals exceed Google Play bad-behavior thresholds: " + "; ".join(violations),
                    observed={"metrics": evaluated, "violations": violations},
                    expected=thresholds,
                    details={"policy": vitals_policy, "thresholds": thresholds, "metrics": evaluated, "observed_over_days": vitals.get("observed_over_days")},
                    **ev_kwargs,
                )
            else:
                rec.passed(
                    "RG-PLAY-004",
                    "Android vitals are within Google Play thresholds: "
                    + ", ".join(f"{d['label']} {d['value_percent']:g}% <= {d['threshold_percent']:g}%" for d in evaluated.values()),
                    observed={"metrics": evaluated},
                    expected=thresholds,
                    details={"policy": vitals_policy, "thresholds": thresholds, "metrics": evaluated, "observed_over_days": vitals.get("observed_over_days")},
                    **ev_kwargs,
                )

    # ------------------------------------------------------------------ RG-PLAY-005
    memory_enforced, memory_note = _enforcement_note(state, MEMORY_OPTIMIZATION_EFFECTIVE_DATE)
    memory_sev = _upcoming_severity(state, "RG-PLAY-005", MEMORY_OPTIMIZATION_EFFECTIVE_DATE)
    memory_policy = {
        "source": "Google Play Product Requirements: Memory usage optimization",
        "url": PLAY_PRODUCT_REQUIREMENTS_URL,
        "effective_date": MEMORY_OPTIMIZATION_EFFECTIVE_DATE.isoformat(),
        "enforced": memory_enforced,
    }
    if ev.provided and ev.parse_error:
        rec.failed(
            "RG-PLAY-005",
            f"Play policy evidence could not be parsed: {ev.parse_error}",
            observed=ev.to_dict(), expected="valid play-policy.json with memory_usage observations (or omit when not required)",
            details={"policy": memory_policy}, **ev_kwargs,
        )
    else:
        mem_type, mem_type_error = _effective_app_type(state)
        entries = data.get("memory_usage") if data is not None else None
        if mem_type_error:
            rec.failed("RG-PLAY-005", f"Invalid play-policy evidence: {mem_type_error}",
                       observed=ev.to_dict(), expected="play-policy.json app_type is 'app' or 'game'", details={"policy": memory_policy})
        elif entries is None:
            if pp.require_memory_metrics:
                rec.failed(
                    "RG-PLAY-005",
                    "play_policy.require_memory_metrics is true, but play-policy.json has no memory_usage observations",
                    expected="memory_usage list with app_state, ram_tier_gb and Anonymous RSS+Swap / bitmap P90 values",
                    details={"policy": memory_policy}, **ev_kwargs,
                )
            else:
                rec.skipped(
                    "RG-PLAY-005",
                    "No Play memory usage P90 metrics supplied (play-policy.json memory_usage); memory thresholds not evaluated "
                    "(set play_policy.require_memory_metrics=true to make them mandatory)",
                    details={"policy": memory_policy},
                )
        elif not isinstance(entries, list) or not entries:
            rec.failed(
                "RG-PLAY-005",
                "Invalid play-policy.json memory_usage: must be a non-empty list of observations",
                observed={"memory_usage": entries}, expected="non-empty memory_usage list",
                details={"policy": memory_policy}, **ev_kwargs,
            )
        else:
            mem_issues: list[str] = []
            violations: list[str] = []
            evaluated_mem: list[dict[str, Any]] = []
            not_applicable: list[str] = []
            for idx, entry in enumerate(entries, start=1):
                if not isinstance(entry, dict):
                    mem_issues.append(f"memory_usage[{idx}] must be an object")
                    continue
                app_state = entry.get("app_state")
                if app_state not in MEMORY_APP_STATES:
                    mem_issues.append(f"memory_usage[{idx}].app_state must be one of {MEMORY_APP_STATES} (got {app_state!r})")
                    continue
                rss = entry.get("anonymous_rss_plus_swap_p90_mb")
                bmp = entry.get("bitmap_p90_mb")
                if rss is None and bmp is None:
                    mem_issues.append(f"memory_usage[{idx}] must include anonymous_rss_plus_swap_p90_mb and/or bitmap_p90_mb")
                    continue
                state_label = str(app_state).replace("_", " ")
                if rss is not None:
                    rss_val = _as_number(rss)
                    if rss_val is None or rss_val < 0:
                        mem_issues.append(f"memory_usage[{idx}].anonymous_rss_plus_swap_p90_mb must be a non-negative number")
                    else:
                        tier_raw = entry.get("ram_tier_gb")
                        tier_val = _as_number(tier_raw)
                        if tier_val is None or int(tier_val) != tier_val or int(tier_val) not in MEMORY_RAM_TIERS:
                            mem_issues.append(
                                f"memory_usage[{idx}].ram_tier_gb must be one of {list(MEMORY_RAM_TIERS)} for Anonymous RSS+Swap "
                                "(0-4 GB and 16 GB+ tiers are not applicable)"
                            )
                        else:
                            tier = int(tier_val)
                            limit = memory_rss_limit_mb(mem_type, str(app_state), tier)
                            if limit is None:
                                not_applicable.append(f"#{idx} {mem_type} {state_label} {tier}GB Anonymous RSS+Swap threshold N/A")
                            else:
                                evaluated_mem.append({
                                    "entry": idx, "metric": "anonymous_rss_plus_swap_p90_mb", "app_state": app_state,
                                    "ram_tier_gb": tier, "value_mb": rss_val, "limit_mb": limit,
                                })
                                if rss_val > limit + 1e-9:
                                    violations.append(
                                        f"#{idx} {mem_type} {state_label} {tier}GB Anonymous RSS+Swap {rss_val:g} MB > {limit:g} MB limit"
                                    )
                if bmp is not None:
                    bmp_val = _as_number(bmp)
                    if bmp_val is None or bmp_val < 0:
                        mem_issues.append(f"memory_usage[{idx}].bitmap_p90_mb must be a non-negative number")
                    else:
                        limit_b = memory_bitmap_limit_mb(str(app_state))
                        if limit_b is None:
                            not_applicable.append(f"#{idx} {state_label} bitmap threshold N/A")
                        else:
                            evaluated_mem.append({
                                "entry": idx, "metric": "bitmap_p90_mb", "app_state": app_state,
                                "ram_tier_gb": entry.get("ram_tier_gb"), "value_mb": bmp_val, "limit_mb": limit_b,
                            })
                            if bmp_val > limit_b + 1e-9:
                                violations.append(f"#{idx} {state_label} bitmap {bmp_val:g} MB > {limit_b:g} MB limit")
            if mem_issues:
                rec.failed(
                    "RG-PLAY-005",
                    "Invalid play-policy.json memory_usage observations: " + "; ".join(mem_issues[:4]),
                    observed={"memory_usage": entries, "issues": mem_issues},
                    expected="valid app_state, applicable ram_tier_gb (4/6/8/12/16) and non-negative P90 MB values",
                    details={"policy": memory_policy, "issues": mem_issues}, **ev_kwargs,
                )
            elif not evaluated_mem:
                rec.failed(
                    "RG-PLAY-005",
                    "No applicable Google Play memory threshold could be evaluated from memory_usage observations ("
                    + "; ".join(not_applicable[:3]) + ")" if not_applicable else "No applicable Google Play memory threshold could be evaluated from memory_usage observations",
                    observed={"memory_usage": entries, "not_applicable": not_applicable},
                    expected="at least one observation within an applicable threshold (e.g. foreground Anonymous RSS+Swap or background/cached bitmap)",
                    details={"policy": memory_policy, "not_applicable": not_applicable}, **ev_kwargs,
                )
            elif violations:
                rec.failed(
                    "RG-PLAY-005",
                    "Memory usage exceeds Google Play P90 thresholds: " + "; ".join(violations[:4])
                    + (f" … {len(violations) - 4} more" if len(violations) > 4 else "") + f"; {memory_note}",
                    observed={"violations": violations, "observations": evaluated_mem},
                    expected="Anonymous RSS+Swap and bitmap P90 values within Play threshold tables for app_type, app_state and RAM tier",
                    severity_override=memory_sev,
                    details={"policy": memory_policy, "enforcement": memory_note, "app_type": mem_type,
                             "observations": evaluated_mem, "not_applicable": not_applicable,
                             "bitmap_limits_mb": BITMAP_LIMITS_MB},
                    **ev_kwargs,
                )
            else:
                rec.passed(
                    "RG-PLAY-005",
                    f"All {len(evaluated_mem)} memory observation(s) are within Google Play P90 thresholds for {mem_type}s: "
                    + "; ".join(f"{o['app_state']} {o['metric']} {o['value_mb']:g} <= {o['limit_mb']:g} MB" for o in evaluated_mem[:4])
                    + (f" … +{len(evaluated_mem) - 4} more" if len(evaluated_mem) > 4 else "")
                    + f" ({memory_note})",
                    observed={"observations": evaluated_mem, "not_applicable": not_applicable},
                    expected="Anonymous RSS+Swap and bitmap P90 values within Play threshold tables",
                    details={"policy": memory_policy, "enforcement": memory_note, "app_type": mem_type,
                             "observations": evaluated_mem, "not_applicable": not_applicable},
                    **ev_kwargs,
                )

    # ------------------------------------------------------------------ RG-PLAY-006
    attestation_policy = {
        "source": "Google Play Developer Policy Center",
        "url": PLAY_DEVELOPER_POLICY_URL,
        "areas": {area: ATTESTATION_AREAS[area] for area in sorted(ATTESTATION_AREAS)},
    }
    if ev.provided and ev.parse_error:
        rec.failed(
            "RG-PLAY-006",
            f"Play policy evidence could not be parsed: {ev.parse_error}",
            observed=ev.to_dict(), expected="valid play-policy.json with attestations (or omit when not required)",
            details={"policy": attestation_policy}, **ev_kwargs,
        )
        return
    if data is None:
        if pp.require_policy_attestations:
            rec.failed(
                "RG-PLAY-006",
                "play_policy.require_policy_attestations is true, but no play-policy.json was supplied via --play-policy",
                expected="play-policy.json attestations for required Developer Policy Center areas",
                details={"policy": attestation_policy}, **ev_kwargs,
            )
        else:
            rec.skipped(
                "RG-PLAY-006",
                "No --play-policy supplied and play_policy.require_policy_attestations is false; Developer Policy attestations not enforced",
                details={"policy": attestation_policy},
            )
        return
    attestations = data.get("attestations")
    if attestations is None:
        if pp.require_policy_attestations:
            rec.failed(
                "RG-PLAY-006",
                "play_policy.require_policy_attestations is true, but play-policy.json has no attestations object",
                observed={"top_level_keys": sorted(data.keys())},
                expected="attestations object covering required Developer Policy Center areas",
                details={"policy": attestation_policy}, **ev_kwargs,
            )
        else:
            rec.skipped(
                "RG-PLAY-006",
                "play-policy.json has no attestations object and play_policy.require_policy_attestations is false; attestations not evaluated",
                details={"policy": attestation_policy},
            )
        return
    if not isinstance(attestations, dict):
        rec.failed(
            "RG-PLAY-006",
            "Invalid play-policy.json attestations: must be an object keyed by policy area",
            observed={"attestations": attestations}, expected="attestations object",
            details={"policy": attestation_policy}, **ev_kwargs,
        )
        return
    target_audience = data.get("target_audience")
    att_issues: list[str] = []
    if target_audience is not None and target_audience not in ("general", "children", "mixed"):
        att_issues.append(f"target_audience must be 'general', 'children' or 'mixed' (got {target_audience!r})")
    required_areas = required_attestation_areas(pp.required_attestation_areas, target_audience if isinstance(target_audience, str) else None)
    for area in required_areas:
        entry = attestations.get(area)
        if entry is None:
            att_issues.append(f"missing attestation for '{area}'")
            continue
        if not isinstance(entry, dict):
            att_issues.append(f"attestation '{area}' must be an object")
            continue
        if entry.get("compliant") is not True:
            att_issues.append(f"attestation '{area}' is not compliant=true (got {entry.get('compliant')!r})")
        owner = entry.get("owner")
        if not isinstance(owner, str) or not owner.strip():
            att_issues.append(f"attestation '{area}' is missing an owner")
        reviewed = parse_iso_date(entry.get("reviewed_at"))
        if reviewed is None:
            att_issues.append(f"attestation '{area}' has invalid reviewed_at (expected YYYY-MM-DD)")
        elif reviewed > today:
            att_issues.append(f"attestation '{area}' reviewed_at {reviewed.isoformat()} is in the future")
        elif (today - reviewed).days > pp.attestation_max_age_days:
            att_issues.append(
                f"attestation '{area}' is stale: reviewed_at {reviewed.isoformat()} is older than {pp.attestation_max_age_days} days"
            )
    if att_issues:
        rec.failed(
            "RG-PLAY-006",
            f"{len(att_issues)} Google Play policy attestation issue(s): " + "; ".join(att_issues[:4])
            + (f" … {len(att_issues) - 4} more" if len(att_issues) > 4 else ""),
            observed={"issues": att_issues, "required_areas": required_areas, "target_audience": target_audience},
            expected=f"compliant=true, owner and reviewed_at within {pp.attestation_max_age_days} days for all {len(required_areas)} required areas",
            details={"policy": attestation_policy, "issues": att_issues, "required_areas": required_areas},
            **ev_kwargs,
        )
    else:
        conditional = " (families included for target_audience=%s)" % target_audience if target_audience in ("children", "mixed") else ""
        rec.passed(
            "RG-PLAY-006",
            f"All {len(required_areas)} required Google Play Developer Policy attestations are compliant, owned and fresh{conditional}",
            observed={"areas": required_areas, "target_audience": target_audience},
            expected="current compliant attestations for all required areas",
            details={"policy": attestation_policy, "required_areas": required_areas},
            **ev_kwargs,
        )
