"""Policy loading, validation, defaults and template rendering for ReleaseGate."""

from __future__ import annotations

import copy
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .model import SEVERITIES, SEVERITY_OFF, Waiver
from .play_policy import ATTESTATION_AREAS, DEFAULT_REQUIRED_ATTESTATION_AREAS
from .rules import RULES_BY_ID

TRACKS = ("internal", "alpha", "beta", "production")
BACKUP_POLICIES = ("allow", "warn", "block")
POLICY_PACK_VERSION = "2026.12"

#: Permissions that trigger Play policy declarations, special access review or
#: heightened privacy scrutiny. They produce warnings (RG-MAN-006) unless listed
#: in ``permissions.review_allow``.
RESTRICTED_PERMISSIONS: tuple[str, ...] = (
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.SCHEDULE_EXACT_ALARM",
    "android.permission.USE_EXACT_ALARM",
    "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    "android.permission.USE_FULL_SCREEN_INTENT",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.BIND_VPN_SERVICE",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
)

DEFAULT_PLACEHOLDER_PATTERNS: tuple[str, ...] = (
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "10.0.2.2",
    "example.com",
    "example.org",
    "changeme",
    "your-api-key",
    "your_api_key",
    "dummy_api_key",
    "test_api_key",
)

DEFAULT_HTTP_URL_ALLOWLIST: tuple[str, ...] = (
    "http://schemas.android.com",
    "http://www.w3.org",
    "http://xml.org",
    "http://java.sun.com",
    "http://schemas.xmlsoap.org",
    "http://www.apache.org",
    "http://creativecommons.org",
    "http://ns.adobe.com",
    "http://purl.org",
    "http://www.ietf.org",
    "http://tools.ietf.org",
    "http://json-schema.org",
    "http://schemas.microsoft.com",
    "http://schemas.openxmlformats.org",
)

DEFAULT_UNWAIVABLE_RULES: tuple[str, ...] = (
    "RG-ART-001",
    "RG-ART-004",
    "RG-ART-005",
    "RG-ART-015",
    "RG-MAN-001",
    "RG-MAN-002",
    "RG-MAN-003",
    "RG-MAN-011",
    "RG-SEC-001",
    "RG-SRC-002",
    "RG-SRC-003",
    "RG-SRC-008",
    "RG-DRF-001",
    "RG-DRF-002",
    "RG-EVD-006",
)


class PolicyError(ValueError):
    """Raised for malformed or unknown policy configuration."""


@dataclass
class GateConfig:
    track: str = "production"
    fail_on_warnings: bool = False
    require_artifact: bool = True
    require_project: bool = False
    play_aab_only: bool = False
    unwaivable_rules: list[str] = field(default_factory=lambda: list(DEFAULT_UNWAIVABLE_RULES))


@dataclass
class AndroidConfig:
    min_target_sdk: int = 36
    min_supported_sdk: int = 23
    min_version_code: int = 1
    max_version_code: int = 2_100_000_000
    allowed_application_ids: list[str] = field(default_factory=list)
    allowed_signing_digests: list[str] = field(default_factory=list)
    require_16kb_alignment: bool = True
    last_published_version_code: int | None = None


@dataclass
class ManifestConfig:
    backup_policy: str = "warn"
    require_network_security_config: bool = False


@dataclass
class PermissionsConfig:
    deny: list[str] = field(default_factory=list)
    allow_only: list[str] = field(default_factory=list)
    review_allow: list[str] = field(default_factory=list)


@dataclass
class SecurityConfig:
    placeholder_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_PLACEHOLDER_PATTERNS))
    http_url_allowlist: list[str] = field(default_factory=lambda: list(DEFAULT_HTTP_URL_ALLOWLIST))
    extra_secret_patterns: list[str] = field(default_factory=list)
    blocked_dependencies: list[str] = field(default_factory=list)


@dataclass
class PrivacyConfig:
    blocked_trackers: list[str] = field(default_factory=list)


@dataclass
class SizeConfig:
    max_apk_mb: float = 100.0
    max_aab_mb: float = 200.0


@dataclass
class EvidenceConfig:
    require_test_report: bool = False
    require_coverage: bool = False
    min_coverage_percent: float = 80.0
    require_mapping: bool = False
    require_release_approval: bool = False
    approval_max_age_hours: float = 72.0


@dataclass
class PlayPolicyConfig:
    """Google Play policy / technical quality checks configuration (RG-PLAY-*)."""

    enforce_upcoming: bool = False
    app_type: str = "app"  # app | game (evidence play-policy.json app_type overrides)
    require_policy_attestations: bool = False
    require_data_safety: bool = False
    require_vitals: bool = False
    require_memory_metrics: bool = False
    attestation_max_age_days: int = 365
    max_user_perceived_crash_rate: float = 1.09
    max_user_perceived_anr_rate: float = 0.47
    max_excessive_partial_wake_lock_rate: float = 5.0
    dex_threshold_mb_app: float = 10.0
    dex_threshold_mb_game: float = 50.0
    dex_min_metric_percent: float = 25.0
    required_attestation_areas: list[str] = field(default_factory=lambda: list(DEFAULT_REQUIRED_ATTESTATION_AREAS))


@dataclass
class Policy:
    path: str | None = None
    pack_version: str = POLICY_PACK_VERSION
    gate: GateConfig = field(default_factory=GateConfig)
    android: AndroidConfig = field(default_factory=AndroidConfig)
    manifest: ManifestConfig = field(default_factory=ManifestConfig)
    permissions: PermissionsConfig = field(default_factory=PermissionsConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    privacy: PrivacyConfig = field(default_factory=PrivacyConfig)
    size: SizeConfig = field(default_factory=SizeConfig)
    evidence: EvidenceConfig = field(default_factory=EvidenceConfig)
    play_policy: PlayPolicyConfig = field(default_factory=PlayPolicyConfig)
    rule_overrides: dict[str, str] = field(default_factory=dict)
    waivers: list[Waiver] = field(default_factory=list)

    def effective_severity(self, rule_id: str) -> str:
        """Return configured severity (blocker|warning|info|off) for a rule."""
        if rule_id in self.rule_overrides:
            return self.rule_overrides[rule_id]
        return RULES_BY_ID[rule_id].default_severity

    def is_disabled(self, rule_id: str) -> bool:
        return self.effective_severity(rule_id) == SEVERITY_OFF

    def summary_dict(self) -> dict[str, Any]:
        return {
            "pack_version": self.pack_version,
            "track": self.gate.track,
            "fail_on_warnings": self.gate.fail_on_warnings,
            "require_artifact": self.gate.require_artifact,
            "require_project": self.gate.require_project,
            "play_aab_only": self.gate.play_aab_only,
            "unwaivable_rules": list(self.gate.unwaivable_rules),
            "android": {
                "min_target_sdk": self.android.min_target_sdk,
                "min_supported_sdk": self.android.min_supported_sdk,
                "min_version_code": self.android.min_version_code,
                "max_version_code": self.android.max_version_code,
                "allowed_application_ids": list(self.android.allowed_application_ids),
                "allowed_signing_digests": list(self.android.allowed_signing_digests),
                "require_16kb_alignment": self.android.require_16kb_alignment,
                "last_published_version_code": self.android.last_published_version_code,
            },
            "manifest": {
                "backup_policy": self.manifest.backup_policy,
                "require_network_security_config": self.manifest.require_network_security_config,
            },
            "permissions": {
                "deny": list(self.permissions.deny),
                "allow_only": list(self.permissions.allow_only),
                "review_allow": list(self.permissions.review_allow),
            },
            "security": {
                "placeholder_patterns": list(self.security.placeholder_patterns),
                "http_url_allowlist": list(self.security.http_url_allowlist),
                "extra_secret_patterns": list(self.security.extra_secret_patterns),
                "blocked_dependencies": list(self.security.blocked_dependencies),
            },
            "privacy": {"blocked_trackers": list(self.privacy.blocked_trackers)},
            "size": {"max_apk_mb": self.size.max_apk_mb, "max_aab_mb": self.size.max_aab_mb},
            "evidence": {
                "require_test_report": self.evidence.require_test_report,
                "require_coverage": self.evidence.require_coverage,
                "min_coverage_percent": self.evidence.min_coverage_percent,
                "require_mapping": self.evidence.require_mapping,
                "require_release_approval": self.evidence.require_release_approval,
                "approval_max_age_hours": self.evidence.approval_max_age_hours,
            },
            "play_policy": {
                "enforce_upcoming": self.play_policy.enforce_upcoming,
                "app_type": self.play_policy.app_type,
                "require_policy_attestations": self.play_policy.require_policy_attestations,
                "require_data_safety": self.play_policy.require_data_safety,
                "require_vitals": self.play_policy.require_vitals,
                "require_memory_metrics": self.play_policy.require_memory_metrics,
                "attestation_max_age_days": self.play_policy.attestation_max_age_days,
                "max_user_perceived_crash_rate": self.play_policy.max_user_perceived_crash_rate,
                "max_user_perceived_anr_rate": self.play_policy.max_user_perceived_anr_rate,
                "max_excessive_partial_wake_lock_rate": self.play_policy.max_excessive_partial_wake_lock_rate,
                "dex_threshold_mb_app": self.play_policy.dex_threshold_mb_app,
                "dex_threshold_mb_game": self.play_policy.dex_threshold_mb_game,
                "dex_min_metric_percent": self.play_policy.dex_min_metric_percent,
                "required_attestation_areas": list(self.play_policy.required_attestation_areas),
            },
            "rule_overrides": dict(self.rule_overrides),
            "waiver_count": len(self.waivers),
        }


def normalize_digest(value: str) -> str:
    """Normalise a SHA-256 hex digest: lowercase, no colons or whitespace."""
    return re.sub(r"[\s:]", "", value.strip().lower())


def is_hex_digest(value: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{64}", normalize_digest(value)))


def _check_keys(section: str, data: Any, allowed: tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise PolicyError(f"[{section}] must be a table/object, got {type(data).__name__}")
    unknown = sorted(set(data) - set(allowed))
    if unknown:
        raise PolicyError(
            f"Unknown key(s) in [{section}]: {', '.join(unknown)}. Allowed: {', '.join(allowed)}"
        )
    return data


def _bool(section: str, key: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise PolicyError(f"{section}.{key} must be true or false, got {value!r}")
    return value


def _int(section: str, key: str, value: Any, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError(f"{section}.{key} must be an integer, got {value!r}")
    if minimum is not None and value < minimum:
        raise PolicyError(f"{section}.{key} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise PolicyError(f"{section}.{key} must be <= {maximum}, got {value}")
    return value


def _number(section: str, key: str, value: Any, minimum: float | None = None, maximum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyError(f"{section}.{key} must be a number, got {value!r}")
    value = float(value)
    if minimum is not None and value < minimum:
        raise PolicyError(f"{section}.{key} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise PolicyError(f"{section}.{key} must be <= {maximum}, got {value}")
    return value


def _str(section: str, key: str, value: Any) -> str:
    if not isinstance(value, str):
        raise PolicyError(f"{section}.{key} must be a string, got {value!r}")
    return value


def _str_list(section: str, key: str, value: Any) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{section}.{key} must be an array of strings")
    return [v.strip() for v in value if v.strip()]


def _apply_section(obj: Any, section: str, data: dict[str, Any], handlers: dict[str, Any]) -> None:
    for key, value in data.items():
        if key not in handlers:
            raise PolicyError(f"Unknown key in [{section}]: {key}")
        setattr(obj, key, handlers[key](section, key, value))


def parse_policy_dict(raw: dict[str, Any], path: str | None = None) -> Policy:
    """Validate a raw dictionary (TOML/JSON) and return a Policy."""
    if not isinstance(raw, dict):
        raise PolicyError("Policy root must be a table/object")
    allowed_top = ("schema", "policy_pack_version", "gate", "android", "manifest", "permissions",
                   "security", "privacy", "size", "evidence", "play_policy", "rules", "waivers")
    unknown = sorted(set(raw) - set(allowed_top))
    if unknown:
        raise PolicyError(f"Unknown top-level key(s): {', '.join(unknown)}. Allowed: {', '.join(allowed_top)}")
    if "schema" in raw and raw["schema"] != 1:
        raise PolicyError(f"Unsupported schema version {raw['schema']!r}; this ReleaseGate supports schema = 1")

    policy = Policy(path=path)
    if "policy_pack_version" in raw:
        policy.pack_version = _str("policy", "policy_pack_version", raw["policy_pack_version"])

    section_handlers: dict[str, tuple[str, dict[str, Any]]] = {
        "gate": ("gate", {
            "track": lambda s, k, v: _validate_track(v),
            "fail_on_warnings": lambda s, k, v: _bool(s, k, v),
            "require_artifact": lambda s, k, v: _bool(s, k, v),
            "require_project": lambda s, k, v: _bool(s, k, v),
            "play_aab_only": lambda s, k, v: _bool(s, k, v),
            "unwaivable_rules": lambda s, k, v: _validate_rule_list(s, k, v),
        }),
        "android": ("android", {
            "min_target_sdk": lambda s, k, v: _int(s, k, v, 1, 100),
            "min_supported_sdk": lambda s, k, v: _int(s, k, v, 1, 100),
            "min_version_code": lambda s, k, v: _int(s, k, v, 1, 2_100_000_000),
            "max_version_code": lambda s, k, v: _int(s, k, v, 1, 2_100_000_000),
            "allowed_application_ids": lambda s, k, v: _validate_app_ids(s, k, v),
            "allowed_signing_digests": lambda s, k, v: _validate_digests(s, k, v),
            "require_16kb_alignment": lambda s, k, v: _bool(s, k, v),
            "last_published_version_code": lambda s, k, v: _int(s, k, v, 0, 2_100_000_000),
        }),
        "manifest": ("manifest", {
            "backup_policy": lambda s, k, v: _validate_backup_policy(v),
            "require_network_security_config": lambda s, k, v: _bool(s, k, v),
        }),
        "permissions": ("permissions", {
            "deny": lambda s, k, v: _str_list(s, k, v),
            "allow_only": lambda s, k, v: _str_list(s, k, v),
            "review_allow": lambda s, k, v: _str_list(s, k, v),
        }),
        "security": ("security", {
            "placeholder_patterns": lambda s, k, v: _str_list(s, k, v),
            "http_url_allowlist": lambda s, k, v: _str_list(s, k, v),
            "extra_secret_patterns": lambda s, k, v: _validate_regex_list(s, k, v),
            "blocked_dependencies": lambda s, k, v: _str_list(s, k, v),
        }),
        "privacy": ("privacy", {
            "blocked_trackers": lambda s, k, v: _validate_tracker_list(s, k, v),
        }),
        "size": ("size", {
            "max_apk_mb": lambda s, k, v: _number(s, k, v, 0.01, 10_000),
            "max_aab_mb": lambda s, k, v: _number(s, k, v, 0.01, 10_000),
        }),
        "evidence": ("evidence", {
            "require_test_report": lambda s, k, v: _bool(s, k, v),
            "require_coverage": lambda s, k, v: _bool(s, k, v),
            "min_coverage_percent": lambda s, k, v: _number(s, k, v, 0.0, 100.0),
            "require_mapping": lambda s, k, v: _bool(s, k, v),
            "require_release_approval": lambda s, k, v: _bool(s, k, v),
            "approval_max_age_hours": lambda s, k, v: _number(s, k, v, 0.01, 24 * 365),
        }),
        "play_policy": ("play_policy", {
            "enforce_upcoming": lambda s, k, v: _bool(s, k, v),
            "app_type": lambda s, k, v: _validate_app_type(v),
            "require_policy_attestations": lambda s, k, v: _bool(s, k, v),
            "require_data_safety": lambda s, k, v: _bool(s, k, v),
            "require_vitals": lambda s, k, v: _bool(s, k, v),
            "require_memory_metrics": lambda s, k, v: _bool(s, k, v),
            "attestation_max_age_days": lambda s, k, v: _int(s, k, v, 1, 3650),
            "max_user_perceived_crash_rate": lambda s, k, v: _number(s, k, v, 0.0, 100.0),
            "max_user_perceived_anr_rate": lambda s, k, v: _number(s, k, v, 0.0, 100.0),
            "max_excessive_partial_wake_lock_rate": lambda s, k, v: _number(s, k, v, 0.0, 100.0),
            "dex_threshold_mb_app": lambda s, k, v: _number(s, k, v, 0.01, 10_000),
            "dex_threshold_mb_game": lambda s, k, v: _number(s, k, v, 0.01, 10_000),
            "dex_min_metric_percent": lambda s, k, v: _number(s, k, v, 0.0, 100.0),
            "required_attestation_areas": lambda s, k, v: _validate_attestation_areas(s, k, v),
        }),
    }

    for section_name, (attr, handlers) in section_handlers.items():
        if section_name in raw:
            data = _check_keys(section_name, raw[section_name], tuple(handlers))
            _apply_section(getattr(policy, attr), section_name, data, handlers)

    if policy.android.min_version_code > policy.android.max_version_code:
        raise PolicyError("android.min_version_code must be <= android.max_version_code")

    if "rules" in raw:
        overrides = raw["rules"]
        if not isinstance(overrides, dict):
            raise PolicyError("[rules] must be a table mapping rule IDs to blocker|warning|info|off")
        for rule_id, severity in overrides.items():
            if rule_id not in RULES_BY_ID:
                raise PolicyError(f"[rules] references unknown rule ID {rule_id!r}")
            if not isinstance(severity, str) or severity not in (*SEVERITIES, SEVERITY_OFF):
                raise PolicyError(
                    f"[rules] {rule_id} must be one of blocker|warning|info|off, got {severity!r}"
                )
            policy.rule_overrides[rule_id] = severity

    if "waivers" in raw:
        raw_waivers = raw["waivers"]
        if not isinstance(raw_waivers, list):
            raise PolicyError("[[waivers]] must be an array of tables")
        for index, item in enumerate(raw_waivers):
            if not isinstance(item, dict):
                raise PolicyError(f"waivers[{index}] must be a table/object")
            allowed = ("rule", "reason", "owner", "expires", "artifact_sha256")
            unknown = sorted(set(item) - set(allowed))
            if unknown:
                raise PolicyError(f"Unknown key(s) in waivers[{index}]: {', '.join(unknown)}")
            policy.waivers.append(
                Waiver(
                    rule=str(item.get("rule", "")),
                    reason=str(item.get("reason", "")),
                    owner=str(item.get("owner", "")),
                    expires=str(item.get("expires", "")),
                    artifact_sha256=normalize_digest(str(item["artifact_sha256"]))
                    if item.get("artifact_sha256") not in (None, "")
                    else None,
                )
            )
    return policy


def _validate_track(value: Any) -> str:
    if value not in TRACKS:
        raise PolicyError(f"gate.track must be one of {'|'.join(TRACKS)}, got {value!r}")
    return value


def _validate_backup_policy(value: Any) -> str:
    if value not in BACKUP_POLICIES:
        raise PolicyError(f"manifest.backup_policy must be one of {'|'.join(BACKUP_POLICIES)}, got {value!r}")
    return value


def _validate_rule_list(section: str, key: str, value: Any) -> list[str]:
    items = _str_list(section, key, value)
    unknown = [i for i in items if i not in RULES_BY_ID]
    if unknown:
        raise PolicyError(f"{section}.{key} references unknown rule ID(s): {', '.join(unknown)}")
    return items


def _validate_app_ids(section: str, key: str, value: Any) -> list[str]:
    items = _str_list(section, key, value)
    for item in items:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+", item):
            raise PolicyError(f"{section}.{key} contains invalid application ID {item!r}")
    return items


def _validate_digests(section: str, key: str, value: Any) -> list[str]:
    items = _str_list(section, key, value)
    normalized: list[str] = []
    for item in items:
        if not is_hex_digest(item):
            raise PolicyError(
                f"{section}.{key} entry {item!r} is not a SHA-256 hex digest (64 hex characters, colons optional)"
            )
        normalized.append(normalize_digest(item))
    return normalized


def _validate_regex_list(section: str, key: str, value: Any) -> list[str]:
    items = _str_list(section, key, value)
    for item in items:
        try:
            re.compile(item)
        except re.error as exc:
            raise PolicyError(f"{section}.{key} contains invalid regex {item!r}: {exc}") from exc
    return items


def _validate_app_type(value: Any) -> str:
    if value not in ("app", "game"):
        raise PolicyError(f"play_policy.app_type must be 'app' or 'game', got {value!r}")
    return value


def _validate_attestation_areas(section: str, key: str, value: Any) -> list[str]:
    items = _str_list(section, key, value)
    if not items:
        raise PolicyError(f"{section}.{key} must contain at least one attestation area")
    unknown = [item for item in items if item not in ATTESTATION_AREAS]
    if unknown:
        raise PolicyError(
            f"{section}.{key} references unknown attestation area(s): {', '.join(unknown)}. "
            f"Known: {', '.join(sorted(ATTESTATION_AREAS))}"
        )
    return list(dict.fromkeys(items))


def _validate_tracker_list(section: str, key: str, value: Any) -> list[str]:
    from .trackers import TRACKER_KEYS

    items = _str_list(section, key, value)
    for item in items:
        if item not in TRACKER_KEYS:
            raise PolicyError(
                f"{section}.{key} references unknown tracker {item!r}. Known keys: {', '.join(sorted(TRACKER_KEYS))}"
            )
    return items


def load_policy(path: str | Path | None) -> Policy:
    """Load policy from TOML/JSON path, or return built-in defaults if path is None."""
    if path is None:
        return Policy()
    p = Path(path)
    if not p.exists():
        raise PolicyError(f"Policy file not found: {p}")
    try:
        raw_bytes = p.read_bytes()
    except OSError as exc:
        raise PolicyError(f"Cannot read policy file {p}: {exc}") from exc
    try:
        if p.suffix.lower() == ".json":
            raw = json.loads(raw_bytes.decode("utf-8"))
        else:
            raw = tomllib.loads(raw_bytes.decode("utf-8"))
    except (tomllib.TOMLDecodeError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise PolicyError(f"Cannot parse policy file {p}: {exc}") from exc
    return parse_policy_dict(raw, path=str(p))


def clone_policy(policy: Policy) -> Policy:
    return copy.deepcopy(policy)


def _toml_list(values: list[str] | tuple[str, ...]) -> str:
    return "[" + ", ".join(json.dumps(v) for v in values) + "]"


def render_default_policy() -> str:
    """Return a fully commented, valid releasegate.toml for `releasegate init`."""
    d = Policy()
    placeholders = _toml_list(d.security.placeholder_patterns)
    allowlist = _toml_list(d.security.http_url_allowlist)
    unwaivable = _toml_list(d.gate.unwaivable_rules)
    return f"""# ReleaseGate policy file (TOML). Generated by `releasegate init`.
# Every key is optional; omitted keys fall back to the built-in defaults shown here.
# Schema: schema = 1. JSON policy files (*.json) are also accepted.
schema = 1

# Version of the built-in rule/policy pack this policy was reviewed against.
policy_pack_version = "{POLICY_PACK_VERSION}"

# ---------------------------------------------------------------------------
# Gate behaviour
# ---------------------------------------------------------------------------
[gate]
# Target distribution track: "internal" | "alpha" | "beta" | "production".
# Used by release approval binding and Play AAB enforcement.
track = "{d.gate.track}"
# Treat warning-severity failures as blocking (same as `--fail-on-warnings`).
fail_on_warnings = {str(d.gate.fail_on_warnings).lower()}
# A readable APK/AAB must be supplied (RG-ART-001). Set false only for source-only audits.
require_artifact = {str(d.gate.require_artifact).lower()}
# Fail RG-PRJ-001 when no Gradle Android project is found (useful for artifact-only CI jobs).
require_project = {str(d.gate.require_project).lower()}
# When true and track = "production", an .aab is required (RG-ART-008).
play_aab_only = {str(d.gate.play_aab_only).lower()}
# Rules that waivers may never suppress. Set to [] to allow waiving anything.
unwaivable_rules = {unwaivable}

# ---------------------------------------------------------------------------
# Android / Play policy thresholds
# ---------------------------------------------------------------------------
[android]
# Play requires new apps and updates to target recent Android versions.
# The 2026.12 policy pack defaults to API 36 (Android 16).
min_target_sdk = {d.android.min_target_sdk}
# Advisory lower bound for minSdk (RG-MAN-012).
min_supported_sdk = {d.android.min_supported_sdk}
min_version_code = {d.android.min_version_code}
max_version_code = {d.android.max_version_code}
# Pin the expected application IDs, e.g. ["com.example.app"]. Empty = any valid ID.
allowed_application_ids = []
# Pin approved signer certificate SHA-256 digests. Empty = reject only debug certs.
allowed_signing_digests = []
# Check ELF p_align and ZIP alignment of native libraries for 16 KB page-size devices.
require_16kb_alignment = {str(d.android.require_16kb_alignment).lower()}
# Last versionCode already published on the target track (e.g. from Google Play).
# When set (or when --last-published-version-code is passed), RG-ART-016 fails unless the
# artifact's versionCode is strictly greater. Leave unset/0 to skip, or inject it from CI.
# last_published_version_code = 408

# ---------------------------------------------------------------------------
# Manifest posture
# ---------------------------------------------------------------------------
[manifest]
# How to treat android:allowBackup="true": "allow" | "warn" | "block".
#   warn  -> fail (warning) only when no dataExtractionRules/fullBackupContent are declared
#   block -> always fail (forced blocker) when allowBackup is true
backup_policy = "{d.manifest.backup_policy}"
# Require <application android:networkSecurityConfig="..."> (RG-MAN-009).
require_network_security_config = {str(d.manifest.require_network_security_config).lower()}

# ---------------------------------------------------------------------------
# Permissions
# ---------------------------------------------------------------------------
[permissions]
# Any packaged permission in this list blocks the release (RG-MAN-007).
deny = []
# If non-empty, every packaged permission must be in this list (RG-MAN-008).
allow_only = []
# Restricted/special-access permissions explicitly approved by product/privacy (RG-MAN-006).
review_allow = []

# ---------------------------------------------------------------------------
# Security scanning
# ---------------------------------------------------------------------------
[security]
# Case-insensitive substrings searched in DEX strings, text assets, resources and manifest values.
# Overrides the built-in default list when set.
placeholder_patterns = {placeholders}
# http:// URL prefixes that are not reported by RG-SEC-002 (XML namespaces, licenses, etc.).
# Overrides the built-in default list when set.
http_url_allowlist = {allowlist}
# Extra regex patterns treated as secrets by RG-SEC-001 (in addition to built-in patterns).
extra_secret_patterns = []
# Forbidden Gradle dependency coordinates/groups. Exact coordinates, group prefixes or globs
# like "com.example:*" (RG-SRC-007).
blocked_dependencies = []

# ---------------------------------------------------------------------------
# Privacy / tracker inventory
# ---------------------------------------------------------------------------
[privacy]
# Blocked SDK inventory keys detected from DEX classes (RG-SEC-004).
# Known keys: admob, applovin, ironsource, unity_ads, facebook_ads, vungle, mintegral,
# firebase_analytics, firebase_crashlytics, sentry, mixpanel, amplitude, segment,
# adjust, appsflyer, branch, onesignal, google_ump.
blocked_trackers = []

# ---------------------------------------------------------------------------
# Artifact size budgets (MiB)
# ---------------------------------------------------------------------------
[size]
max_apk_mb = {d.size.max_apk_mb}
max_aab_mb = {d.size.max_aab_mb}

# ---------------------------------------------------------------------------
# Evidence requirements
# ---------------------------------------------------------------------------
[evidence]
# --test-report JUnit XML must be provided and contain zero failures/errors (RG-EVD-001).
require_test_report = {str(d.evidence.require_test_report).lower()}
# --coverage-xml JaCoCo report must be provided and meet min_coverage_percent (RG-EVD-002).
require_coverage = {str(d.evidence.require_coverage).lower()}
min_coverage_percent = {d.evidence.min_coverage_percent}
# --mapping R8 mapping.txt must be provided/auto-discovered (RG-EVD-003).
require_mapping = {str(d.evidence.require_mapping).lower()}
# --release-evidence JSON with fresh approval bound to artifact SHA-256, smoke tests
# and rollback plan is required (RG-EVD-004, RG-EVD-005). Recommended for production.
require_release_approval = {str(d.evidence.require_release_approval).lower()}
approval_max_age_hours = {d.evidence.approval_max_age_hours}

# ---------------------------------------------------------------------------
# Google Play policy / technical quality checks (RG-PLAY-*)
# ---------------------------------------------------------------------------
[play_policy]
# Treat upcoming requirements (DEX optimization & memory usage: 2027-02-15,
# Zero-Tap Sign-In: 2027-04-01) as blockers before their enforcement dates.
# When false, failing upcoming rules are reported at warning severity before the date
# and become blockers automatically once the date is reached (unless [rules] overrides).
enforce_upcoming = false
# Play Console store category used for DEX and memory thresholds: "app" | "game".
# A play-policy.json "app_type" value overrides this.
app_type = "app"
# Require --play-policy JSON evidence for Developer Policy Center attestations (RG-PLAY-006).
require_policy_attestations = false
# Require Data safety / privacy policy / account deletion declarations (RG-PLAY-007).
require_data_safety = false
# Require Android vitals bad-behavior metrics (RG-PLAY-004).
require_vitals = false
# Require Play memory usage P90 metrics (RG-PLAY-005).
require_memory_metrics = false
# Attestation freshness limit for reviewed_at dates in play-policy.json.
attestation_max_age_days = 365
# Current core vitals bad-behavior thresholds (percent, overall).
max_user_perceived_crash_rate = 1.09
max_user_perceived_anr_rate = 0.47
max_excessive_partial_wake_lock_rate = 5.0
# DEX code optimization threshold: eligible apps/games above these uncompressed DEX sizes
# must reach dex_min_metric_percent across applicable obfuscation/optimization/shrinking metrics.
dex_threshold_mb_app = 10.0
dex_threshold_mb_game = 50.0
dex_min_metric_percent = 25.0
# Developer Policy Center areas that must have a current attestation in play-policy.json.
# "families" is added automatically when target_audience is "children" or "mixed".
required_attestation_areas = {_toml_list(DEFAULT_REQUIRED_ATTESTATION_AREAS)}

# ---------------------------------------------------------------------------
# Rule severity overrides: "RG-..." = "blocker" | "warning" | "info" | "off"
# ---------------------------------------------------------------------------
[rules]
# "RG-SRC-001" = "blocker"   # example: make disabled R8 minification blocking
# "RG-SRC-004" = "off"       # example: disable dynamic-dependency check

# ---------------------------------------------------------------------------
# Time-boxed risk acceptances (suppress matching FAIL findings as WAIVED).
# Waivers cannot target rules in gate.unwaivable_rules, must be well-formed,
# and expire at the end of the `expires` date. Expired waivers fail RG-EVD-006.
# ---------------------------------------------------------------------------
# [[waivers]]
# rule = "RG-SRC-001"
# reason = "R8 rollout tracked in APP-123; reflection rules under test"
# owner = "release-captain@example.com"
# expires = "2027-03-31"
# artifact_sha256 = ""   # optional: restrict waiver to one artifact digest
"""
