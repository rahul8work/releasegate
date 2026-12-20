"""Google Play policy / technical quality requirement metadata and threshold tables.

Sources (reviewed 2026-12-20):
  * Play Console technical quality requirements:
    https://support.google.com/googleplay/android-developer/answer/17492799?hl=en
  * Product Requirements (memory usage, DEX code optimization):
    https://support.google.com/googleplay/android-developer/answer/18852573?hl=en
  * Google Play Target API Level policy:
    https://support.google.com/googleplay/android-developer/answer/11917020?hl=en
  * Google Play Developer Policy Center:
    https://play.google/developer-content-policy/

These tables are referenced by the RG-PLAY-* checks and by docs/play-policy.md.
Keep this module the single source of truth so policy pack updates (dates,
thresholds, attestation areas) are easy to review.
"""

from __future__ import annotations

from datetime import date
from typing import Any

PLAY_TECH_QUALITY_URL = "https://support.google.com/googleplay/android-developer/answer/17492799?hl=en"
PLAY_PRODUCT_REQUIREMENTS_URL = "https://support.google.com/googleplay/android-developer/answer/18852573?hl=en"
PLAY_TARGET_API_URL = "https://support.google.com/googleplay/android-developer/answer/11917020?hl=en"
PLAY_DEVELOPER_POLICY_URL = "https://play.google/developer-content-policy/"
PLAY_RESTORE_CREDENTIALS_DOC_URL = "https://developer.android.com/identity/sign-in/restore-credentials"

# Enforcement dates from the pages above (reviewed 2026-12-20).
DEX_OPTIMIZATION_EFFECTIVE_DATE = date(2027, 2, 15)
MEMORY_OPTIMIZATION_EFFECTIVE_DATE = date(2027, 2, 15)
ZERO_TAP_SIGN_IN_EFFECTIVE_DATE = date(2027, 4, 1)
BLOCK_STORE_INTEGRATION_CUTOFF = date(2026, 9, 30)

# DEX code optimization: apps with > 10 MB DEX code, games with > 50 MB DEX code,
# must reach >= 25% coverage across applicable obfuscation / optimization / shrinking metrics.
DEX_METRIC_KEYS: tuple[str, ...] = ("obfuscation_percent", "optimization_percent", "shrinking_percent")

# Attestation areas mirror the Developer Policy Center categories.
ATTESTATION_AREAS: dict[str, dict[str, str]] = {
    "restricted_content": {
        "title": "Restricted content (child endangerment, inappropriate/age-restricted content, financial services, gambling, illegal activities, UGC, health, blockchain, AI-generated content)",
        "url": "https://support.google.com/googleplay/android-developer/topic/9877466",
    },
    "impersonation": {
        "title": "Impersonation",
        "url": "https://support.google.com/googleplay/android-developer/answer/9888374",
    },
    "intellectual_property": {
        "title": "Intellectual property",
        "url": "https://support.google.com/googleplay/android-developer/answer/9888072",
    },
    "user_data_privacy": {
        "title": "User data, Data safety and account deletion",
        "url": "https://support.google.com/googleplay/android-developer/answer/9888076",
    },
    "permissions_sensitive_apis": {
        "title": "Permissions and APIs that access sensitive information",
        "url": "https://support.google.com/googleplay/android-developer/answer/12579724",
    },
    "device_network_abuse": {
        "title": "Device and network abuse",
        "url": "https://support.google.com/googleplay/android-developer/answer/9888379",
    },
    "deceptive_behavior_misrepresentation": {
        "title": "Deceptive behavior and misrepresentation",
        "url": "https://support.google.com/googleplay/android-developer/answer/9888077",
    },
    "sdk_requirements": {
        "title": "Use of SDKs in apps / SDK requirements",
        "url": "https://support.google.com/googleplay/android-developer/answer/13323374",
    },
    "payments_subscriptions": {
        "title": "Payments and subscriptions (Google Play Billing)",
        "url": "https://support.google.com/googleplay/android-developer/answer/9858738",
    },
    "ads": {
        "title": "Ads policy and Families self-certified ads SDK requirements",
        "url": "https://support.google.com/googleplay/android-developer/answer/9857753",
    },
    "store_listing_metadata_content_ratings": {
        "title": "Store listing, metadata, content ratings and ratings/reviews",
        "url": "https://support.google.com/googleplay/android-developer/answer/9898842",
    },
    "spam_functionality_ux": {
        "title": "Spam, functionality, content and user experience",
        "url": "https://support.google.com/googleplay/android-developer/answer/9898783",
    },
    "malware_unwanted_software_ad_fraud": {
        "title": "Malware, mobile unwanted software, ad fraud and social engineering",
        "url": "https://support.google.com/googleplay/android-developer/answer/9888380",
    },
    "families": {
        "title": "Families policy (required when target audience includes children)",
        "url": "https://support.google.com/googleplay/android-developer/answer/9893335",
    },
}

DEFAULT_REQUIRED_ATTESTATION_AREAS: tuple[str, ...] = (
    "restricted_content",
    "impersonation",
    "intellectual_property",
    "user_data_privacy",
    "permissions_sensitive_apis",
    "device_network_abuse",
    "deceptive_behavior_misrepresentation",
    "sdk_requirements",
    "payments_subscriptions",
    "ads",
    "store_listing_metadata_content_ratings",
    "spam_functionality_ux",
    "malware_unwanted_software_ad_fraud",
)

# Memory usage optimization P90 thresholds (Anonymous RSS + Swap) in MiB.
# Converted from the GiB thresholds on the Product Requirements page (1 GiB = 1024 MiB).
# RAM tiers follow the page: 4, 6, 8, 12, 16 GB; 0-4 GB and > 18 GB are N/A.
_APPS_SERVICE_BG = {4: 1024.0, 6: 1280.0, 8: 1536.0, 12: 1792.0, 16: 2048.0}
_GAMES_SERVICE_BG = {4: 2048.0, 6: 2560.0, 8: 2816.0, 12: 3.2 * 1024.0, 16: 3584.0}
MEMORY_RSS_LIMITS_MB: dict[str, dict[str, dict[int, float | None]]] = {
    "app": {
        "foreground": {4: 2048.0, 6: 2304.0, 8: 2304.0, 12: 3328.0, 16: 4352.0},
        "user_perceived_service": dict(_APPS_SERVICE_BG),
        "background": dict(_APPS_SERVICE_BG),
        "cached": {},
    },
    "game": {
        "foreground": {4: 2304.0, 6: 2816.0, 8: 3584.0, 12: 4096.0, 16: 5120.0},
        "user_perceived_service": dict(_GAMES_SERVICE_BG),
        "background": dict(_GAMES_SERVICE_BG),
        "cached": {},
    },
}
MEMORY_APP_STATES: tuple[str, ...] = ("foreground", "user_perceived_service", "background", "cached")
MEMORY_RAM_TIERS: tuple[int, ...] = (4, 6, 8, 12, 16)
BITMAP_LIMITS_MB: dict[str, float | None] = {
    "foreground": None,
    "user_perceived_service": 200.0,
    "background": 200.0,
    "cached": 400.0,
}


def memory_rss_limit_mb(app_type: str, app_state: str, ram_tier_gb: int) -> float | None:
    """Return the Anonymous RSS + Swap P90 limit in MiB, or None when not applicable."""
    table = MEMORY_RSS_LIMITS_MB.get(app_type, {}).get(app_state, {})
    return table.get(ram_tier_gb)


def memory_bitmap_limit_mb(app_state: str) -> float | None:
    return BITMAP_LIMITS_MB.get(app_state)


def required_attestation_areas(configured: list[str] | tuple[str, ...], target_audience: str | None) -> list[str]:
    """Required attestation areas including families for children/mixed audiences."""
    areas = list(configured)
    if target_audience in ("children", "mixed") and "families" not in areas:
        areas.append("families")
    return areas


# Play policy coverage overview shown in docs/play-policy.md and JSON reports.
PLAY_POLICY_REQUIREMENTS: tuple[dict[str, Any], ...] = (
    {
        "id": "target-api-level",
        "title": "Target API Level policy (new apps/updates within one year of latest major Android release)",
        "rules": ["RG-MAN-011"],
        "status": "enforced",
        "effective_date": None,
        "url": PLAY_TARGET_API_URL,
    },
    {
        "id": "64-bit",
        "title": "64-bit native library support",
        "rules": ["RG-PLAY-001"],
        "status": "enforced",
        "effective_date": None,
        "url": PLAY_TECH_QUALITY_URL,
    },
    {
        "id": "16kb-page-size",
        "title": "16 KB memory page size support for native code apps",
        "rules": ["RG-ART-012"],
        "status": "enforced",
        "effective_date": None,
        "url": PLAY_TECH_QUALITY_URL,
    },
    {
        "id": "core-vitals",
        "title": "Core vitals / bad-behavior thresholds (crash <= 1.09%, ANR <= 0.47%, partial wake locks <= 5%)",
        "rules": ["RG-PLAY-004"],
        "status": "enforced",
        "effective_date": None,
        "url": PLAY_TECH_QUALITY_URL,
    },
    {
        "id": "dex-code-optimization",
        "title": "DEX code optimization (apps > 10 MB / games > 50 MB DEX: >= 25% across applicable metrics)",
        "rules": ["RG-PLAY-002"],
        "status": "upcoming",
        "effective_date": DEX_OPTIMIZATION_EFFECTIVE_DATE.isoformat(),
        "url": PLAY_PRODUCT_REQUIREMENTS_URL,
    },
    {
        "id": "memory-usage-optimization",
        "title": "Memory usage optimization (Anonymous RSS+Swap and bitmap P90 thresholds)",
        "rules": ["RG-PLAY-005"],
        "status": "upcoming",
        "effective_date": MEMORY_OPTIMIZATION_EFFECTIVE_DATE.isoformat(),
        "url": PLAY_PRODUCT_REQUIREMENTS_URL,
    },
    {
        "id": "zero-tap-sign-in",
        "title": "Zero-Tap Sign-In restoration via Restore Credentials API (sign-in apps; games exempt)",
        "rules": ["RG-PLAY-003"],
        "status": "upcoming",
        "effective_date": ZERO_TAP_SIGN_IN_EFFECTIVE_DATE.isoformat(),
        "url": PLAY_TECH_QUALITY_URL,
    },
    {
        "id": "permissions",
        "title": "Permissions and APIs that access sensitive information",
        "rules": ["RG-MAN-006", "RG-MAN-007", "RG-MAN-008"],
        "status": "enforced",
        "effective_date": None,
        "url": ATTESTATION_AREAS["permissions_sensitive_apis"]["url"],
    },
    {
        "id": "user-data-data-safety",
        "title": "User Data policy, Data safety declarations, privacy policy and account deletion",
        "rules": ["RG-PLAY-007", "RG-MAN-004", "RG-SEC-001"],
        "status": "enforced",
        "effective_date": None,
        "url": ATTESTATION_AREAS["user_data_privacy"]["url"],
    },
    {
        "id": "ads-and-sdks",
        "title": "Ads, SDK requirements, blocked/unwanted SDKs and tracker inventory",
        "rules": ["RG-SEC-004", "RG-PLAY-006", "RG-PLAY-007"],
        "status": "enforced",
        "effective_date": None,
        "url": ATTESTATION_AREAS["ads"]["url"],
    },
    {
        "id": "developer-content-policies",
        "title": "Developer Policy Center content and conduct policies (attested per area)",
        "rules": ["RG-PLAY-006"],
        "status": "enforced",
        "effective_date": None,
        "url": PLAY_DEVELOPER_POLICY_URL,
    },
    {
        "id": "play-upload-integrity",
        "title": "App bundle / signing / versionCode uniqueness and size requirements",
        "rules": ["RG-ART-003", "RG-ART-004", "RG-ART-005", "RG-ART-006", "RG-ART-008", "RG-ART-011", "RG-ART-016"],
        "status": "enforced",
        "effective_date": None,
        "url": "https://support.google.com/googleplay/android-developer/answer/9859372",
    },
)
