"""Known ad, analytics, attribution and consent SDK inventory.

Used in two ways:

* Artifact inspection scans DEX class descriptors for the class prefixes below
  and reports which SDKs are actually packaged (``RG-SEC-004`` and the Concept
  section).
* Source analysis matches declared Gradle dependencies against the dependency
  prefixes to enrich the project profile before an artifact exists.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TrackerDef:
    key: str
    name: str
    category: str  # ads | analytics | crash | attribution | consent | messaging
    class_prefixes: tuple[str, ...]
    dependency_prefixes: tuple[str, ...]


TRACKERS: tuple[TrackerDef, ...] = (
    TrackerDef(
        key="admob",
        name="Google Mobile Ads (AdMob)",
        category="ads",
        class_prefixes=("Lcom/google/android/gms/ads/",),
        dependency_prefixes=("com.google.android.gms:play-services-ads", "com.google.android.gms:play-services-ads-lite"),
    ),
    TrackerDef(
        key="applovin",
        name="AppLovin MAX",
        category="ads",
        class_prefixes=("Lcom/applovin/",),
        dependency_prefixes=("com.applovin:applovin-sdk",),
    ),
    TrackerDef(
        key="ironsource",
        name="ironSource / LevelPlay",
        category="ads",
        class_prefixes=("Lcom/ironsource/", "Lcom/unity3d/ironsource/"),
        dependency_prefixes=("com.ironsource.sdk:", "com.unity3d.ads-mediation:"),
    ),
    TrackerDef(
        key="unity_ads",
        name="Unity Ads",
        category="ads",
        class_prefixes=("Lcom/unity3d/ads/",),
        dependency_prefixes=("com.unity3d.ads:unity-ads",),
    ),
    TrackerDef(
        key="facebook_ads",
        name="Meta Audience Network",
        category="ads",
        class_prefixes=("Lcom/facebook/ads/",),
        dependency_prefixes=("com.facebook.android:audience-network-sdk",),
    ),
    TrackerDef(
        key="vungle",
        name="Vungle / Liftoff",
        category="ads",
        class_prefixes=("Lcom/vungle/",),
        dependency_prefixes=("com.vungle:",),
    ),
    TrackerDef(
        key="mintegral",
        name="Mintegral",
        category="ads",
        class_prefixes=("Lcom/mbridge/msdk/", "Lcom/mintegral/"),
        dependency_prefixes=("com.mbridge.msdk.oversea:", "com.mintegral.msdk:"),
    ),
    TrackerDef(
        key="firebase_analytics",
        name="Firebase Analytics / Google Analytics for Firebase",
        category="analytics",
        class_prefixes=("Lcom/google/firebase/analytics/",),
        dependency_prefixes=("com.google.firebase:firebase-analytics",),
    ),
    TrackerDef(
        key="firebase_crashlytics",
        name="Firebase Crashlytics",
        category="crash",
        class_prefixes=("Lcom/google/firebase/crashlytics/",),
        dependency_prefixes=("com.google.firebase:firebase-crashlytics",),
    ),
    TrackerDef(
        key="sentry",
        name="Sentry",
        category="crash",
        class_prefixes=("Lio/sentry/",),
        dependency_prefixes=("io.sentry:sentry",),
    ),
    TrackerDef(
        key="mixpanel",
        name="Mixpanel",
        category="analytics",
        class_prefixes=("Lcom/mixpanel/android/",),
        dependency_prefixes=("com.mixpanel.android:mixpanel-android",),
    ),
    TrackerDef(
        key="amplitude",
        name="Amplitude",
        category="analytics",
        class_prefixes=("Lcom/amplitude/api/", "Lcom/amplitude/analytics/"),
        dependency_prefixes=("com.amplitude:android-sdk", "com.amplitude:analytics-android"),
    ),
    TrackerDef(
        key="segment",
        name="Segment",
        category="analytics",
        class_prefixes=("Lcom/segment/analytics/",),
        dependency_prefixes=("com.segment.analytics.android:analytics",),
    ),
    TrackerDef(
        key="adjust",
        name="Adjust",
        category="attribution",
        class_prefixes=("Lcom/adjust/sdk/",),
        dependency_prefixes=("com.adjust.sdk:adjust-android",),
    ),
    TrackerDef(
        key="appsflyer",
        name="AppsFlyer",
        category="attribution",
        class_prefixes=("Lcom/appsflyer/",),
        dependency_prefixes=("com.appsflyer:af-android-sdk",),
    ),
    TrackerDef(
        key="branch",
        name="Branch",
        category="attribution",
        class_prefixes=("Lio/branch/referral/",),
        dependency_prefixes=("io.branch.sdk.android:library",),
    ),
    TrackerDef(
        key="onesignal",
        name="OneSignal",
        category="messaging",
        class_prefixes=("Lcom/onesignal/",),
        dependency_prefixes=("com.onesignal:OneSignal",),
    ),
    TrackerDef(
        key="google_ump",
        name="Google User Messaging Platform (UMP consent)",
        category="consent",
        class_prefixes=("Lcom/google/android/ump/",),
        dependency_prefixes=("com.google.android.ump:user-messaging-platform",),
    ),
)

TRACKERS_BY_KEY: dict[str, TrackerDef] = {t.key: t for t in TRACKERS}
TRACKER_KEYS: frozenset[str] = frozenset(TRACKERS_BY_KEY)
ADS_TRACKER_KEYS: frozenset[str] = frozenset(t.key for t in TRACKERS if t.category == "ads")
