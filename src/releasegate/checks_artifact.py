"""Per-artifact checks (RG-ART-*, RG-MAN-*, RG-SEC-*) for one readable APK/AAB."""

from __future__ import annotations

import fnmatch
import re
from typing import Any

from .artifact import ArtifactInfo
from .manifest import (
    get_application,
    get_cleartext_http_deeplinks,
    get_components,
    get_permissions,
    get_unprotected_exported_components,
)
from .policy import RESTRICTED_PERMISSIONS
from .runtime import GateState, Recorder
from .xmlmodel import to_bool, to_int

_APP_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")


def _signing_kwargs(art: ArtifactInfo) -> dict[str, Any]:
    return {"artifact": art.path, "artifact_sha": art.sha256, "location": art.path}


def run_artifact_checks(state: GateState, art: ArtifactInfo) -> None:
    rec = state.recorder
    assert rec is not None
    policy = state.policy
    manifest = art.manifest
    app = get_application(manifest)
    ak = _signing_kwargs(art)
    rec_ = rec

    # ===================================================================== ART
    # RG-ART-002 Application identity
    allowed_ids = policy.android.allowed_application_ids
    if not art.app_id:
        rec_.failed(
            "RG-ART-002", "Artifact manifest does not declare a package/applicationId",
            observed=None, expected="valid applicationId, e.g. com.example.app", **ak,
        )
    elif not _APP_ID_RE.fullmatch(art.app_id):
        rec_.failed(
            "RG-ART-002", f"Packaged applicationId {art.app_id!r} is not a valid Android application ID",
            observed=art.app_id, expected="valid two-or-more-segment applicationId (letters, digits, underscores)", **ak,
        )
    elif allowed_ids and art.app_id not in allowed_ids:
        rec_.failed(
            "RG-ART-002", f"Packaged applicationId {art.app_id} is not in android.allowed_application_ids",
            observed=art.app_id, expected=allowed_ids, details={"allowed_application_ids": allowed_ids}, **ak,
        )
    else:
        rec_.passed(
            "RG-ART-002",
            f"Packaged applicationId {art.app_id} is valid"
            + (" and matches android.allowed_application_ids" if allowed_ids else ""),
            observed=art.app_id, expected=allowed_ids or "valid applicationId", **ak,
        )

    # RG-ART-003 Version fields
    vc_issues: list[str] = []
    min_vc, max_vc = policy.android.min_version_code, policy.android.max_version_code
    if art.version_code is None:
        vc_issues.append(f"versionCode is missing or not an integer (raw: {art.version_code_raw!r})")
    elif not (min_vc <= art.version_code <= max_vc):
        vc_issues.append(f"versionCode {art.version_code} is outside allowed range {min_vc}..{max_vc}")
    if not art.version_name:
        vc_issues.append("versionName is missing or empty")
    if vc_issues:
        rec_.failed(
            "RG-ART-003", "; ".join(vc_issues),
            observed={"version_code": art.version_code_raw, "version_name": art.version_name},
            expected={"version_code": f"{min_vc}..{max_vc}", "version_name": "non-empty string"}, **ak,
        )
    else:
        rec_.passed(
            "RG-ART-003",
            f"Version metadata is valid: versionCode {art.version_code}, versionName {art.version_name}",
            observed={"version_code": art.version_code, "version_name": art.version_name}, **ak,
        )

    # RG-004 Signature present and valid
    signing = art.signing
    schemes_txt = ", ".join(signing.schemes) if signing.schemes else "none"
    signer_dns = ", ".join(c.subject for c in signing.certs[:2]) if signing.certs else "unknown signer"
    if signing.verified is True:
        rec_.passed(
            "RG-ART-004",
            f"Signature verified with {signing.verification_tool}: scheme(s) {schemes_txt}; signer {signer_dns}",
            observed={"verified": True, "schemes": signing.schemes},
            expected="valid APK/JAR signature", details={"signing": signing.to_dict()}, **ak,
        )
    elif signing.verified is False:
        err = signing.verification_error or "no valid signature found"
        rec_.failed(
            "RG-ART-004",
            f"Artifact signature is invalid or missing ({signing.verification_tool}): {err}",
            observed={"verified": False, "schemes": signing.schemes, "error": signing.verification_error},
            expected="valid APK/JAR signature", details={"signing": signing.to_dict()}, **ak,
        )
    elif signing.present:
        rec_.passed(
            "RG-ART-004",
            f"Signature structure present (structural inspection; schemes: {schemes_txt}; signer {signer_dns}). "
            "Cryptographic verification was not performed because apksigner/jarsigner was unavailable.",
            observed={"present": True, "verified": None, "schemes": signing.schemes},
            expected="valid APK/JAR signature",
            details={"signing": signing.to_dict()},
            remediation=(
                "Install Android build-tools (apksigner) or a JDK (jarsigner) and make it available via ANDROID_HOME/"
                "JAVA_HOME/PATH so ReleaseGate can cryptographically verify the signature."
            ),
            **ak,
        )
    else:
        rec_.failed(
            "RG-ART-004",
            "Artifact is unsigned: no valid APK signing block/v1 signature or JAR signature files were found"
            + (f" ({signing.verification_error})" if signing.verification_error else ""),
            observed={"present": False, "schemes": signing.schemes},
            expected="valid APK/JAR signature", details={"signing": signing.to_dict()}, **ak,
        )

    # RG-ART-005 Debug certificate
    certs = signing.certs
    if not certs:
        rec_.skipped(
            "RG-ART-005",
            "No signer certificates were extracted from the artifact (see RG-ART-004)",
            **ak,
        )
    else:
        debug_certs = [c for c in certs if c.is_debug]
        if debug_certs:
            rec_.failed(
                "RG-ART-005",
                f"Artifact is signed with the Android debug certificate: {debug_certs[0].subject} "
                f"(SHA-256 {debug_certs[0].sha256[:16]}…)",
                observed=[c.to_dict() for c in certs], expected="release/upload signer certificate",
                details={"debug_certificates": [c.to_dict() for c in debug_certs]}, **ak,
            )
        else:
            rec_.passed(
                "RG-ART-005",
                f"Artifact is not signed with the Android debug certificate ({len(certs)} signer certificate(s): {certs[0].subject})",
                observed=[c.sha256 for c in certs], expected="non-debug signer", **ak,
            )

    # RG-ART-006 Signer allowlist
    allowed_digests = policy.android.allowed_signing_digests
    if not allowed_digests:
        rec_.skipped(
            "RG-ART-006",
            "No android.allowed_signing_digests configured; signer allowlist check skipped",
            **ak,
        )
    elif not certs:
        rec_.skipped(
            "RG-ART-006",
            "No signer certificates available to compare against android.allowed_signing_digests",
            **ak,
        )
    else:
        disallowed = [c for c in certs if c.sha256 not in allowed_digests]
        if disallowed:
            rec_.failed(
                "RG-ART-006",
                f"{len(disallowed)} signer certificate(s) are not in android.allowed_signing_digests: "
                + ", ".join(f"{c.subject} ({c.sha256[:16]}…)" for c in disallowed[:3]),
                observed=[{"subject": c.subject, "sha256": c.sha256} for c in disallowed],
                expected=allowed_digests, details={"signers": [c.to_dict() for c in certs]}, **ak,
            )
        else:
            rec_.passed(
                "RG-ART-006",
                f"All {len(certs)} signer certificate(s) match android.allowed_signing_digests",
                observed=[c.sha256 for c in certs], expected=allowed_digests, **ak,
            )

    # RG-ART-007 Modern APK signature scheme
    if art.type != "apk":
        rec_.skipped("RG-ART-007", "Not applicable to AAB artifacts (JAR-signed upload bundles)", **ak)
    elif art.target_sdk is None:
        rec_.skipped("RG-ART-007", "targetSdk is unknown; cannot evaluate APK Signature Scheme v2+ requirement", **ak)
    elif art.target_sdk < 30:
        rec_.skipped(
            "RG-ART-007",
            f"APK Signature Scheme v2+ is only mandatory for targetSdk >= 30 (artifact targetSdk {art.target_sdk})",
            **ak,
        )
    elif not signing.schemes:
        rec_.skipped("RG-ART-007", "No signature schemes detected (artifact is unsigned; see RG-ART-004)", **ak)
    elif any(s in signing.schemes for s in ("v2", "v3", "v3.1")):
        rec_.passed(
            "RG-ART-007",
            f"APK targeting SDK {art.target_sdk} uses modern signature scheme(s): {', '.join(signing.schemes)}",
            observed=signing.schemes, expected="v2, v3 or v3.1", **ak,
        )
    else:
        rec_.failed(
            "RG-ART-007",
            f"APK targeting SDK {art.target_sdk} is signed only with {', '.join(signing.schemes)}; "
            "Android 11+ requires APK Signature Scheme v2 or newer",
            observed=signing.schemes, expected="v2, v3 or v3.1", **ak,
        )

    # RG-ART-008 AAB for Play production
    if not policy.gate.play_aab_only:
        rec_.skipped("RG-ART-008", "gate.play_aab_only is false; Play AAB requirement not enforced", **ak)
    elif policy.gate.track != "production":
        rec_.skipped(
            "RG-ART-008",
            f"Play AAB requirement only applies to the production track (current track: {policy.gate.track})",
            **ak,
        )
    elif art.type == "aab":
        rec_.passed("RG-ART-008", "An .aab artifact is supplied for Play production as required by gate.play_aab_only", **ak)
    else:
        rec_.failed(
            "RG-ART-008",
            "gate.play_aab_only is true for the production track, but an APK was supplied instead of an .aab",
            observed=art.type, expected="aab", **ak,
        )

    # RG-ART-010 Flutter debug/JIT build
    if not art.is_flutter:
        rec_.skipped("RG-ART-010", f"Artifact is not a Flutter build (framework: {art.framework}); check not applicable", **ak)
    elif art.flutter_debug_kernel_blob:
        rec_.failed(
            "RG-ART-010",
            "Flutter artifact contains assets/flutter_assets/kernel_blob.bin: this is a debug/JIT build, not a release AOT build",
            observed={"kernel_blob.bin": True}, expected="AOT release artifact without kernel_blob.bin", **ak,
        )
    else:
        rec_.passed(
            "RG-ART-010",
            "Flutter release artifact does not contain debug/JIT kernel_blob.bin",
            observed={"kernel_blob.bin": False}, **ak,
        )

    # RG-ART-011 Size budget
    limit_mb = policy.size.max_apk_mb if art.type == "apk" else policy.size.max_aab_mb
    observed_mb = round(art.size_mb, 2)
    if art.size_bytes > limit_mb * 1024 * 1024:
        rec_.failed(
            "RG-ART-011",
            f"{art.type.upper()} size {observed_mb} MiB exceeds the configured budget of {limit_mb} MiB",
            observed=observed_mb, expected=f"<= {limit_mb} MiB", **ak,
        )
    else:
        rec_.passed(
            "RG-ART-011",
            f"{art.type.upper()} size {observed_mb} MiB is within the {limit_mb} MiB budget",
            observed=observed_mb, expected=f"<= {limit_mb} MiB", **ak,
        )

    # RG-ART-012 16 KB page-size alignment
    if not policy.android.require_16kb_alignment:
        rec_.skipped("RG-ART-012", "android.require_16kb_alignment is false; 16 KB alignment check skipped", **ak)
    elif not art.native_libs:
        rec_.passed("RG-ART-012", "No native libraries are packaged; 16 KB page-size alignment is not applicable", **ak)
    else:
        bad = [n for n in art.native_libs if not n.aligned]
        abis = ", ".join(art.abis)
        if bad:
            examples = "; ".join(
                f"{n.module + '/' if n.module else ''}{n.abi}/{n.name} "
                f"(ELF p_align={'/'.join(hex(a) for a in n.load_aligns[:2]) or 'unparsed'}, "
                f"ZIP offset alignment={'aligned' if n.zip_aligned_16k else ('unaligned' if n.zip_aligned_16k is False else 'n/a')})"
                for n in bad[:4]
            )
            rec_.failed(
                "RG-ART-012",
                f"{len(bad)} of {len(art.native_libs)} native library file(s) are not 16 KB page-size aligned across {abis}: {examples}",
                observed={"unaligned_libs": len(bad), "total_libs": len(art.native_libs)},
                expected="every ELF LOAD segment and stored .so ZIP entry aligned to >= 16384 bytes",
                details={"unaligned": [n.to_dict() for n in bad[:25]], "abis": list(art.abis)}, **ak,
            )
        else:
            min_align = min((n.min_load_align for n in art.native_libs if n.min_load_align), default=None)
            rec_.passed(
                "RG-ART-012",
                f"All {len(art.native_libs)} native library file(s) across {abis} support 16 KB page sizes"
                + (f" (minimum LOAD p_align {hex(min_align)})" if min_align else ""),
                observed={"unaligned_libs": 0, "total_libs": len(art.native_libs), "min_load_align": min_align},
                **ak,
            )

    # RG-ART-013 Baseline profile packaged
    if art.baseline_profile_packaged:
        rec_.passed(
            "RG-ART-013",
            "Baseline profile entry found in artifact: " + ", ".join(art.baseline_profile_entries[:3]),
            details={"entries": list(art.baseline_profile_entries)}, **ak,
        )
    else:
        remediation = None
        if state.project.facts.baseline_profile_configured and state.project.model.is_android_project:
            remediation = (
                "Source configures a baseline profile but the artifact does not package one: verify the "
                "androidx.baselineprofile plugin is applied to the app module and the generated baseline-prof.txt is "
                "in src/main (or merged into the variant) before building."
            )
        rec_.failed(
            "RG-ART-013",
            "No baseline profile entry (assets/dexopt/baseline.prof or AAB profile metadata) is packaged in the artifact",
            expected="assets/dexopt/baseline.prof (APK) or BUNDLE-METADATA/.../baseline.prof (AAB)",
            remediation=remediation, **ak,
        )

    # RG-ART-014 Debug/test libraries
    if art.debug_libs:
        desc = ", ".join(f"{name} ({len(info['evidence'])} class sample(s))" for name, info in sorted(art.debug_libs.items()))
        rec_.failed(
            "RG-ART-014",
            f"Debug/test libraries are packaged in release DEX: {desc}",
            observed=sorted(art.debug_libs.keys()), expected="no test frameworks or debug inspectors in release",
            details={"libraries": {k: v["evidence"] for k, v in art.debug_libs.items()}}, **ak,
        )
    else:
        rec_.passed(
            "RG-ART-014",
            "No JUnit/AndroidX Test/MockK/LeakCanary/Chucker classes were found in release DEX",
            **ak,
        )

    # RG-ART-015 Prohibited files
    if art.prohibited_files:
        rec_.failed(
            "RG-ART-015",
            f"{len(art.prohibited_files)} prohibited keystore/private-key/local-config file(s) are packaged: "
            + ", ".join(art.prohibited_files[:5]),
            observed=art.prohibited_files, expected="no keystores, private keys, .env or local.properties in artifact",
            details={"files": list(art.prohibited_files)}, **ak,
        )
    else:
        rec_.passed("RG-ART-015", "No keystore, private-key or local configuration files are packaged", **ak)

    # RG-ART-016 Version code progression versus last published release
    published_baseline = policy.android.last_published_version_code
    if published_baseline is None:
        rec_.skipped(
            "RG-ART-016",
            "No android.last_published_version_code configured (or --last-published-version-code); "
            "cannot compare against the published release versionCode",
            **ak,
        )
    elif art.version_code is None:
        rec_.failed(
            "RG-ART-016",
            f"Packaged versionCode is missing or non-integer (raw: {art.version_code_raw!r}); cannot prove it is "
            f"newer than the last published versionCode {published_baseline}",
            observed=art.version_code_raw, expected=f"> {published_baseline}",
            details={"last_published_version_code": published_baseline, "track": policy.gate.track}, **ak,
        )
    elif art.version_code <= published_baseline:
        rec_.failed(
            "RG-ART-016",
            f"Packaged versionCode {art.version_code} is not greater than the last published versionCode "
            f"{published_baseline} for track '{policy.gate.track}'; bump versionCode to at least {published_baseline + 1}",
            observed=art.version_code, expected=f"> {published_baseline}",
            details={
                "last_published_version_code": published_baseline,
                "track": policy.gate.track,
                "minimum_next_version_code": published_baseline + 1,
            },
            remediation=(
                f"Increment versionCode above {published_baseline} (minimum {published_baseline + 1}) in the app "
                "module's defaultConfig/flavors, rebuild the artifact, and rerun the gate. Keep "
                "android.last_published_version_code or --last-published-version-code in sync with the latest release "
                "on the target Play track."
            ),
            **ak,
        )
    else:
        rec_.passed(
            "RG-ART-016",
            f"Packaged versionCode {art.version_code} is newer than the last published versionCode "
            f"{published_baseline} (track '{policy.gate.track}')",
            observed=art.version_code, expected=f"> {published_baseline}", **ak,
        )

    # ===================================================================== MAN
    # RG-MAN-001 debuggable
    debuggable = to_bool(app.get("debuggable")) if app is not None else None
    if debuggable is True:
        rec_.failed(
            "RG-MAN-001", "Packaged manifest sets android:debuggable=\"true\" on <application>",
            observed=True, expected=False, **ak,
        )
    else:
        rec_.passed(
            "RG-MAN-001", "Packaged manifest is not debuggable (android:debuggable is absent or false)",
            observed=bool(debuggable), expected=False, **ak,
        )

    # RG-MAN-002 testOnly
    test_only = to_bool(app.get("testOnly")) if app is not None else None
    if test_only is True:
        rec_.failed(
            "RG-MAN-002", "Packaged manifest sets android:testOnly=\"true\" on <application>",
            observed=True, expected=False, **ak,
        )
    else:
        rec_.passed("RG-MAN-002", "Packaged manifest is not marked testOnly", observed=False, expected=False, **ak)

    # RG-MAN-003 cleartext traffic
    cleartext_raw = app.get("usesCleartextTraffic") if app is not None else None
    cleartext = to_bool(cleartext_raw)
    if cleartext is True:
        rec_.failed(
            "RG-MAN-003", "Packaged manifest sets android:usesCleartextTraffic=\"true\" on <application>",
            observed=True, expected=False, **ak,
        )
    elif cleartext is None and art.target_sdk is not None and art.target_sdk < 28:
        rec_.failed(
            "RG-MAN-003",
            f"usesCleartextTraffic is not declared, but targetSdk {art.target_sdk} (< 28) allows cleartext traffic by default",
            observed=f"implicit true (targetSdk {art.target_sdk})", expected="cleartext disabled (targetSdk >= 28 or explicit false)", **ak,
        )
    elif cleartext is None and art.target_sdk is None:
        rec_.skipped("RG-MAN-003", "usesCleartextTraffic is absent and targetSdk is unknown; cannot determine default", **ak)
    else:
        rec_.passed(
            "RG-MAN-003",
            "Cleartext production traffic is disabled"
            + (" (explicit usesCleartextTraffic=false)" if cleartext is False else f" by default for targetSdk {art.target_sdk}"),
            observed=False, expected=False, **ak,
        )

    # RG-MAN-004 backup posture
    if app is None:
        rec_.skipped("RG-MAN-004", "No <application> element found in manifest", **ak)
    else:
        backup_raw = app.get("allowBackup")
        allow_backup = to_bool(backup_raw)
        backup_defaulted = allow_backup is None
        if allow_backup is None:
            allow_backup = True
        backup_rules = [name for name, attr in (("dataExtractionRules", "dataExtractionRules"),
                                                ("fullBackupContent", "fullBackupContent"))
                        if app.attr(attr) is not None]
        mode = policy.manifest.backup_policy
        if mode == "allow":
            rec_.passed(
                "RG-MAN-004", "manifest.backup_policy is 'allow'; allowBackup posture accepted without restriction",
                observed={"allowBackup": allow_backup}, **ak,
            )
        elif not allow_backup:
            rec_.passed("RG-MAN-004", "android:allowBackup is false; backup is disabled", observed={"allowBackup": False}, **ak)
        elif mode == "block":
            rec_.failed(
                "RG-MAN-004",
                "android:allowBackup is enabled"
                + (" (default)" if backup_defaulted else "")
                + f" while manifest.backup_policy='block' forbids backups"
                + (f"; declared rules: {', '.join(backup_rules)}" if backup_rules else ""),
                observed={"allowBackup": True, "backup_rules": backup_rules},
                expected="allowBackup=false (manifest.backup_policy=block)",
                severity_override="blocker", **ak,
            )
        elif backup_rules:
            rec_.passed(
                "RG-MAN-004",
                f"allowBackup is enabled but scoped by {', '.join(backup_rules)}; review the rules content for sensitive data",
                observed={"allowBackup": True, "backup_rules": backup_rules}, **ak,
            )
        else:
            rec_.failed(
                "RG-MAN-004",
                "android:allowBackup is enabled"
                + (" (default when absent)" if backup_defaulted else "")
                + " without dataExtractionRules or fullBackupContent rules",
                observed={"allowBackup": True, "backup_rules": []},
                expected="allowBackup=false, or dataExtractionRules/fullBackupContent scoping backup, or manifest.backup_policy=allow",
                **ak,
            )

    # RG-MAN-005 exported components
    components = get_components(manifest)
    exported = [c for c in components if c["exported"]]
    unprotected = get_unprotected_exported_components(manifest)
    if unprotected:
        rec_.failed(
            "RG-MAN-005",
            f"{len(unprotected)} exported component(s) lack a permission and are not the launcher activity: "
            + ", ".join(f"{c['tag']} {c['name']}" for c in unprotected[:5]),
            observed=[{"tag": c["tag"], "name": c["name"], "permission": c["permission"]} for c in unprotected],
            expected="exported=false, a signature-level android:permission, or reviewed deep-link surface",
            details={"unprotected": unprotected, "exported_total": len(exported)}, **ak,
        )
    else:
        rec_.passed(
            "RG-MAN-005",
            f"No unprotected non-launcher exported components ({len(exported)} exported component(s) are launcher or permission-protected)",
            observed={"unprotected": 0, "exported_total": len(exported)}, **ak,
        )

    # RG-MAN-006 restricted permissions review
    perms = get_permissions(manifest)
    review_allow = set(policy.permissions.review_allow)
    restricted = [p for p in perms if p in RESTRICTED_PERMISSIONS and p not in review_allow]
    reviewed_restricted = [p for p in perms if p in RESTRICTED_PERMISSIONS and p in review_allow]
    if restricted:
        rec_.failed(
            "RG-MAN-006",
            f"{len(restricted)} restricted/special-access permission(s) require review or removal: " + ", ".join(restricted),
            observed=restricted, expected="absent or listed in permissions.review_allow",
            details={"restricted_permissions": restricted, "reviewed_allowed": reviewed_restricted, "all_permissions": perms}, **ak,
        )
    else:
        rec_.passed(
            "RG-MAN-006",
            f"No unreviewed restricted permissions among {len(perms)} packaged permission(s)"
            + (f" ({len(reviewed_restricted)} approved via permissions.review_allow)" if reviewed_restricted else ""),
            details={"reviewed_allowed": reviewed_restricted, "all_permissions": perms}, **ak,
        )

    # RG-MAN-007 denied permissions
    deny_patterns = policy.permissions.deny
    if not deny_patterns:
        rec_.skipped("RG-MAN-007", "No permissions.deny configured; denied-permission check skipped", **ak)
    else:
        denied_hits = [p for p in perms if _matches_any(p, deny_patterns)]
        if denied_hits:
            rec_.failed(
                "RG-MAN-007",
                "Packaged permissions match permissions.deny: " + ", ".join(denied_hits),
                observed=denied_hits, expected="no permissions matching permissions.deny",
                details={"denied": denied_hits, "deny_policy": deny_patterns}, **ak,
            )
        else:
            rec_.passed(
                "RG-MAN-007",
                f"None of the {len(perms)} packaged permissions match the {len(deny_patterns)} denied permission pattern(s)",
                expected="no permissions matching permissions.deny", **ak,
            )

    # RG-MAN-008 permissions allowlist
    allow_only = policy.permissions.allow_only
    if not allow_only:
        rec_.skipped("RG-MAN-008", "No permissions.allow_only configured; allowlist check skipped", **ak)
    else:
        outside = [p for p in perms if not _matches_any(p, allow_only)]
        if outside:
            rec_.failed(
                "RG-MAN-008",
                "Packaged permissions are outside permissions.allow_only: " + ", ".join(outside),
                observed=outside, expected=allow_only, details={"outside_allowlist": outside, "all_permissions": perms}, **ak,
            )
        else:
            rec_.passed(
                "RG-MAN-008",
                f"All {len(perms)} packaged permissions are within permissions.allow_only",
                observed=perms, expected=allow_only, **ak,
            )

    # RG-MAN-009 network security config
    if not policy.manifest.require_network_security_config:
        rec_.skipped(
            "RG-MAN-009",
            "manifest.require_network_security_config is false; network security config check skipped",
            **ak,
        )
    else:
        nsc = app.get("networkSecurityConfig") if app is not None else None
        if nsc:
            rec_.passed(
                "RG-MAN-009",
                f"Manifest declares android:networkSecurityConfig ({nsc}); review the referenced resource for release safety",
                observed=str(nsc), **ak,
            )
        else:
            rec_.failed(
                "RG-MAN-009",
                "manifest.require_network_security_config is true, but <application> does not declare android:networkSecurityConfig",
                observed=None, expected="@xml/network_security_config reference", **ak,
            )

    # RG-MAN-010 cleartext http deep links
    http_links = get_cleartext_http_deeplinks(manifest)
    if http_links:
        rec_.failed(
            "RG-MAN-010",
            f"{len(http_links)} component(s) register cleartext http:// deep links: "
            + ", ".join(f"{l['component']} ({', '.join(l['hosts']) or 'http'})" for l in http_links[:4]),
            observed=http_links, expected="https:// App Links or non-http custom schemes", details={"http_deeplinks": http_links}, **ak,
        )
    else:
        rec_.passed("RG-MAN-010", "No intent-filter registers a cleartext http:// deep-link scheme", **ak)

    # RG-MAN-011 targetSdk
    min_target = policy.android.min_target_sdk
    if art.target_sdk is None:
        rec_.failed(
            "RG-MAN-011",
            f"Packaged targetSdkVersion is missing or non-numeric (raw: {art.target_sdk_raw!r}); policy requires >= {min_target}",
            observed=art.target_sdk_raw, expected=f">= {min_target}", **ak,
        )
    elif art.target_sdk < min_target:
        rec_.failed(
            "RG-MAN-011",
            f"Packaged targetSdk {art.target_sdk} is below the policy minimum {min_target} "
            f"(policy pack {policy.pack_version})",
            observed=art.target_sdk, expected=f">= {min_target}",
            remediation=(
                f"Raise targetSdk to at least {min_target} (and compileSdk to the matching platform), fix Android "
                "behavior changes, rebuild and retest. Only lower android.min_target_sdk with documented approval "
                "for non-Play tracks."
            ),
            **ak,
        )
    else:
        rec_.passed(
            "RG-MAN-011",
            f"Packaged targetSdk {art.target_sdk} meets the policy minimum {min_target}",
            observed=art.target_sdk, expected=f">= {min_target}", **ak,
        )

    # RG-MAN-012 minSdk
    floor = policy.android.min_supported_sdk
    if art.min_sdk is None:
        rec_.failed(
            "RG-MAN-012",
            f"Packaged minSdkVersion is missing or non-numeric (raw: {art.min_sdk_raw!r}); policy floor is {floor}",
            observed=art.min_sdk_raw, expected=f">= {floor}", **ak,
        )
    elif art.min_sdk < floor:
        rec_.failed(
            "RG-MAN-012",
            f"Packaged minSdk {art.min_sdk} is below the policy floor {floor}",
            observed=art.min_sdk, expected=f">= {floor}", **ak,
        )
    else:
        rec_.passed(
            "RG-MAN-012",
            f"Packaged minSdk {art.min_sdk} meets the policy floor {floor}",
            observed=art.min_sdk, expected=f">= {floor}", **ak,
        )

    # ===================================================================== SEC
    # RG-SEC-001 hardcoded secrets
    if art.secret_count:
        patterns = sorted({m["pattern"] for m in art.secrets})
        rec_.failed(
            "RG-SEC-001",
            f"{art.secret_count} hardcoded secret match(es) detected (patterns: {', '.join(patterns)}); values are redacted in this report",
            observed={"matches": art.secrets, "total": art.secret_count},
            expected="no hardcoded secrets/private keys in manifest, DEX, resources or assets",
            details={"matches": art.secrets, "total": art.secret_count, "scanned_text_files": art.scanned_text_files}, **ak,
        )
    else:
        rec_.passed(
            "RG-SEC-001",
            "No hardcoded secrets matched built-in or custom patterns in manifest values, DEX strings, resources or text assets",
            details={"scanned_text_files": art.scanned_text_files}, **ak,
        )

    # RG-SEC-002 insecure http URLs
    if art.http_url_count:
        rec_.failed(
            "RG-SEC-002",
            f"{art.http_url_count} cleartext http:// endpoint(s) referenced in the artifact (e.g. "
            + ", ".join(u["url"] for u in art.http_urls[:3]) + ")",
            observed={"count": art.http_url_count, "urls": art.http_urls},
            expected="https:// endpoints only (or allowlisted non-runtime namespace URLs)",
            details={"urls": art.http_urls, "total": art.http_url_count}, **ak,
        )
    else:
        rec_.passed("RG-SEC-002", "No non-allowlisted cleartext http:// endpoints were found in artifact strings/resources", **ak)

    # RG-SEC-003 placeholders
    if art.placeholder_count:
        patterns = sorted({p["pattern"] for p in art.placeholders})
        sources = sorted({p["source"] for p in art.placeholders})
        rec_.failed(
            "RG-SEC-003",
            f"{art.placeholder_count} placeholder/development match(es) for patterns [{', '.join(patterns)}] in "
            f"{len(sources)} source(s): {', '.join(sources[:4])}",
            observed={"patterns": patterns, "matches": art.placeholders},
            expected="no placeholder/dev hosts or values in release artifact",
            details={"matches": art.placeholders, "total": art.placeholder_count}, **ak,
        )
    else:
        rec_.passed("RG-SEC-003", "No configured placeholder or development host patterns were found in the artifact", **ak)

    # RG-SEC-004 blocked trackers
    blocked_trackers = policy.privacy.blocked_trackers
    if not blocked_trackers:
        rec_.skipped("RG-SEC-004", "No privacy.blocked_trackers configured; blocked-SDK check skipped", **ak)
    else:
        hits = [k for k in blocked_trackers if k in art.trackers]
        if hits:
            rec_.failed(
                "RG-SEC-004",
                "Blocked ad/analytics SDK(s) detected in release DEX: "
                + ", ".join(f"{k} ({art.trackers[k]['name']})" for k in hits),
                observed={k: art.trackers[k] for k in hits}, expected=f"none of {blocked_trackers}",
                details={"detected": {k: art.trackers[k] for k in hits}, "all_trackers": sorted(art.trackers)}, **ak,
            )
        else:
            rec_.passed(
                "RG-SEC-004",
                f"None of the blocked SDK keys ({', '.join(blocked_trackers)}) were detected in the artifact"
                + (f"; detected inventory: {', '.join(sorted(art.trackers))}" if art.trackers else "; no tracked ad/analytics SDKs detected"),
                **ak,
            )


def _matches_any(value: str, patterns: list[str]) -> bool:
    for raw in patterns:
        pattern = raw.strip()
        if not pattern:
            continue
        if "*" in pattern or "?" in pattern:
            if fnmatch.fnmatch(value, pattern):
                return True
        elif value == pattern:
            return True
    return False
