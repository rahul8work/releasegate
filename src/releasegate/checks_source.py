"""Source/project checks (RG-PRJ-*, RG-SRC-*) and source<->artifact drift checks (RG-DRF-*)."""

from __future__ import annotations

import fnmatch
from typing import Any

from .gradle import AndroidModule, GradleDependency, UNRESOLVED, is_resolved
from .model import Finding
from .rules import RULES, RULES_BY_ID
from .runtime import GateState, Recorder

DRIFT_RULE_IDS: tuple[str, ...] = tuple(r.id for r in RULES if r.id.startswith("RG-DRF-"))
# Project/source checks owned by this module. RG-PLAY-003 also applies to source facts, but it is
# emitted by checks_play.run_play_global_checks (never by this module's no-project skip loop).
SOURCE_ONLY_RULE_IDS: tuple[str, ...] = tuple(
    r.id for r in RULES if r.applies == "source" and not r.id.startswith("RG-PLAY-")
)


def _source_skip_all(state: GateState, reason: str) -> None:
    rec = state.recorder
    assert rec is not None
    for rule_id in SOURCE_ONLY_RULE_IDS:
        rec.skipped(rule_id, reason, location=str(state.project.root))


def run_source_checks(state: GateState) -> None:
    rec = state.recorder
    assert rec is not None
    ctx = state.project
    model = ctx.model
    facts = ctx.facts
    policy = state.policy

    if not model.is_android_project:
        if not ctx.has_project_markers and not policy.gate.require_project:
            rec.skipped(
                "RG-PRJ-001",
                "No Gradle Android project detected at the project path; continuing in artifact-only mode "
                "(set gate.require_project=true to make a project mandatory)",
                location=str(ctx.root),
            )
            reason = "No supported Android project detected; source rules skipped (artifact-only mode)"
        else:
            rec.failed(
                "RG-PRJ-001",
                "No supported Android Gradle application project was detected "
                f"(project markers present: {ctx.has_project_markers}; app modules found: {len(model.app_modules)})",
                expected="settings.gradle(.kts) with at least one com.android.application module",
                location=str(ctx.root),
                details={"has_project_markers": ctx.has_project_markers, "notes": list(model.notes)},
            )
            reason = "No supported Android project detected"
        for rule_id in SOURCE_ONLY_RULE_IDS:
            if rule_id == "RG-PRJ-001":
                continue
            rec.skipped(rule_id, reason, location=str(ctx.root))
        return

    # ---------------------------------------------------------------- RG-PRJ-001
    rec.passed(
        "RG-PRJ-001",
        f"Detected {len(model.app_modules)} app module(s), {len(model.library_modules)} library/feature "
        f"module(s) in {model.name} ({len(model.app_modules[0].plugins)} plugins on primary app module)",
        location=str(ctx.root),
        details={
            "project": model.name,
            "app_modules": [m.path for m in model.app_modules],
            "library_modules": [m.path for m in model.library_modules],
            "kind": facts.kind,
        },
    )

    # ---------------------------------------------------------------- RG-PRJ-002
    if model.wrapper_pinned:
        rec.passed(
            "RG-PRJ-002",
            f"Gradle wrapper is pinned to {model.wrapper_version}",
            location=model.settings_file or str(ctx.root),
            details={"version": model.wrapper_version},
        )
    else:
        issues = "; ".join(model.wrapper_issues) if model.wrapper_issues else "wrapper is not pinned to a versioned Gradle distribution"
        rec.failed(
            "RG-PRJ-002",
            f"Gradle wrapper is not pinned: {issues}",
            expected="gradle/wrapper/gradle-wrapper.properties pointing at gradle-<version>-bin/all.zip plus gradlew and wrapper jar",
            location="gradle/wrapper/gradle-wrapper.properties",
            details={"version": model.wrapper_version, "issues": list(model.wrapper_issues)},
        )

    # ------------------------------------------------------------------ RG-PRJ-003
    required_fields = ("namespace", "application_id", "version_code", "version_name", "min_sdk", "target_sdk")
    missing: list[str] = []
    for module in model.app_modules:
        miss = [f for f in required_fields if not is_resolved(getattr(module, f))]
        if miss:
            missing.append(f"{module.path}: {', '.join(miss)}")
    if missing:
        rec.failed(
            "RG-PRJ-003",
            "App module(s) have unresolved or missing SDK/version declarations: " + "; ".join(missing),
            expected="namespace, applicationId, minSdk, targetSdk, versionCode and versionName declared in each app module",
            location=model.app_modules[0].build_file if model.app_modules else str(ctx.root),
            details={"missing": missing},
        )
    else:
        rec.passed(
            "RG-PRJ-003",
            "All app modules declare namespace, applicationId, minSdk, targetSdk, versionCode and versionName",
            location=model.app_modules[0].build_file if model.app_modules else str(ctx.root),
            details={
                "modules": {
                    m.path: {
                        "namespace": m.namespace, "application_id": m.application_id,
                        "min_sdk": m.min_sdk, "target_sdk": m.target_sdk,
                        "version_code": m.version_code, "version_name": m.version_name,
                    } for m in model.app_modules
                }
            },
        )

    app_modules = model.app_modules
    primary = app_modules[0]
    location_primary = primary.build_file

    # ------------------------------------------------------------------ RG-SRC-001
    definite_no_minify = [m for m in app_modules if m.android_found and m.release.resolved and m.release.minify is False]
    unresolved_release = [m for m in app_modules if m.android_found and not m.release.resolved]
    no_android_block = [m for m in app_modules if not m.android_found]
    if definite_no_minify:
        names = ", ".join(m.path for m in definite_no_minify)
        rec.failed(
            "RG-SRC-001",
            f"Release build type has minification disabled (isMinifyEnabled/minifyEnabled = false) in {names}",
            observed={"minify_enabled": False, "modules": [m.path for m in definite_no_minify]},
            expected={"minify_enabled": True},
            location=definite_no_minify[0].build_file,
            details={
                "modules": [
                    {"path": m.path, "shrink_resources": m.release.shrink_resources,
                     "has_keep_rules_file": (ctx.root / m.directory / "proguard-rules.pro").exists()}
                    for m in definite_no_minify
                ],
            },
        )
    elif unresolved_release or no_android_block:
        reason_modules = [m.path for m in [*unresolved_release, *no_android_block]]
        rec.skipped(
            "RG-SRC-001",
            "Release build-type minification could not be statically resolved for " + ", ".join(reason_modules)
            + " (dynamic value or convention plugin)",
            location=location_primary,
        )
    else:
        rec.passed(
            "RG-SRC-001",
            "Release build type enables R8 minification in all app modules",
            observed={"minify_enabled": True},
            location=location_primary,
            details={"modules": [m.path for m in app_modules]},
        )

    # ------------------------------------------------------------------ RG-SRC-002
    unresolved_debug = [m for m in app_modules if m.android_found and not m.release.resolved]
    debug_true = [m for m in app_modules if m.release.debuggable is True]
    if debug_true:
        rec.failed(
            "RG-SRC-002",
            "Release build type sets debuggable/isDebuggable = true in " + ", ".join(m.path for m in debug_true),
            observed=True,
            expected=False,
            location=debug_true[0].build_file,
        )
    elif len(unresolved_debug) == len(app_modules) or not app_modules:
        rec.skipped(
            "RG-SRC-002",
            "Release debuggable flag could not be statically resolved for the app module(s)",
            location=location_primary,
        )
    else:
        rec.passed(
            "RG-SRC-002",
            "Release build type is not debuggable in source",
            observed=False,
            location=location_primary,
        )

    # ------------------------------------------------------------------ RG-SRC-003
    debug_signing = [m for m in app_modules if m.release.uses_debug_signing]
    resolvable_android = [m for m in app_modules if m.android_found]
    if debug_signing:
        rec.failed(
            "RG-SRC-003",
            "Release build type references the debug signing configuration in " + ", ".join(m.path for m in debug_signing),
            observed=debug_signing[0].release.signing_config,
            expected="a release signingConfig or external CI signing (never signingConfigs.debug)",
            location=debug_signing[0].build_file,
        )
    elif not resolvable_android:
        rec.skipped(
            "RG-SRC-003",
            "Android build block not statically visible; release signing configuration could not be checked",
            location=location_primary,
        )
    else:
        signing_refs = [m.release.signing_config for m in resolvable_android if m.release.signing_config]
        note = f" (release signingConfig: {signing_refs[0]})" if signing_refs else " (no signingConfig in source; external CI signing expected)"
        rec.passed(
            "RG-SRC-003",
            "Release build type does not reference the debug signing configuration" + note,
            observed=signing_refs[0] if signing_refs else None,
            location=location_primary,
        )

    # ------------------------------------------------------------------ RG-SRC-004
    dynamic: list[dict[str, str]] = []
    shipped_deps = 0
    for module in model.android_modules():
        for dep in module.dependencies:
            if not dep.shipped_in_release or dep.internal:
                continue
            if dep.group is None and not dep.resolved:
                continue
            shipped_deps += 1
            if dep.is_dynamic_version:
                dynamic.append({
                    "module": module.path, "configuration": dep.configuration,
                    "dependency": dep.coordinate, "version": dep.version or "", "raw": dep.raw,
                })
    if dynamic:
        sample = ", ".join(f"{d['dependency']} ({d['configuration']})" for d in dynamic[:6])
        rec.failed(
            "RG-SRC-004",
            f"{len(dynamic)} release dependency declaration(s) use dynamic or SNAPSHOT versions: {sample}",
            expected="pinned release versions (no +, latest.*, version ranges or SNAPSHOT)",
            location=location_primary,
            details={"dynamic_dependencies": dynamic, "release_dependencies_scanned": shipped_deps},
        )
    else:
        rec.passed(
            "RG-SRC-004",
            f"All {shipped_deps} statically resolved release dependency declaration(s) are pinned (no dynamic or SNAPSHOT versions)",
            location=location_primary,
            details={"release_dependencies_scanned": shipped_deps},
        )

    # ------------------------------------------------------------------ RG-SRC-005
    if facts.unit_test_files + facts.instrumented_test_files > 0:
        rec.passed(
            "RG-SRC-005",
            f"Automated test sources found: {facts.unit_test_files} unit test file(s), "
            f"{facts.instrumented_test_files} instrumented test file(s)"
            + (f" ({', '.join(facts.test_frameworks)})" if facts.test_frameworks else ""),
            location=str(ctx.root),
            details={
                "unit_files": facts.unit_test_files,
                "instrumented_files": facts.instrumented_test_files,
                "frameworks": list(facts.test_frameworks),
            },
        )
    else:
        rec.failed(
            "RG-SRC-005",
            "No automated test source files (src/test or src/androidTest) were found in the project",
            observed={"unit_files": 0, "instrumented_files": 0},
            expected="at least one unit or instrumented test source file",
            location=str(ctx.root),
        )

    # ------------------------------------------------------------------ RG-SRC-006
    if facts.baseline_profile_configured:
        rec.passed(
            "RG-SRC-006",
            "Baseline profile is configured: " + ", ".join(facts.baseline_profile_evidence[:4]),
            location=str(ctx.root),
            details={"evidence": list(facts.baseline_profile_evidence)},
        )
    else:
        rec.failed(
            "RG-SRC-006",
            "No app-specific baseline-profile file, plugin or module was found in source"
            + (" (Jetpack Compose app: startup journeys benefit most)" if "Jetpack Compose" in facts.stack else ""),
            expected="src/main/baseline-prof.txt, androidx.baselineprofile plugin or a macrobenchmark/baselineprofile module",
            location=str(ctx.root),
            remediation=(
                "Add app/src/main/baseline-prof.txt generated with the androidx.baselineprofile plugin and a "
                "macrobenchmark module (or set \"RG-SRC-006\" = \"off\" if baseline profiles are tracked elsewhere)."
                if "Jetpack Compose" not in facts.stack else
                "Compose apps benefit most from baseline profiles: add the androidx.baselineprofile plugin, a "
                "macrobenchmark module and generate app/src/main/baseline-prof.txt for startup journeys."
            ),
        )

    # ------------------------------------------------------------------ RG-SRC-007
    patterns = policy.security.blocked_dependencies
    if not patterns:
        rec.skipped(
            "RG-SRC-007",
            "No security.blocked_dependencies configured; forbidden-dependency check skipped",
            location=location_primary,
        )
    else:
        blocked_hits: list[dict[str, str]] = []
        for module in model.android_modules():
            for dep in module.dependencies:
                ga = dep.ga
                matched = _match_dependency(ga, patterns)
                if matched:
                    blocked_hits.append({
                        "module": module.path, "configuration": dep.configuration,
                        "dependency": dep.coordinate, "pattern": matched, "raw": dep.raw,
                    })
        if blocked_hits:
            rec.failed(
                "RG-SRC-007",
                f"{len(blocked_hits)} declared dependency declaration(s) match security.blocked_dependencies: "
                + ", ".join(f"{h['dependency']} ({h['module']})" for h in blocked_hits[:6]),
                observed=blocked_hits,
                expected=f"no dependencies matching {patterns}",
                location=location_primary,
                details={"matches": blocked_hits},
            )
        else:
            rec.passed(
                "RG-SRC-007",
                f"No declared dependency matches the {len(patterns)} configured blocked dependency pattern(s)",
                expected=f"no dependencies matching {patterns}",
                location=location_primary,
            )

    # ------------------------------------------------------------------ RG-SRC-008
    if not facts.source_manifests:
        rec.skipped(
            "RG-SRC-008",
            "No source AndroidManifest.xml files were found to inspect",
            location=str(ctx.root),
        )
    elif facts.unsafe_manifest_flags:
        sample = ", ".join(f"{f['file']}: android:{f['attribute']}=true" for f in facts.unsafe_manifest_flags[:5])
        rec.failed(
            "RG-SRC-008",
            f"{len(facts.unsafe_manifest_flags)} unsafe release flag(s) found in source manifests: {sample}",
            observed=facts.unsafe_manifest_flags,
            expected="debuggable, testOnly and usesCleartextTraffic not set to true in main/release/flavor manifests",
            location=facts.unsafe_manifest_flags[0]["file"],
            details={"flags": facts.unsafe_manifest_flags, "manifests_scanned": list(facts.source_manifests)},
        )
    else:
        rec.passed(
            "RG-SRC-008",
            f"Source manifests ({len(facts.source_manifests)} scanned, debug overlays excluded) do not enable debuggable, testOnly or cleartext traffic",
            location=facts.source_manifests[0],
            details={"manifests_scanned": list(facts.source_manifests)},
        )

    # ------------------------------------------------------------------ RG-SRC-009
    compile_failures: list[str] = []
    compile_ok_modules: list[str] = []
    for module in app_modules:
        if not module.android_found:
            continue
        compile_sdk = module.compile_sdk
        target_sdk = module.target_sdk
        if is_resolved(compile_sdk) and is_resolved(target_sdk):
            if isinstance(compile_sdk, int) and isinstance(target_sdk, int) and compile_sdk < target_sdk:
                compile_failures.append(f"{module.path}: compileSdk {compile_sdk} < targetSdk {target_sdk}")
            else:
                compile_ok_modules.append(module.path)
    if compile_failures:
        rec.failed(
            "RG-SRC-009",
            "compileSdk is lower than targetSdk: " + "; ".join(compile_failures),
            expected="compileSdk >= targetSdk for every app module",
            location=location_primary,
            details={"failures": compile_failures},
        )
    elif compile_ok_modules:
        rec.passed(
            "RG-SRC-009",
            "compileSdk is declared and >= targetSdk for " + ", ".join(compile_ok_modules),
            location=location_primary,
        )
    else:
        rec.skipped(
            "RG-SRC-009",
            "compileSdk/targetSdk values could not be statically resolved for the app module(s)",
            location=location_primary,
        )

    # ------------------------------------------------------------------ RG-SRC-010
    if facts.edge_to_edge_values_scanned == 0:
        rec.skipped(
            "RG-SRC-010",
            "No release res/values* XML files were found to inspect for an edge-to-edge opt-out",
            location=str(ctx.root),
        )
    elif facts.edge_to_edge_opt_out:
        opt_outs = facts.edge_to_edge_opt_out
        sample = "; ".join(
            f"{o['file']} (style '{o['style']}'): {o['attribute']}=true" for o in opt_outs[:4]
        )
        rec.failed(
            "RG-SRC-010",
            f"Release theme opts out of edge-to-edge enforcement in {len(opt_outs)} place(s): {sample}",
            observed=opt_outs,
            expected="no android:windowOptOutEdgeToEdgeEnforcement=true in release values XML",
            location=opt_outs[0]["file"],
            details={"opt_outs": opt_outs, "values_xml_scanned": facts.edge_to_edge_values_scanned},
        )
    else:
        rec.passed(
            "RG-SRC-010",
            f"No windowOptOutEdgeToEdgeEnforcement=true opt-out in {facts.edge_to_edge_values_scanned} release values XML file(s)",
            location=str(ctx.root),
            details={"values_xml_scanned": facts.edge_to_edge_values_scanned},
        )

    # ------------------------------------------------------------------ RG-SRC-011
    if facts.kind != "native-android":
        rec.skipped(
            "RG-SRC-011",
            f"Cross-platform project ({facts.kind_label}); edge-to-edge inset handling is owned by the framework/plugins",
            location=str(ctx.root),
        )
    elif (
        facts.edge_to_edge_code_files_scanned == 0
        and facts.edge_to_edge_values_scanned == 0
        and facts.edge_to_edge_layouts_scanned == 0
    ):
        rec.skipped(
            "RG-SRC-011",
            "No main Kotlin/Java or resource XML files were found to inspect for edge-to-edge handling",
            location=str(ctx.root),
        )
    else:
        resolved_targets: list[int] = []
        for module in app_modules:
            if not module.android_found:
                continue
            for candidate in module.target_sdk_candidates():
                if is_resolved(candidate):
                    if isinstance(candidate, int):
                        resolved_targets.append(candidate)
                    elif isinstance(candidate, str) and candidate.isdigit():
                        resolved_targets.append(int(candidate))
        policy_min = policy.android.min_target_sdk
        if resolved_targets:
            target_label: int | None = max(resolved_targets)
            needs_edge = target_label >= 35
            trigger = f"source targetSdk {target_label}"
        else:
            target_label = None
            needs_edge = policy_min >= 35
            trigger = f"policy android.min_target_sdk {policy_min}"
        if not needs_edge:
            rec.skipped(
                "RG-SRC-011",
                f"{trigger} is below 35; edge-to-edge handling is required for targetSdk 35+ apps",
                location=location_primary,
            )
        elif facts.edge_to_edge_signals:
            signal_names = sorted({s["signal"] for s in facts.edge_to_edge_signals})
            files = sorted({s["file"] for s in facts.edge_to_edge_signals})
            rec.passed(
                "RG-SRC-011",
                f"Edge-to-edge/window-insets handling detected for {trigger}: {len(facts.edge_to_edge_signals)} signal(s) "
                f"[{', '.join(signal_names[:8])}{'…' if len(signal_names) > 8 else ''}] across {len(files)} file(s)",
                location=files[0] if files else location_primary,
                details={
                    "signals": list(facts.edge_to_edge_signals),
                    "target_sdk": target_label,
                    "main_code_files_scanned": facts.edge_to_edge_code_files_scanned,
                    "layout_xml_scanned": facts.edge_to_edge_layouts_scanned,
                    "values_xml_scanned": facts.edge_to_edge_values_scanned,
                },
            )
        else:
            rec.failed(
                "RG-SRC-011",
                f"No edge-to-edge/window-insets handling signals found in main sources/resources for {trigger}: "
                f"scanned {facts.edge_to_edge_code_files_scanned} Kotlin/Java file(s), "
                f"{facts.edge_to_edge_layouts_scanned} layout XML and {facts.edge_to_edge_values_scanned} values XML; "
                "Android 15+ draws the app under system bars, so content may overlap status/navigation bars",
                observed={"signals": [], "target_sdk": target_label},
                expected=(
                    "at least one insets handling signal such as enableEdgeToEdge(), WindowInsetsCompat/"
                    "setOnApplyWindowInsetsListener, Compose WindowInsets/Scaffold/systemBarsPadding, or fitsSystemWindows"
                ),
                location=location_primary,
                details={
                    "main_code_files_scanned": facts.edge_to_edge_code_files_scanned,
                    "layout_xml_scanned": facts.edge_to_edge_layouts_scanned,
                    "values_xml_scanned": facts.edge_to_edge_values_scanned,
                },
            )


def _match_dependency(ga: str, patterns: list[str]) -> str | None:
    ga_low = ga.lower()
    for raw in patterns:
        pattern = raw.strip().lower()
        if not pattern:
            continue
        if "*" in pattern or "?" in pattern:
            if fnmatch.fnmatch(ga_low, pattern):
                return raw
        elif ga_low == pattern or ga_low.startswith(pattern + ":") or ga_low.startswith(pattern + "."):
            return raw
    return None


# ---------------------------------------------------------------------------
# Drift checks
# ---------------------------------------------------------------------------

def _candidate_state(candidates: list[Any], observed: Any) -> tuple[str, list[Any]]:
    resolved = [c for c in candidates if is_resolved(c)]
    has_unresolved = any(not is_resolved(c) for c in candidates)
    if not resolved:
        return "unknown", resolved
    if observed in resolved:
        return "match", resolved
    if has_unresolved:
        return "unknown", resolved
    return "mismatch", resolved


def run_drift_checks(state: GateState) -> None:
    rec = state.recorder
    assert rec is not None
    ctx = state.project
    model = ctx.model
    art = state.primary_artifact

    def skip_all(reason: str, artifact: str | None = None, sha: str | None = None) -> None:
        for rule_id in DRIFT_RULE_IDS:
            rec.skipped(rule_id, reason, location=artifact or str(ctx.root), artifact=artifact, artifact_sha=sha)

    if not model.is_android_project:
        skip_all("No supported Android project detected; source/artifact drift checks skipped")
        return
    if state.source_only:
        skip_all("Source-only mode (--source-only); drift checks skipped")
        return
    if art is None:
        skip_all("No readable artifact supplied; source/artifact drift checks skipped")
        return
    if not state.artifacts:
        skip_all("No readable artifact supplied; source/artifact drift checks skipped")
        return
    module = model.select_module_for_app_id(art.app_id)
    if module is None:
        skip_all("No application module found to compare against the artifact")
        return
    art_kwargs = {"artifact": art.path, "artifact_sha": art.sha256, "location": art.path}
    if len(model.app_modules) > 1:
        # Selection is based on matching applicationId candidates; note this in details.
        selected_note = f"selected module {module.path} for applicationId {art.app_id}"
    else:
        selected_note = f"module {module.path}"

    # RG-DRF-001 applicationId
    candidates = module.app_id_candidates()
    candidate_state, resolved_candidates = _candidate_state(candidates, art.app_id)
    if candidate_state == "unknown":
        rec.skipped(
            "RG-DRF-001",
            f"Source applicationId is not statically resolvable for {module.path}; expected candidates: {resolved_candidates or 'unresolved'}",
            **art_kwargs,
        )
    elif candidate_state == "match":
        rec.passed(
            "RG-DRF-001",
            f"Artifact applicationId {art.app_id} matches source ({selected_note})",
            observed=art.app_id, expected=resolved_candidates, details={"module": module.path}, **art_kwargs,
        )
    else:
        rec.failed(
            "RG-DRF-001",
            f"Artifact applicationId {art.app_id!r} does not match source {module.path} ({resolved_candidates})",
            observed=art.app_id, expected=resolved_candidates[0] if len(resolved_candidates) == 1 else resolved_candidates,
            details={"module": module.path, "source_candidates": resolved_candidates}, **art_kwargs,
        )

    # RG-DRF-002 versionCode
    candidates = module.version_code_candidates()
    candidate_state, resolved_candidates = _candidate_state(candidates, art.version_code)
    if candidate_state == "unknown":
        rec.skipped(
            "RG-DRF-002",
            f"Source versionCode is not statically resolvable for {module.path} (dynamic expression or convention plugin)",
            **art_kwargs,
        )
    elif candidate_state == "match":
        rec.passed(
            "RG-DRF-002",
            f"Artifact versionCode {art.version_code} matches source ({selected_note})",
            observed=art.version_code, expected=resolved_candidates, details={"module": module.path}, **art_kwargs,
        )
    else:
        rec.failed(
            "RG-DRF-002",
            f"Artifact versionCode {art.version_code!r} does not match source {module.path} ({resolved_candidates})",
            observed=art.version_code, expected=resolved_candidates[0] if len(resolved_candidates) == 1 else resolved_candidates,
            details={"module": module.path, "source_candidates": resolved_candidates}, **art_kwargs,
        )

    # RG-DRF-003 versionName
    candidates = module.version_name_candidates()
    candidate_state, resolved_candidates = _candidate_state(candidates, art.version_name)
    if candidate_state == "unknown":
        rec.skipped(
            "RG-DRF-003",
            f"Source versionName is not statically resolvable for {module.path}",
            **art_kwargs,
        )
    elif candidate_state == "match":
        rec.passed(
            "RG-DRF-003",
            f"Artifact versionName {art.version_name} matches source ({selected_note})",
            observed=art.version_name, expected=resolved_candidates, details={"module": module.path}, **art_kwargs,
        )
    else:
        rec.failed(
            "RG-DRF-003",
            f"Artifact versionName {art.version_name!r} does not match source {module.path} ({resolved_candidates})",
            observed=art.version_name, expected=resolved_candidates[0] if len(resolved_candidates) == 1 else resolved_candidates,
            details={"module": module.path, "source_candidates": resolved_candidates}, **art_kwargs,
        )

    # RG-DRF-004 SDK levels
    min_state, min_resolved = _candidate_state(module.min_sdk_candidates(), art.min_sdk)
    target_state, target_resolved = _candidate_state(module.target_sdk_candidates(), art.target_sdk)
    states = (min_state, target_state)
    if "mismatch" in states:
        mismatches = []
        if min_state == "mismatch":
            mismatches.append(f"minSdk artifact={art.min_sdk} source={min_resolved}")
        if target_state == "mismatch":
            mismatches.append(f"targetSdk artifact={art.target_sdk} source={target_resolved}")
        rec.failed(
            "RG-DRF-004",
            f"Artifact SDK levels do not match source {module.path}: " + "; ".join(mismatches),
            observed={"min_sdk": art.min_sdk, "target_sdk": art.target_sdk},
            expected={"min_sdk": min_resolved[0] if len(min_resolved) == 1 else min_resolved,
                      "target_sdk": target_resolved[0] if len(target_resolved) == 1 else target_resolved},
            details={"module": module.path, "min_sdk_source": min_resolved, "target_sdk_source": target_resolved},
            **art_kwargs,
        )
    elif "match" in states and "unknown" not in states:
        rec.passed(
            "RG-DRF-004",
            f"Artifact SDK levels (minSdk {art.min_sdk}, targetSdk {art.target_sdk}) match source ({selected_note})",
            observed={"min_sdk": art.min_sdk, "target_sdk": art.target_sdk},
            expected={"min_sdk": min_resolved, "target_sdk": target_resolved},
            **art_kwargs,
        )
    elif "match" not in states:
        rec.skipped(
            "RG-DRF-004",
            f"Source minSdk/targetSdk values are not statically resolvable for {module.path}",
            **art_kwargs,
        )
    else:
        rec.skipped(
            "RG-DRF-004",
            f"One of source minSdk/targetSdk values for {module.path} is not statically resolvable; cannot fully compare",
            **art_kwargs,
        )
