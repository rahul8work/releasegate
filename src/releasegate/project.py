"""Source-tree concept analysis on top of the static Gradle model."""

from __future__ import annotations

import fnmatch
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .gradle import (
    ANDROID_APP_PLUGIN,
    ANDROID_DYNAMIC_PLUGIN,
    ANDROID_LIB_PLUGIN,
    AndroidModule,
    ProjectModel,
    is_resolved,
    parse_project_structure,
)
from .manifest import SourceManifestError, get_permissions, parse_source_manifest
from .trackers import TRACKERS
from .xmlmodel import to_bool

EXCLUDED_DIRS = {".git", ".gradle", ".idea", ".kotlin", "build", "node_modules", ".cxx", "captures", "out", ".fleet"}
UNSAFE_MANIFEST_ATTRS = ("debuggable", "testOnly", "usesCleartextTraffic")

# Common source/resource signals that an app handles edge-to-edge window insets.
# Detection is intentionally broad: any one of these is treated as a handling signal,
# so the rule only fails when none of them appear at all in a native targetSdk 35+ app.
EDGE_TO_EDGE_CODE_SIGNALS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("enableEdgeToEdge", re.compile(r"\benableEdgeToEdge\s*\(")),
    ("setDecorFitsSystemWindows", re.compile(r"\bsetDecorFitsSystemWindows\s*\(")),
    ("WindowInsetsCompat", re.compile(r"\bWindowInsetsCompat\b")),
    ("setOnApplyWindowInsetsListener", re.compile(r"\bsetOnApplyWindowInsetsListener\s*\(")),
    ("onApplyWindowInsets", re.compile(r"\bonApplyWindowInsets\s*\(")),
    ("WindowInsetsControllerCompat", re.compile(r"\bWindowInsetsControllerCompat\b")),
    ("WindowInsets", re.compile(r"\bWindowInsets\b")),
    ("safeDrawingPadding", re.compile(r"\bsafeDrawingPadding\b")),
    ("systemBarsPadding", re.compile(r"\bsystemBarsPadding\b")),
    ("statusBarsPadding", re.compile(r"\bstatusBarsPadding\b")),
    ("navigationBarsPadding", re.compile(r"\bnavigationBarsPadding\b")),
    ("imePadding", re.compile(r"\bimePadding\b")),
    ("windowInsetsPadding", re.compile(r"\bwindowInsetsPadding\b")),
    ("contentWindowInsets", re.compile(r"\bcontentWindowInsets\b")),
    ("consumeWindowInsets", re.compile(r"\bconsumeWindowInsets\b")),
    ("Scaffold", re.compile(r"\bScaffold\s*[\(\{<]")),
    ("fitsSystemWindows", re.compile(r"fitsSystemWindows\s*=\s*true")),
)
FITS_SYSTEM_WINDOWS_LAYOUT_RE = re.compile(r"""fitsSystemWindows\s*=\s*["']true["']""", re.IGNORECASE)

# Sign-in / Restore Credentials (Zero-Tap Sign-In) heuristic signals.
AUTH_DEPENDENCY_PREFIXES: tuple[str, ...] = (
    "com.google.firebase:firebase-auth", "com.google.android.gms:play-services-auth",
    "androidx.credentials:", "com.auth0", "com.amazonaws:aws-android-sdk-cognitoidentityprovider",
    "io.github.jan-tennert.supabase", "com.okta", "com.microsoft.identity",
    "com.facebook.android:facebook-login",
)
BLOCK_STORE_DEPENDENCY_PREFIXES: tuple[str, ...] = (
    "com.google.android.gms:play-services-auth-blockstore",
)
AUTH_CODE_RE = re.compile(
    r"\b(?:FirebaseAuth|GoogleSignIn|GoogleSignInClient|CredentialManager|Auth0|"
    r"CognitoIdentityProviderClient|SupabaseClient|signInWithCredential|signInWithEmail|"
    r"signInWithCustomToken|loginWith|LoginActivity|SignInActivity)\b"
)
RESTORE_CREDENTIALS_RE = re.compile(
    r"(?:RestoreCredential|CreateRestoreCredentialRequest|GetRestoreCredentialOption|"
    r"createRestoreCredential|getRestoreCredential|restoreCredential)", re.IGNORECASE
)
BLOCK_STORE_RE = re.compile(r"(?:Blockstore|BlockStore)", re.IGNORECASE)


@dataclass
class SourceFacts:
    kind: str = "native-android"
    kind_label: str = "Native Android"
    languages: list[str] = field(default_factory=list)
    stack: list[str] = field(default_factory=list)
    unit_test_files: int = 0
    instrumented_test_files: int = 0
    test_frameworks: list[str] = field(default_factory=list)
    baseline_profile_configured: bool = False
    baseline_profile_evidence: list[str] = field(default_factory=list)
    ci_files: list[str] = field(default_factory=list)
    uses_webview: bool = False
    has_native_code: bool = False
    native_code_evidence: list[str] = field(default_factory=list)
    source_manifests: list[str] = field(default_factory=list)
    unsafe_manifest_flags: list[dict[str, str]] = field(default_factory=list)
    source_permissions: list[str] = field(default_factory=list)
    main_source_files: int = 0
    layout_files: int = 0
    test_frameworks_from_deps: list[str] = field(default_factory=list)
    trackers_from_deps: dict[str, dict[str, Any]] = field(default_factory=dict)
    edge_to_edge_opt_out: list[dict[str, str]] = field(default_factory=list)
    edge_to_edge_signals: list[dict[str, str]] = field(default_factory=list)
    edge_to_edge_values_scanned: int = 0
    edge_to_edge_layouts_scanned: int = 0
    edge_to_edge_code_files_scanned: int = 0
    auth_signals: list[str] = field(default_factory=list)
    restore_credential_signals: list[str] = field(default_factory=list)
    block_store_signals: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class ProjectContext:
    root: Path
    model: ProjectModel
    facts: SourceFacts
    has_project_markers: bool = False


def _module_is_android_plugin(module: AndroidModule) -> bool:
    return any(p in (ANDROID_APP_PLUGIN, ANDROID_LIB_PLUGIN, ANDROID_DYNAMIC_PLUGIN) for p in module.plugins)


def _read_text(path: Path, limit: int = 2_000_000) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def _detect_kind(root: Path, model: ProjectModel) -> tuple[str, str]:
    pubspec = root / "pubspec.yaml"
    if pubspec.exists() and (root / "android").is_dir():
        text = _read_text(pubspec, 100_000)
        if "flutter" in text.lower():
            return "flutter", "Flutter (Dart + Android)"
    package_json = root / "package.json"
    if package_json.exists():
        try:
            pkg = json.loads(_read_text(package_json, 500_000) or "{}")
        except json.JSONDecodeError:
            pkg = {}
        deps = {}
        for key in ("dependencies", "devDependencies"):
            if isinstance(pkg.get(key), dict):
                deps.update(pkg[key])
        if "react-native" in deps or "expo" in deps:
            return "react-native", "React Native / Expo"
        if "@capacitor/core" in deps:
            return "capacitor", "Capacitor (web + Android shell)"
        if "cordova" in deps:
            return "cordova", "Cordova (web + Android shell)"
    for module in model.android_modules():
        if any("multiplatform" in p for p in module.plugins):
            return "kmp", "Kotlin Multiplatform (Android app)"
    return "native-android", "Native Android"


def _detect_stack(model: ProjectModel, facts: SourceFacts) -> list[str]:
    stack: list[str] = []

    def add(name: str) -> None:
        if name not in stack:
            stack.append(name)

    deps_ga: set[str] = set()
    dep_groups: set[str] = set()
    for module in model.android_modules():
        for d in module.dependencies:
            if d.group and d.artifact:
                deps_ga.add(d.ga)
            if d.group:
                dep_groups.add(d.group)
    all_plugins = {p for m in model.android_modules() for p in m.plugins} | set(model.plugin_ids)
    all_ga = " ".join(sorted(deps_ga))
    all_groups = dep_groups

    if any(m.compose_enabled for m in model.android_modules()) or "org.jetbrains.kotlin.plugin.compose" in all_plugins \
            or any(g.startswith("androidx.compose") for g in all_groups) or facts.kind == "flutter" or facts.kind == "react-native":
        if any(m.compose_enabled for m in model.android_modules()) or any(g.startswith("androidx.compose") for g in all_groups) \
                or "org.jetbrains.kotlin.plugin.compose" in all_plugins:
            add("Jetpack Compose")
    if facts.layout_files > 0:
        add("XML Views")
    if any("hilt" in p or "dagger.hilt" in p for p in all_plugins) or any("dagger.hilt" in ga for ga in deps_ga):
        add("Hilt")
    elif "com.google.dagger" in all_groups:
        add("Dagger")
    if "com.google.devtools.ksp" in all_plugins:
        add("KSP")
    if any(p.endswith(".kapt") or p == "kapt" for p in all_plugins):
        add("kapt")
    if any(g == "androidx.room" for g in all_groups):
        add("Room")
    if any(g == "com.squareup.retrofit2" for g in all_groups):
        add("Retrofit")
    if any(g == "com.squareup.okhttp3" for g in all_groups):
        add("OkHttp")
    if "org.jetbrains.kotlin.plugin.serialization" in all_plugins \
            or any("kotlinx-serialization-json" in ga for ga in deps_ga):
        add("Kotlinx Serialization")
    if any(g.startswith("io.coil-kt") for g in all_groups):
        add("Coil")
    if any("glide" in g for g in all_groups):
        add("Glide")
    if any(g == "androidx.navigation" for g in all_groups):
        add("Navigation")
    if any(g == "androidx.work" for g in all_groups):
        add("WorkManager")
    if any(g == "androidx.datastore" for g in all_groups):
        add("DataStore")
    if any(g == "androidx.paging" for g in all_groups):
        add("Paging")
    if any(g == "androidx.camera" for g in all_groups):
        add("CameraX")
    if any(g == "com.google.firebase" for g in all_groups):
        add("Firebase")
    if any(g == "androidx.compose.material3" for g in all_groups) or "com.google.android.material" in all_groups:
        add("Material 3" if any(g == "androidx.compose.material3" for g in all_groups) else "Material Components")
    if any("kotlinx-coroutines" in ga for ga in deps_ga):
        add("Coroutines")
    if any("detekt" in p for p in all_plugins):
        add("Detekt")
    if facts.uses_webview:
        add("WebView")
    if facts.has_native_code:
        add("Native code (NDK/jniLibs)")
    return stack


def _detect_trackers_from_deps(model: ProjectModel) -> dict[str, dict[str, Any]]:
    found: dict[str, list[str]] = {}
    for module in model.android_modules():
        for d in module.dependencies:
            if not d.shipped_in_release or not d.group:
                continue
            ga = d.ga
            for tracker in TRACKERS:
                for prefix in tracker.dependency_prefixes:
                    if ga == prefix or ga.startswith(prefix + ":") or ga.startswith(prefix):
                        found.setdefault(tracker.key, [])
                        if ga not in found[tracker.key]:
                            found[tracker.key].append(ga)
    out: dict[str, dict[str, Any]] = {}
    for tracker in TRACKERS:
        if tracker.key in found:
            out[tracker.key] = {
                "name": tracker.name, "category": tracker.category,
                "dependencies": found[tracker.key],
            }
    return out


def _test_frameworks_from_deps(model: ProjectModel) -> list[str]:
    names: list[str] = []

    def add(n: str) -> None:
        if n not in names:
            names.append(n)

    for module in model.android_modules():
        for d in module.dependencies:
            if not (d.configuration.startswith("test") or d.configuration.startswith("androidTest")):
                continue
            ga = d.ga if d.group and d.artifact else d.raw
            low = ga.lower()
            if low.startswith("junit:junit"):
                add("JUnit 4")
            elif "junit-jupiter" in low:
                add("JUnit 5")
            if "robolectric" in low:
                add("Robolectric")
            if low.startswith("io.mockk") or low.startswith("org.mockito"):
                add("MockK" if low.startswith("io.mockk") else "Mockito")
            if "espresso" in low:
                add("Espresso")
            if "ui-test-junit4" in low:
                add("Compose UI Test")
            if "turbine" in low:
                add("Turbine")
            if "kotlinx-coroutines-test" in low:
                add("Coroutines Test")
    return names


def _module_paths_containing(module_dir: Path, needle: str, limit: int = 5) -> list[str]:
    hits: list[str] = []
    if not module_dir.is_dir():
        return hits
    for dirpath, dirnames, filenames in os.walk(module_dir):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for fn in filenames:
            if needle.lower() in fn.lower():
                hits.append(os.path.relpath(os.path.join(dirpath, fn), module_dir))
                if len(hits) >= limit:
                    return hits
    return hits


def _scan_edge_to_edge(root: Path, model: ProjectModel, facts: SourceFacts) -> None:
    """Scan main sources and release resource XML for edge-to-edge handling / opt-out signals."""
    import xml.etree.ElementTree as ET

    signal_counts: dict[str, int] = {}
    seen_signal_keys: set[tuple[str, str]] = set()
    seen_opt_out: set[tuple[str, str, str]] = set()
    xml_parse_notes: set[str] = set()

    def add_signal(kind: str, signal: str, rel: str) -> None:
        key = (signal, rel)
        if key in seen_signal_keys:
            return
        seen_signal_keys.add(key)
        if signal_counts.get(signal, 0) >= 3:
            return
        signal_counts[signal] = signal_counts.get(signal, 0) + 1
        facts.edge_to_edge_signals.append({"kind": kind, "signal": signal, "file": rel})

    for module in model.android_modules():
        src_dir = root / module.directory / "src"
        if not src_dir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(src_dir):
            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS and not d.startswith(".")]
            rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
            parts = rel_dir.split("/")
            if "src" not in parts:
                continue
            si = len(parts) - 1 - parts[::-1].index("src")
            if si + 1 >= len(parts):
                continue
            variant = parts[si + 1]
            rest = "/".join(parts[si + 2:])
            is_debug_like = "debug" in variant.lower() or variant in ("test", "androidTest")
            for fn in filenames:
                rel = f"{rel_dir}/{fn}"
                rest_file = f"{rest}/{fn}" if rest else fn
                ext = os.path.splitext(fn)[1].lower()
                if variant == "main" and ext in (".kt", ".java"):
                    facts.edge_to_edge_code_files_scanned += 1
                    text = _read_text(Path(dirpath) / fn, 1_000_000)
                    for name, regex in EDGE_TO_EDGE_CODE_SIGNALS:
                        if regex.search(text):
                            add_signal("code", name, rel)
                    continue
                if is_debug_like or ext != ".xml":
                    continue
                is_values = bool(re.match(r"^res/values[^/]*/.+\.xml$", rest_file))
                is_layout = bool(re.match(r"^res/layout[^/]*/.+\.xml$", rest_file))
                if not (is_values or is_layout):
                    continue
                text = _read_text(Path(dirpath) / fn, 2_000_000)
                if not text:
                    continue
                if is_layout:
                    facts.edge_to_edge_layouts_scanned += 1
                    if FITS_SYSTEM_WINDOWS_LAYOUT_RE.search(text):
                        add_signal("layout", "fitsSystemWindows", rel)
                    continue
                # values XML: parse to find theme items
                facts.edge_to_edge_values_scanned += 1
                try:
                    root_el = ET.fromstring(text)
                except ET.ParseError as exc:
                    if rel not in xml_parse_notes:
                        xml_parse_notes.add(rel)
                        facts.notes.append(f"Could not parse resource XML {rel} while scanning edge-to-edge settings: {exc}")
                    continue

                def walk(el: "ET.Element", style_name: str = "") -> None:
                    tag = el.tag.split("}")[-1] if isinstance(el.tag, str) else ""
                    name_attr = el.attrib.get("name", "")
                    if tag == "style":
                        style_name = name_attr or style_name
                    elif tag in ("item", "attr"):
                        local = name_attr.rsplit(":", 1)[-1].lower() if name_attr else ""
                        value = (el.text or "").strip().lower()
                        if local == "windowoptoutedgetoedgeenforcement" and value == "true":
                            key = (rel, style_name, name_attr)
                            if key not in seen_opt_out:
                                seen_opt_out.add(key)
                                facts.edge_to_edge_opt_out.append({
                                    "file": rel, "style": style_name or "(unnamed style)",
                                    "attribute": name_attr, "value": "true",
                                })
                        elif local == "fitssystemwindows" and value == "true":
                            add_signal("theme", "fitsSystemWindows", rel)
                    for child in list(el):
                        walk(child, style_name)

                walk(root_el)


def _scan_sign_in(root: Path, model: ProjectModel, facts: SourceFacts) -> None:
    """Detect common user sign-in and Restore Credentials / Block Store integration signals."""
    def add(lst: list[str], item: str, cap: int = 12) -> None:
        if item not in lst and len(lst) < cap:
            lst.append(item)

    # Dependencies
    for module in model.android_modules():
        for dep in module.dependencies:
            if not dep.shipped_in_release:
                continue
            ga = dep.ga.lower()
            for prefix in AUTH_DEPENDENCY_PREFIXES:
                if ga == prefix or ga.startswith(prefix):
                    add(facts.auth_signals, f"dependency {dep.ga}")
            for prefix in BLOCK_STORE_DEPENDENCY_PREFIXES:
                if ga == prefix or ga.startswith(prefix):
                    add(facts.block_store_signals, f"dependency {dep.ga}")

    # Main Kotlin/Java sources
    for module in model.android_modules():
        src_main = root / module.directory / "src" / "main"
        if not src_main.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(src_main):
            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS and not d.startswith(".")]
            if "jniLibs" in dirpath:
                continue
            for fn in filenames:
                if not fn.endswith((".kt", ".java")):
                    continue
                path = Path(dirpath) / fn
                text = _read_text(path, 1_000_000)
                if not text:
                    continue
                rel = os.path.relpath(path, root).replace(os.sep, "/")
                m = AUTH_CODE_RE.search(text)
                if m:
                    add(facts.auth_signals, f"{m.group(0)} in {rel}")
                m = RESTORE_CREDENTIALS_RE.search(text)
                if m:
                    add(facts.restore_credential_signals, f"{m.group(0)} in {rel}")
                m = BLOCK_STORE_RE.search(text)
                if m:
                    add(facts.block_store_signals, f"{m.group(0)} in {rel}")


def build_source_facts(root: Path, model: ProjectModel) -> SourceFacts:
    facts = SourceFacts()
    facts.kind, facts.kind_label = _detect_kind(root, model)

    # Languages
    langs: list[str] = []
    has_kotlin = any(p.startswith("org.jetbrains.kotlin") or p.startswith("kotlin") for p in model.plugin_ids) \
        or any(p.startswith("org.jetbrains.kotlin") for m in model.android_modules() for p in m.plugins)
    has_java = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS and not d.startswith(".")]
        rel = os.path.relpath(dirpath, root).replace(os.sep, "/")
        # Only inspect likely source trees to keep large repositories fast.
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in (".kt", ".java"):
                continue
            if "/src/test/" in f"/{rel}/" or "/src/androidTest/" in f"/{rel}/":
                if "androidTest" in rel:
                    facts.instrumented_test_files += 1
                else:
                    facts.unit_test_files += 1
            elif "/src/main/" in f"/{rel}/":
                facts.main_source_files += 1
                if ext == ".kt":
                    has_kotlin = True
                else:
                    has_java = True
        if facts.main_source_files > 60000:
            facts.notes.append("Source scan truncated after 60,000 main source files.")
            break
    if facts.kind == "flutter":
        langs.extend(["Dart"])
    if has_kotlin:
        langs.append("Kotlin")
    if has_java:
        langs.append("Java")
    facts.languages = langs

    # Layouts
    for module in model.android_modules():
        layout_dir = root / module.directory / "src" / "main" / "res" / "layout"
        if layout_dir.is_dir():
            facts.layout_files += sum(1 for f in layout_dir.iterdir() if f.suffix == ".xml")

    # Baseline profile
    bp_evidence: list[str] = []
    for module in model.android_modules():
        mdir = root / module.directory
        for candidate in (mdir / "src" / "main" / "baseline-prof.txt", mdir / "baseline-prof.txt"):
            if candidate.exists():
                bp_evidence.append(str(candidate.relative_to(root)))
        if any("baselineprofile" in p.lower() for p in module.plugins):
            bp_evidence.append(f"plugin baseline-profile in {module.path}")
        if "baselineprofile" in module.name.lower() or "macrobenchmark" in module.name.lower():
            bp_evidence.append(f"module {module.path}")
    for m in model.other_modules:
        if "baselineprofile" in m.name.lower() or "macrobenchmark" in m.name.lower():
            bp_evidence.append(f"module {m.path}")
    # Also check root baseline-prof.txt in android module conventions
    if not bp_evidence:
        for sub in ("baseline-prof.txt",):
            if (root / sub).exists():
                bp_evidence.append(sub)
    facts.baseline_profile_configured = bool(bp_evidence)
    facts.baseline_profile_evidence = bp_evidence

    # CI files
    ci: list[str] = []
    gh = root / ".github" / "workflows"
    if gh.is_dir():
        for f in sorted(gh.iterdir()):
            if f.suffix.lower() in (".yml", ".yaml"):
                ci.append(str(f.relative_to(root)))
    for candidate in (".gitlab-ci.yml", "bitrise.yml", "Jenkinsfile", "azure-pipelines.yml",
                      "codemagic.yaml", ".circleci/config.yml"):
        if (root / candidate).exists():
            ci.append(candidate)
    facts.ci_files = ci

    # WebView usage in main sources
    webview_re = re.compile(r"(?:import\s+android\.webkit\.WebView\b|android\.webkit\.WebView\b|\bWebView\s*\()")
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS and not d.startswith(".")]
        rel = os.path.relpath(dirpath, root).replace(os.sep, "/")
        if "/src/main/" not in f"/{rel}/" or "jniLibs" in rel:
            continue
        for fn in filenames:
            if not fn.endswith((".kt", ".java")):
                continue
            if webview_re.search(_read_text(Path(dirpath) / fn, 1_000_000)):
                facts.uses_webview = True
                break
        if facts.uses_webview:
            break

    # Native code
    native_evidence: list[str] = []
    for module in model.android_modules():
        mdir = root / module.directory
        jni = mdir / "src" / "main" / "jniLibs"
        if jni.is_dir():
            so_files = [p for p in jni.rglob("*.so")]
            if so_files:
                native_evidence.append(f"{len(so_files)} prebuilt .so in {jni.relative_to(root)}")
        cpp = mdir / "src" / "main" / "cpp"
        if cpp.is_dir() and any(cpp.iterdir()):
            native_evidence.append(f"native sources in {cpp.relative_to(root)}")
        bf = root / module.build_file
        btext = _read_text(bf, 500_000)
        if "externalNativeBuild" in btext or re.search(r"\bndk\s*\{", btext) or "cmake" in btext.lower() and "path" in btext.lower():
            native_evidence.append(f"externalNativeBuild/ndk in {module.build_file}")
    facts.has_native_code = bool(native_evidence)
    facts.native_code_evidence = native_evidence

    # Source manifests
    manifests: list[str] = []
    main_manifest = None
    for module in model.android_modules():
        src_dir = root / module.directory / "src"
        if not src_dir.is_dir():
            continue
        for manifest_path in sorted(src_dir.glob("*/AndroidManifest.xml")):
            rel = str(manifest_path.relative_to(root))
            manifests.append(rel)
            try:
                parsed = parse_source_manifest(manifest_path)
            except SourceManifestError as exc:
                facts.notes.append(str(exc))
                continue
            if manifest_path.parent.name == "main":
                main_manifest = parsed
            overlay_dir = manifest_path.parent.name
            is_debug_overlay = "debug" in overlay_dir.lower() or overlay_dir in ("androidTest", "test")
            if is_debug_overlay:
                continue
            app = parsed.child("application")
            if app is None:
                continue
            for attr in UNSAFE_MANIFEST_ATTRS:
                val = to_bool(app.get(attr))
                if val is True:
                    facts.unsafe_manifest_flags.append({
                        "file": rel, "attribute": attr, "value": "true", "component": "application",
                    })
    facts.source_manifests = manifests
    if main_manifest is not None:
        facts.source_permissions = get_permissions(main_manifest)

    _scan_edge_to_edge(root, model, facts)
    _scan_sign_in(root, model, facts)
    facts.test_frameworks = _test_frameworks_from_deps(model)
    facts.trackers_from_deps = _detect_trackers_from_deps(model)
    facts.stack = _detect_stack(model, facts)
    return facts


def load_project_context(project_root: str | Path) -> ProjectContext:
    root = Path(project_root).resolve()
    model = parse_project_structure(root)
    facts = build_source_facts(root, model)
    markers = any((root / marker).exists() for marker in (
        "settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts", "gradle",
    ))
    return ProjectContext(root=root, model=model, facts=facts, has_project_markers=markers)


# ---------------------------------------------------------------------------
# Serialisation helpers for the Concept / Inspect report
# ---------------------------------------------------------------------------

def _value_or_none(value: Any) -> Any:
    return value if is_resolved(value) else None


def module_to_dict(module: AndroidModule) -> dict[str, Any]:
    return {
        "path": module.path,
        "directory": module.directory,
        "type": module.module_type,
        "plugins": list(module.plugins),
        "namespace": _value_or_none(module.namespace),
        "compile_sdk": _value_or_none(module.compile_sdk),
        "application_id": _value_or_none(module.application_id),
        "min_sdk": _value_or_none(module.min_sdk),
        "target_sdk": _value_or_none(module.target_sdk),
        "version_code": _value_or_none(module.version_code),
        "version_name": _value_or_none(module.version_name),
        "flavors": [f.name for f in module.flavors],
        "flavor_dimensions": list(module.flavor_dimensions),
        "build_types": list(module.build_types),
        "signing_configs": list(module.signing_configs),
        "release": {
            "resolved": module.release.resolved,
            "present": module.release.present,
            "minify": module.release.minify,
            "debuggable": module.release.debuggable,
            "shrink_resources": module.release.shrink_resources,
            "uses_debug_signing": module.release.uses_debug_signing,
            "signing_config": module.release.signing_config,
        },
        "compose": module.compose_enabled,
        "dependencies_count": len(module.dependencies),
        "notes": list(module.notes),
    }


def facts_to_dict(ctx: ProjectContext) -> dict[str, Any]:
    model, facts = ctx.model, ctx.facts
    return {
        "name": model.name,
        "is_android_project": model.is_android_project,
        "kind": facts.kind,
        "kind_label": facts.kind_label,
        "languages": list(facts.languages),
        "stack": list(facts.stack),
        "agp_version": model.agp_version,
        "kotlin_version": model.kotlin_version,
        "gradle_wrapper": {
            "version": model.wrapper_version,
            "pinned": model.wrapper_pinned,
            "issues": list(model.wrapper_issues),
        },
        "app_modules": [module_to_dict(m) for m in model.app_modules],
        "library_modules": [module_to_dict(m) for m in model.library_modules],
        "other_modules": [{"path": m.path, "type": m.module_type, "plugins": list(m.plugins)} for m in model.other_modules],
        "tests": {
            "unit_files": facts.unit_test_files,
            "instrumented_files": facts.instrumented_test_files,
            "frameworks": list(facts.test_frameworks),
        },
        "baseline_profile_configured": facts.baseline_profile_configured,
        "baseline_profile_evidence": list(facts.baseline_profile_evidence),
        "ci_files": list(facts.ci_files),
        "uses_webview": facts.uses_webview,
        "has_native_code": facts.has_native_code,
        "native_code_evidence": list(facts.native_code_evidence),
        "source_manifests": list(facts.source_manifests),
        "source_permissions": list(facts.source_permissions),
        "source_trackers": facts.trackers_from_deps,
        "edge_to_edge": {
            "opt_out": list(facts.edge_to_edge_opt_out),
            "signals": list(facts.edge_to_edge_signals),
            "values_xml_scanned": facts.edge_to_edge_values_scanned,
            "layout_xml_scanned": facts.edge_to_edge_layouts_scanned,
            "main_code_files_scanned": facts.edge_to_edge_code_files_scanned,
        },
        "sign_in": {
            "auth_signals": list(facts.auth_signals),
            "restore_credentials_signals": list(facts.restore_credential_signals),
            "block_store_signals": list(facts.block_store_signals),
        },
        "main_source_files": facts.main_source_files,
        "layout_files": facts.layout_files,
        "notes": [*model.notes, *facts.notes],
    }


def build_concept_insights(ctx: ProjectContext | None, artifacts: list[Any],
                           policy: Any | None = None) -> list[str]:
    """Human-readable explanation of what this app is and which gate risks follow from that."""
    insights: list[str] = []
    if ctx is not None and ctx.model.is_android_project:
        model, facts = ctx.model, ctx.facts
        app_mods = model.app_modules
        lang = " + ".join(facts.languages) if facts.languages else "unspecified language"
        stack = ", ".join(facts.stack[:8]) + ("…" if len(facts.stack) > 8 else "")
        flavor_count = len(app_mods[0].flavors) if app_mods else 0
        module_bits = f"{len(app_mods)} app module{'s' if len(app_mods) != 1 else ''}, {len(model.library_modules)} library/feature module{'s' if len(model.library_modules) != 1 else ''}"
        if flavor_count:
            module_bits += f", {flavor_count} product flavor{'s' if flavor_count != 1 else ''}"
        primary = app_mods[0] if app_mods else None
        sdk_bits = ""
        if primary is not None:
            compile_sdk = _value_or_none(primary.compile_sdk)
            target_sdk = _value_or_none(primary.target_sdk)
            min_sdk = _value_or_none(primary.min_sdk)
            if compile_sdk is not None or target_sdk is not None or min_sdk is not None:
                sdk_bits = f" (minSdk {min_sdk if min_sdk is not None else '?'}, targetSdk {target_sdk if target_sdk is not None else '?'}, compileSdk {compile_sdk if compile_sdk is not None else '?'})"
        insights.append(
            f"Project concept: {facts.kind_label} · {lang}{sdk_bits} · {module_bits}."
        )
        if stack:
            insights.append(f"Detected stack: {stack}.")
        if model.agp_version or model.wrapper_version:
            ver_bits = []
            if model.agp_version:
                ver_bits.append(f"AGP {model.agp_version}")
            if model.kotlin_version:
                ver_bits.append(f"Kotlin {model.kotlin_version}")
            if model.wrapper_version:
                ver_bits.append(f"Gradle wrapper {model.wrapper_version}")
            insights.append("Toolchain: " + ", ".join(ver_bits) + ("; CI detected in " + ", ".join(facts.ci_files[:3]) + "." if facts.ci_files else "; no CI configuration detected."))

        # Release build-type concept
        if primary is not None and primary.android_found:
            rel = primary.release
            if not rel.resolved:
                insights.append(
                    "Release build-type flags reference values that are not statically resolvable; source checks that depend on them are skipped."
                )
            elif rel.present:
                state = "enabled" if rel.minify else "disabled"
                line = f"Release build type in {primary.path}: R8/minification {state}, debuggable={str(rel.debuggable).lower()}"
                if rel.shrink_resources is not None:
                    line += f", shrinkResources={str(rel.shrink_resources).lower()}"
                line += "."
                if not rel.minify:
                    line += " Unminified release bytecode is easy to inspect and larger than necessary."
                insights.append(line)
            if not rel.uses_debug_signing and rel.signing_config is None:
                insights.append(
                    "No release signingConfig is declared in source; signing is expected from an external CI step (the packaged artifact must still be signed and verified)."
                )
        if facts.uses_webview:
            insights.append("WebView usage is present in main sources: review JavaScript bridges, file access and cleartext loading for this release.")
        if facts.edge_to_edge_opt_out:
            opt = facts.edge_to_edge_opt_out[0]
            insights.append(
                f"Edge-to-edge concept: release theme opts out via {opt['attribute']}=true in {opt['file']} "
                f"({opt['style']}); Android 15+ enforces edge-to-edge and Android 16 disables this opt-out."
            )
        elif facts.kind == "native-android" and (
            facts.edge_to_edge_code_files_scanned or facts.edge_to_edge_layouts_scanned or facts.edge_to_edge_values_scanned
        ):
            signal_names = sorted({s["signal"] for s in facts.edge_to_edge_signals})
            if signal_names:
                shown = ", ".join(signal_names[:6]) + ("…" if len(signal_names) > 6 else "")
                insights.append(f"Edge-to-edge concept: window-insets handling signals found ({shown}).")
            else:
                insights.append(
                    "Edge-to-edge concept: no edge-to-edge/window-insets handling signals were found in main sources "
                    "or resource XML; a targetSdk 35+ app will draw content under system bars unless handled elsewhere."
                )
        if facts.auth_signals:
            if facts.restore_credential_signals:
                insights.append(
                    "Sign-in concept: user sign-in signals detected and Restore Credentials API usage found ("
                    + ", ".join(facts.restore_credential_signals[:2]) + ")."
                )
            else:
                insights.append(
                    "Sign-in concept: authentication signals detected (" + ", ".join(facts.auth_signals[:3])
                    + "); Restore Credentials API usage was not detected, so the Zero-Tap Sign-In requirement "
                    "(from April 2027) needs review."
                )
        if facts.has_native_code:
            insights.append("Native code is part of this app (" + "; ".join(facts.native_code_evidence[:2]) + "): 16 KB page-size alignment and ABI coverage apply.")
        if facts.baseline_profile_configured:
            insights.append("An app-specific baseline profile is configured in source (" + ", ".join(facts.baseline_profile_evidence[:3]) + ").")
        elif "Jetpack Compose" in facts.stack or "Flutter" in facts.kind_label:
            insights.append("No app-specific baseline profile was found in source; Compose/Flutter startup paths rely only on library profiles.")
        if facts.unit_test_files or facts.instrumented_test_files:
            fw = f" ({', '.join(facts.test_frameworks)})" if facts.test_frameworks else ""
            insights.append(f"Test concept: {facts.unit_test_files} unit test file(s), {facts.instrumented_test_files} instrumented test file(s){fw}.")
        else:
            insights.append("No automated test source files were found; the project currently relies on manual verification.")
        dep_trackers = facts.trackers_from_deps
        if dep_trackers:
            names = ", ".join(sorted(v["name"] for v in dep_trackers.values()))
            cats = sorted({v["category"] for v in dep_trackers.values()})
            insights.append(
                f"Declared release dependencies embed {', '.join(cats)} SDKs ({names}); privacy/data-safety, consent and permission review apply."
            )
        if facts.source_permissions:
            insights.append("Source manifest declares permissions: " + ", ".join(facts.source_permissions[:10]) + ("…" if len(facts.source_permissions) > 10 else "") + ".")
        for note in facts.notes[:2]:
            insights.append("Project note: " + note)
    elif ctx is not None and not ctx.model.is_android_project:
        insights.append("No supported Android Gradle project was detected at the supplied --project path; evaluating artifact and evidence checks only.")

    # Artifact-level concept
    for art in artifacts:
        bits: list[str] = []
        bits.append(f"{Path(art.path).name}: {art.type.upper()} {art.framework}" + (" (Jetpack Compose)" if art.compose else ""))
        bits.append(f"{art.size_mb:.1f} MiB")
        if art.abis:
            bits.append(f"{len(art.native_libs)} native lib(s) across {', '.join(art.abis)}")
        if art.feature_modules:
            bits.append(f"dynamic feature modules: {', '.join(art.feature_modules)}")
        insights.append("Artifact concept — " + " · ".join(bits) + ".")
        if art.trackers:
            desc = ", ".join(f"{v['name']} [{v['category']}]" for v in art.trackers.values())
            categories = sorted({v["category"] for v in art.trackers.values()})
            line = f"Packaged SDK inventory: {desc}."
            if "ads" in categories and "consent" not in art.trackers:
                line += " Ad SDKs are present without a detected Google UMP consent SDK; confirm your consent flow and data-safety declarations."
            elif "ads" in categories:
                line += " Ad SDKs and a consent SDK are present; verify consent is requested before ads initialize."
            insights.append(line)
        elif not facts_has_source_trackers(ctx):
            pass
        if art.is_flutter:
            mode = "debug/JIT kernel_blob.bin packaged (release gate should block)" if art.flutter_debug_kernel_blob else "AOT release layout (no kernel_blob.bin)"
            insights.append(f"Flutter artifact concept: {mode}.")
        if art.native_libs:
            min_align = min((n.min_load_align for n in art.native_libs if n.min_load_align), default=None)
            if all(n.aligned for n in art.native_libs):
                insights.append("Native library concept: all packaged .so files are 16 KB page-size aligned" + (f" (minimum LOAD p_align {min_align})" if min_align else "") + ".")
            else:
                bad = [n for n in art.native_libs if not n.aligned]
                insights.append(f"Native library concept: {len(bad)} of {len(art.native_libs)} .so files are not 16 KB aligned (e.g. {bad[0].abi}/{bad[0].name}).")
        if art.debug_libs:
            insights.append("Debug/test libraries are packaged: " + ", ".join(sorted(art.debug_libs)) + ".")
        if art.app_class_count >= 25 and not art.compose:
            pass
        if art.baseline_profile_packaged:
            insights.append("Performance concept: a baseline profile is packaged in the artifact.")
        elif policy is not None:
            insights.append("Performance concept: no baseline profile is packaged in the artifact; only unprofiled execution is available.")
    return insights


def facts_has_source_trackers(ctx: ProjectContext | None) -> bool:
    return bool(ctx is not None and ctx.facts.trackers_from_deps)
