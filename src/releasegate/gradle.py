"""Lightweight, dependency-free static analysis of Gradle Android projects.

This module intentionally does not execute Gradle. It parses Kotlin DSL and
Groovy DSL build files, version catalogs and wrapper metadata well enough to
understand the project concept (modules, variants, SDK levels, signing,
dependencies, release flags) and to detect drift against built artifacts.

Anything that cannot be resolved statically is represented by ``UNRESOLVED``
so rules can SKIP with an honest explanation instead of guessing.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class _Unresolved:
    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return "UNRESOLVED"

    def __bool__(self) -> bool:
        return False


UNRESOLVED = _Unresolved()


def is_resolved(value: Any) -> bool:
    return value is not UNRESOLVED and value is not None


# ---------------------------------------------------------------------------
# Comment stripping and brace-aware block parsing
# ---------------------------------------------------------------------------

def strip_comments(text: str) -> str:
    """Remove // and /* */ comments while preserving strings and newlines."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'`":
            end = skip_string(text, i)
            out.append(text[i:end])
            i = end
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            if j == -1:
                break
            out.append(" " * (j - i))
            i = j
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            if j == -1:
                rest = text[i:]
                out.append("".join("\n" if c == "\n" else " " for c in rest))
                break
            chunk = text[i:j + 2]
            out.append("".join("\n" if c == "\n" else " " for c in chunk))
            i = j + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def skip_string(text: str, start: int) -> int:
    """Return index just after the string literal starting at ``start``."""
    quote = text[start]
    n = len(text)
    if text.startswith(quote * 3, start):
        end = text.find(quote * 3, start + 3)
        if end == -1:
            return n
        i = end + 3
        # Kotlin raw strings can end with extra quotes; consume them.
        while i < n and text[i] == quote:
            i += 1
        return i
    i = start + 1
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == quote:
            return i + 1
        if c == "\n" and quote in "\"'":
            # Unterminated single-line string: stop at newline defensively.
            return i
        i += 1
    return n


def find_matching_brace(text: str, open_index: int) -> int:
    depth = 0
    i = open_index
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'`":
            i = skip_string(text, i)
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _header_expr(header_raw: str) -> str:
    idx = max(header_raw.rfind("\n"), header_raw.rfind(";"), header_raw.rfind("}"), header_raw.rfind("{"))
    expr = header_raw[idx + 1:].strip()
    if not expr:
        expr = " ".join(header_raw.split())
    return expr


def normalize_block_name(expr: str) -> str:
    m = re.search(
        r"\b(?:create|getByName|named|maybeCreate|register|registerFeature|createAndroidTest)\s*\(\s*[\"']([^\"']+)[\"']",
        expr,
    )
    if m:
        return m.group(1)
    if re.fullmatch(r"[A-Za-z_][\w.]*", expr):
        return expr.split(".")[-1]
    return expr.strip()


@dataclass
class Block:
    name: str
    header: str
    body: str
    direct: str
    children: list["Block"] = field(default_factory=list)

    def child(self, name: str) -> "Block | None":
        for c in self.children:
            if c.name == name:
                return c
        return None

    def children_named(self, name: str) -> list["Block"]:
        return [c for c in self.children if c.name == name]

    def find_all(self, name: str) -> list["Block"]:
        found: list[Block] = []
        for c in self.children:
            if c.name == name:
                found.append(c)
            found.extend(c.find_all(name))
        return found


def _parse_region(text: str) -> Block:
    root = Block(name="<root>", header="", body=text, direct="")
    direct_parts: list[str] = []
    n = len(text)
    span_start = 0
    stmt_start = 0
    i = 0
    while i < n:
        ch = text[i]
        if ch in "\"'`":
            i = skip_string(text, i)
            continue
        if ch == ";":
            stmt_start = i + 1
            i += 1
            continue
        if ch == "{":
            close = find_matching_brace(text, i)
            header_raw = text[stmt_start:i]
            expr = _header_expr(header_raw)
            rel = header_raw.rfind(expr) if expr else -1
            expr_start = stmt_start + (rel if rel >= 0 else 0)
            body = text[i + 1:close]
            child = _parse_region(body)
            child.name = normalize_block_name(expr)
            child.header = expr
            child.body = body
            root.children.append(child)
            direct_parts.append(text[span_start:expr_start])
            direct_parts.append("\n" * text[expr_start:close + 1].count("\n"))
            span_start = close + 1
            stmt_start = close + 1
            i = close + 1
            continue
        i += 1
    direct_parts.append(text[span_start:])
    root.direct = "".join(direct_parts)
    return root


def parse_gradle_text(text: str) -> Block:
    """Parse Gradle DSL text into a tree of named blocks with direct statements."""
    return _parse_region(strip_comments(text))


# ---------------------------------------------------------------------------
# Statements, assignments and literal evaluation
# ---------------------------------------------------------------------------

def split_statements(text: str) -> list[str]:
    """Split text into statements on newlines and semicolons (outside strings)."""
    stmts: list[str] = []
    buf: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'`":
            end = skip_string(text, i)
            buf.append(text[i:end])
            i = end
            continue
        if ch == "\n" or ch == ";":
            stmts.append("".join(buf))
            buf = []
            i += 1
            continue
        if ch == "}" or ch == "{":
            # Braces left in direct text are structural noise; break the statement.
            stmts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    stmts.append("".join(buf))
    return [s.strip() for s in stmts if s.strip()]


_ASSIGN_RE = re.compile(
    r"^(?:[A-Za-z_][\w\"'.]*\.)?([A-Za-z_]\w*)\s*(=|\+=|-=)\s*(.+)$"
)
_CALL_RE = re.compile(
    r"^(?:[A-Za-z_][\w.]*\.)?([A-Za-z_]\w*)\s*\((.*)\)\s*$"
)
_SPACE_RE = re.compile(
    r"^(?:[A-Za-z_][\w.]*\.)?([A-Za-z_]\w*)\s+([^=].*)$"
)


def parse_statements(text: str) -> list[tuple[str, str, str]]:
    """Parse statements into (kind, name, expression): kind is assign|call|space."""
    results: list[tuple[str, str, str]] = []
    for stmt in split_statements(text):
        s = stmt.strip()
        if not s or s.startswith("@") or s.startswith("//"):
            continue
        # Remove trailing stray characters like a closing ')' from Groovy blocks
        m = _ASSIGN_RE.match(s)
        if m and m.group(1) not in ("if", "else", "when", "for", "while", "return"):
            results.append(("assign", m.group(1), m.group(3).strip()))
            continue
        m = _CALL_RE.match(s)
        if m:
            results.append(("call", m.group(1), m.group(2).strip()))
            continue
        m = _SPACE_RE.match(s)
        if m:
            results.append(("space", m.group(1), m.group(2).strip()))
            continue
    return results


def parse_assignments(text: str) -> dict[str, list[str]]:
    """Map property/method name -> list of raw right-hand expressions in order."""
    out: dict[str, list[str]] = {}
    for _kind, name, expr in parse_statements(text):
        out.setdefault(name, []).append(expr)
    return out


def _strip_outer_parens(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")"):
        depth = 0
        ok = True
        i = 0
        while i < len(expr):
            ch = expr[i]
            if ch in "\"'`":
                i = skip_string(expr, i)
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i != len(expr) - 1:
                    ok = False
                    break
            i += 1
        if not ok or depth != 0:
            break
        expr = expr[1:-1].strip()
    return expr


def _parse_quoted(expr: str) -> str | None:
    if len(expr) >= 2 and expr[0] == expr[-1] and expr[0] in "\"'":
        inner = expr[1:-1]
        if expr[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\\\", "\\")
        else:
            inner = inner.replace("\\'", "'").replace("\\\\", "\\")
        return inner
    return None


def eval_literal(expr: str, variables: dict[str, str] | None = None,
                 gradle_props: dict[str, str] | None = None, _depth: int = 0) -> Any:
    """Best-effort evaluation of a Gradle literal/reference expression.

    Returns ``UNRESOLVED`` when the expression depends on build logic the static
    parser cannot evaluate.
    """
    variables = variables or {}
    gradle_props = gradle_props or {}
    if _depth > 12:
        return UNRESOLVED
    expr = expr.strip()
    if not expr:
        return UNRESOLVED
    # Drop trailing inline comments markers just in case
    expr = _strip_outer_parens(expr)
    # Remove Kotlin non-null assertions and safe-call/cast sugar one layer at a time.
    changed = True
    while changed:
        changed = False
        for suffix, conv in ((".toInt()", int), (".toInteger()", int), ("?.toInt()", int),
                             (".toString()", str), (".get()", None), ("!!", None)):
            if expr.endswith(suffix):
                base = expr[: -len(suffix)].strip()
                if conv is None:
                    expr = _strip_outer_parens(base)
                    changed = True
                    break
                val = eval_literal(base, variables, gradle_props, _depth + 1)
                if val is UNRESOLVED:
                    return UNRESOLVED
                try:
                    return conv(val)
                except (TypeError, ValueError):
                    return UNRESOLVED
        if changed:
            continue
        m_cast = re.fullmatch(r"(.+?)\s+as\s+[A-Za-z_][\w<>?]*", expr)
        if m_cast:
            expr = _strip_outer_parens(m_cast.group(1))
            changed = True
            continue
        if expr.startswith("(") and expr.endswith(")") and _strip_outer_parens(expr) != expr:
            expr = _strip_outer_parens(expr)
            changed = True

    # Elvis operator with a literal fallback: a ?: b -> use b if a unresolved
    if "?:" in expr and not any(q in expr for q in "\"'"):
        parts = expr.split("?:", 1)
        left = eval_literal(parts[0], variables, gradle_props, _depth + 1)
        if left is not UNRESOLVED:
            return left
        return eval_literal(parts[1], variables, gradle_props, _depth + 1)

    quoted = _parse_quoted(expr)
    if quoted is not None:
        if "$" in quoted:
            m = re.fullmatch(r"\$\{?([A-Za-z_][\w.]*)\}?", quoted)
            if m:
                name = m.group(1).split(".")[-1]
                if name in variables:
                    return eval_literal(variables[name], variables, gradle_props, _depth + 1)
            return UNRESOLVED
        return quoted
    if expr in ("true", "false"):
        return expr == "true"
    if re.fullmatch(r"-?\d+[lL]?", expr):
        return int(expr.rstrip("lL"))
    if re.fullmatch(r"0x[0-9a-fA-F]+[lL]?", expr):
        return int(expr.rstrip("lL"), 16)
    if re.fullmatch(r"-?\d+\.\d+[fFdD]?", expr):
        return float(expr.rstrip("fFdD"))
    if re.fullmatch(r"[A-Za-z_]\w*", expr):
        if expr in variables:
            return eval_literal(variables[expr], variables, gradle_props, _depth + 1)
        return UNRESOLVED

    # Gradle property lookup: findProperty("x"), providers.gradleProperty("x"), etc.
    m_prop = re.search(r"(?:findProperty|gradleProperty|property)\s*\(\s*[\"']([\w.-]+)[\"']\s*\)", expr)
    if m_prop:
        key = m_prop.group(1)
        if key in gradle_props:
            return gradle_props[key]
        return UNRESOLVED
    # Extra property lookup: extra["x"], rootProject.extra.get("x"), ext.x
    m_extra = re.search(
        r"(?:rootProject\.)?(?:extra|ext)\s*(?:\[\s*[\"']([\w.-]+)[\"']\s*\]|\.get\s*\(\s*[\"']([\w.-]+)[\"']\s*\)|\.([A-Za-z_]\w*))",
        expr,
    )
    if m_extra:
        key = m_extra.group(1) or m_extra.group(2) or m_extra.group(3)
        if key in variables:
            return eval_literal(variables[key], variables, gradle_props, _depth + 1)
        return UNRESOLVED
    return UNRESOLVED


def collect_variables(direct: str, into: dict[str, str]) -> None:
    """Collect simple val/var/def and ext assignments from direct statements."""
    for stmt in split_statements(direct):
        s = stmt.strip()
        m = re.match(r"^(?:val|var|def|final|static)\s+([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(.+)$", s)
        if m:
            into[m.group(1)] = m.group(2).strip()
            continue
        m = re.match(r"^(?:rootProject\.)?(?:extra|ext)\s*\[\s*[\"']([\w.-]+)[\"']\s*\]\s*=\s*(.+)$", s)
        if m:
            into[m.group(1)] = m.group(2).strip()


def _last_raw(assignments: dict[str, list[str]], *names: str) -> str | None:
    for name in names:
        values = assignments.get(name)
        if values:
            return values[-1]
    return None


def _resolve(assignments: dict[str, list[str]], names: tuple[str, ...],
             variables: dict[str, str], gradle_props: dict[str, str]) -> tuple[bool, Any]:
    raw = _last_raw(assignments, *names)
    if raw is None:
        return False, UNRESOLVED
    return True, eval_literal(raw, variables, gradle_props)


def _to_bool_or_none(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return None


# ---------------------------------------------------------------------------
# Version catalog (gradle/libs.versions.toml)
# ---------------------------------------------------------------------------

@dataclass
class CatalogLibrary:
    accessor: str
    group: str | None
    artifact: str | None
    version: str | None
    raw: str = ""

    @property
    def coordinate(self) -> str:
        if self.group and self.artifact:
            return f"{self.group}:{self.artifact}" + (f":{self.version}" if self.version else "")
        return self.raw


@dataclass
class VersionCatalog:
    present: bool = False
    path: str | None = None
    parse_error: str | None = None
    versions: dict[str, str] = field(default_factory=dict)
    libraries: dict[str, CatalogLibrary] = field(default_factory=dict)  # accessor -> lib
    libraries_by_key: dict[str, CatalogLibrary] = field(default_factory=dict)
    plugins: dict[str, str] = field(default_factory=dict)  # accessor -> plugin id
    plugin_versions: dict[str, str] = field(default_factory=dict)  # plugin id -> version
    bundles: dict[str, list[str]] = field(default_factory=dict)  # bundle key -> member accessors

    @staticmethod
    def _accessor(key: str) -> str:
        return key.replace("-", ".").replace("_", ".")

    def resolve_library(self, accessor: str) -> CatalogLibrary | None:
        return self.libraries.get(accessor)

    def resolve_plugin_alias(self, accessor: str) -> str:
        return self.plugins.get(accessor, "")

    def resolve_bundle(self, key: str) -> list[CatalogLibrary]:
        members = self.bundles.get(key) or self.bundles.get(key.replace(".", "-")) or []
        out: list[CatalogLibrary] = []
        for m in members:
            lib = self.libraries.get(m)
            if lib:
                out.append(lib)
        return out

    def get_version(self, name: str) -> str | None:
        return self.versions.get(name)


def _catalog_version(value: Any, versions_table: dict[str, Any], depth: int = 0) -> tuple[str | None, str]:
    """Resolve a catalog version declaration into (resolved_version, raw_version)."""
    if depth > 6:
        return None, str(value)
    if isinstance(value, str):
        return value, value
    if isinstance(value, dict):
        if "ref" in value:
            ref = value["ref"]
            resolved, _ = _catalog_version(versions_table.get(ref), versions_table, depth + 1)
            return resolved, f"versions.{ref}"
        for key in ("strictly", "require", "prefer"):
            if key in value:
                return str(value[key]), str(value[key])
        return None, str(value)
    return None, str(value)


def load_version_catalog(project_root: Path) -> VersionCatalog:
    catalog = VersionCatalog()
    path = project_root / "gradle" / "libs.versions.toml"
    if not path.exists():
        return catalog
    catalog.present = True
    catalog.path = str(path)
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError) as exc:
        catalog.parse_error = str(exc)
        return catalog

    versions_table = raw.get("versions", {}) if isinstance(raw.get("versions", {}), dict) else {}
    for key, val in versions_table.items():
        resolved, _ = _catalog_version(val, versions_table)
        if resolved is not None:
            catalog.versions[key] = resolved

    libraries = raw.get("libraries", {}) if isinstance(raw.get("libraries", {}), dict) else {}
    for key, val in libraries.items():
        accessor = catalog._accessor(key)
        group = artifact = version = None
        raw_coord = ""
        if isinstance(val, str):
            parts = val.split(":")
            group = parts[0] if len(parts) > 0 else None
            artifact = parts[1] if len(parts) > 1 else None
            version = parts[2] if len(parts) > 2 else None
            raw_coord = val
        elif isinstance(val, dict):
            if "module" in val and isinstance(val["module"], str):
                parts = val["module"].split(":")
                group = parts[0] if parts else None
                artifact = parts[1] if len(parts) > 1 else None
            else:
                group = val.get("group") if isinstance(val.get("group"), str) else None
                artifact = val.get("name") if isinstance(val.get("name"), str) else None
            if "version" in val:
                version, _ = _catalog_version(val["version"], versions_table)
            elif "version.ref" in val:
                ref = val["version.ref"]
                version, _ = _catalog_version(versions_table.get(ref), versions_table)
        lib = CatalogLibrary(accessor=accessor, group=group, artifact=artifact, version=version,
                             raw=raw_coord or f"{group or ''}:{artifact or ''}")
        catalog.libraries[accessor] = lib
        catalog.libraries_by_key[key] = lib

    plugins = raw.get("plugins", {}) if isinstance(raw.get("plugins", {}), dict) else {}
    for key, val in plugins.items():
        accessor = catalog._accessor(key)
        plugin_id = key
        version: str | None = None
        if isinstance(val, dict):
            pid = val.get("id")
            if isinstance(pid, str):
                plugin_id = pid
            if "version" in val:
                version, _ = _catalog_version(val["version"], versions_table)
            elif "version.ref" in val:
                ref = val["version.ref"]
                version, _ = _catalog_version(versions_table.get(ref), versions_table)
        elif isinstance(val, str):
            version = val
        catalog.plugins[accessor] = plugin_id
        if version:
            catalog.plugin_versions[plugin_id] = version

    bundles = raw.get("bundles", {}) if isinstance(raw.get("bundles", {}), dict) else {}
    for key, members in bundles.items():
        if isinstance(members, list):
            catalog.bundles[key] = [catalog._accessor(m) if isinstance(m, str) else "" for m in members]
    return catalog


# ---------------------------------------------------------------------------
# Module model
# ---------------------------------------------------------------------------

ANDROID_APP_PLUGIN = "com.android.application"
ANDROID_LIB_PLUGIN = "com.android.library"
ANDROID_DYNAMIC_PLUGIN = "com.android.dynamic-feature"
ANDROID_TEST_PLUGIN = "com.android.test"
ANDROID_KMP_LIB_PLUGIN = "com.android.kotlin.multiplatform.library"
ANDROID_PLUGINS = {ANDROID_APP_PLUGIN, ANDROID_LIB_PLUGIN, ANDROID_DYNAMIC_PLUGIN,
                   ANDROID_TEST_PLUGIN, ANDROID_KMP_LIB_PLUGIN}

DEPENDENCY_CONFIGS = {
    "implementation", "api", "compileOnly", "compileOnlyApi", "runtimeOnly",
    "annotationProcessor", "kapt", "ksp", "debugImplementation", "releaseImplementation",
    "testImplementation", "testCompileOnly", "testRuntimeOnly", "androidTestImplementation",
    "androidTestCompileOnly", "androidTestRuntimeOnly", "androidTestUtil", "lintChecks",
    "lintPublish", "kspTest", "kspAndroidTest", "kaptTest", "kaptAndroidTest",
    "coreLibraryDesugaring", "debugApi", "releaseApi", "debugCompileOnly", "releaseCompileOnly",
}


@dataclass
class GradleDependency:
    configuration: str
    raw: str
    group: str | None = None
    artifact: str | None = None
    version: str | None = None
    resolved: bool = False
    internal: bool = False
    project_path: str | None = None

    @property
    def coordinate(self) -> str:
        if self.group and self.artifact:
            base = f"{self.group}:{self.artifact}"
            return base + (f":{self.version}" if self.version else "")
        return self.raw

    @property
    def ga(self) -> str:
        return f"{self.group}:{self.artifact}" if self.group and self.artifact else self.raw

    @property
    def shipped_in_release(self) -> bool:
        c = self.configuration
        if c.startswith("test") or c.startswith("androidTest") or c.startswith("debug"):
            return False
        if c.startswith("lint"):
            return False
        return True

    @property
    def is_dynamic_version(self) -> bool:
        raw = self.raw
        if "latest.release" in raw or "latest.integration" in raw:
            return True
        v = self.version
        if not v:
            return False
        if any(s in v for s in ("$", "${")):
            return False
        v = v.strip()
        return v.endswith("+") or "SNAPSHOT" in v.upper() or v.startswith("[") or v.startswith("(")


@dataclass
class FlavorInfo:
    name: str
    application_id: Any = UNRESOLVED
    application_id_suffix: str | None = None
    version_code: Any = UNRESOLVED
    version_name: Any = UNRESOLVED
    min_sdk: Any = UNRESOLVED
    target_sdk: Any = UNRESOLVED


@dataclass
class ReleaseConfig:
    resolved: bool = True
    present: bool = False
    minify: bool | None = None
    debuggable: bool | None = None
    shrink_resources: bool | None = None
    uses_debug_signing: bool = False
    signing_config: str | None = None
    signing_expr: str | None = None


@dataclass
class AndroidModule:
    path: str  # Gradle module path like ":app"
    directory: str  # relative directory to project root
    name: str
    module_type: str  # app | library | dynamic-feature | test | other
    build_file: str
    plugins: list[str] = field(default_factory=list)
    android_found: bool = False
    namespace: Any = UNRESOLVED
    compile_sdk: Any = UNRESOLVED
    application_id: Any = UNRESOLVED  # defaultConfig
    version_code: Any = UNRESOLVED
    version_name: Any = UNRESOLVED
    min_sdk: Any = UNRESOLVED
    target_sdk: Any = UNRESOLVED
    application_id_suffix: str | None = None
    flavors: list[FlavorInfo] = field(default_factory=list)
    flavor_dimensions: list[str] = field(default_factory=list)
    build_types: list[str] = field(default_factory=list)
    signing_configs: list[str] = field(default_factory=list)
    release: ReleaseConfig = field(default_factory=ReleaseConfig)
    dependencies: list[GradleDependency] = field(default_factory=list)
    compose_enabled: bool | None = None
    build_config_enabled: bool | None = None
    view_binding_enabled: bool | None = None
    variables: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    # -- candidate helpers used by drift rules --------------------------------
    def app_id_candidates(self) -> list[Any]:
        if not self.flavors:
            base = self.application_id
            if not is_resolved(base):
                return [UNRESOLVED]
            suffix = self.application_id_suffix or ""
            return [f"{base}{suffix}"]
        out: list[Any] = []
        for f in self.flavors:
            if is_resolved(f.application_id):
                out.append(f.application_id)
            elif is_resolved(self.application_id):
                suffix = f.application_id_suffix if f.application_id_suffix is not None else (self.application_id_suffix or "")
                out.append(f"{self.application_id}{suffix}")
            else:
                out.append(UNRESOLVED)
        return out

    def _candidates(self, base_attr: str, flavor_attr: str) -> list[Any]:
        base = getattr(self, base_attr)
        if not self.flavors:
            return [base]
        out: list[Any] = []
        for f in self.flavors:
            override = getattr(f, flavor_attr)
            out.append(override if is_resolved(override) else base)
        return out

    def version_code_candidates(self) -> list[Any]:
        return self._candidates("version_code", "version_code")

    def version_name_candidates(self) -> list[Any]:
        return self._candidates("version_name", "version_name")

    def min_sdk_candidates(self) -> list[Any]:
        return self._candidates("min_sdk", "min_sdk")

    def target_sdk_candidates(self) -> list[Any]:
        return self._candidates("target_sdk", "target_sdk")

    @property
    def display_name(self) -> str:
        return self.path.lstrip(":").replace(":", "/") or self.name


@dataclass
class ProjectModel:
    root: Path
    name: str
    settings_file: str | None = None
    is_android_project: bool = False
    app_modules: list[AndroidModule] = field(default_factory=list)
    library_modules: list[AndroidModule] = field(default_factory=list)
    other_modules: list[AndroidModule] = field(default_factory=list)
    catalog: VersionCatalog = field(default_factory=VersionCatalog)
    gradle_props: dict[str, str] = field(default_factory=dict)
    root_variables: dict[str, str] = field(default_factory=dict)
    wrapper_version: str | None = None
    wrapper_pinned: bool | None = None
    wrapper_issues: list[str] = field(default_factory=list)
    agp_version: str | None = None
    kotlin_version: str | None = None
    plugin_ids: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def android_modules(self) -> list[AndroidModule]:
        return [*self.app_modules, *self.library_modules, *self.other_modules]

    def select_module_for_app_id(self, app_id: str | None) -> AndroidModule | None:
        """Pick the app module that most plausibly produced an artifact."""
        if not self.app_modules:
            return None
        if app_id:
            for m in self.app_modules:
                candidates = m.app_id_candidates()
                if any(is_resolved(c) and c == app_id for c in candidates):
                    return m
        if len(self.app_modules) == 1:
            return self.app_modules[0]
        return self.app_modules[0]


# ---------------------------------------------------------------------------
# Build file parsing
# ---------------------------------------------------------------------------

def _read_gradle_properties(path: Path) -> dict[str, str]:
    props: dict[str, str] = {}
    if not path.exists():
        return props
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("!"):
                continue
            if "=" in s:
                k, v = s.split("=", 1)
            elif ":" in s:
                k, v = s.split(":", 1)
            else:
                continue
            props[k.strip()] = v.strip()
    except OSError:
        pass
    return props


def detect_plugins(text: str, catalog: VersionCatalog) -> list[str]:
    clean = strip_comments(text)
    plugins: list[str] = []
    for m in re.finditer(r"\balias\s*\(\s*libs\.plugins\.([A-Za-z0-9_.]+)\s*\)", clean):
        accessor = m.group(1)
        resolved = catalog.resolve_plugin_alias(accessor)
        entry = f"alias:{accessor}" if not resolved else resolved
        if entry not in plugins:
            plugins.append(entry)
    for m in re.finditer(r"\bid\s*\(?\s*[\"']([^\"']+)[\"']", clean):
        pid = m.group(1)
        # Skip `id("...")` calls that are actually apply-false declarations in a root file?
        # Module files rarely apply false; keep all plugin ids.
        if pid not in plugins:
            plugins.append(pid)
    for m in re.finditer(r"\bkotlin\s*\(\s*[\"']([^\"']+)[\"']\s*\)", clean):
        pid = "org.jetbrains.kotlin." + m.group(1)
        if pid not in plugins:
            plugins.append(pid)
    for m in re.finditer(r"\bapply\s+plugin\s*:\s*[\"']([^\"']+)[\"']", clean):
        pid = m.group(1)
        if pid not in plugins:
            plugins.append(pid)
    return plugins


def _eval_bool(assignments: dict[str, list[str]], names: tuple[str, ...],
               variables: dict[str, str], gradle_props: dict[str, str]) -> bool | None:
    present, value = _resolve(assignments, names, variables, gradle_props)
    if not present:
        return None
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return value if isinstance(value, bool) else None


def _flavor_info(name: str, assignments: dict[str, list[str]], variables: dict[str, str],
                 gradle_props: dict[str, str], default_suffix: str | None) -> FlavorInfo:
    info = FlavorInfo(name=name)
    present, value = _resolve(assignments, ("applicationId",), variables, gradle_props)
    info.application_id = value if present else UNRESOLVED
    present, value = _resolve(assignments, ("applicationIdSuffix",), variables, gradle_props)
    if present and isinstance(value, str):
        info.application_id_suffix = value
    elif present and value is UNRESOLVED:
        info.application_id_suffix = None
    else:
        info.application_id_suffix = default_suffix
    for attr, names in (("version_code", ("versionCode",)),
                        ("version_name", ("versionName",)),
                        ("min_sdk", ("minSdk", "minSdkVersion")),
                        ("target_sdk", ("targetSdk", "targetSdkVersion"))):
        present, value = _resolve(assignments, names, variables, gradle_props)
        setattr(info, attr, value if present else UNRESOLVED)
    return info


def _parse_release_config(android: Block, variables: dict[str, str],
                          gradle_props: dict[str, str]) -> ReleaseConfig:
    build_types = [c for c in android.children if c.name == "buildTypes"]
    release_block: Block | None = None
    for bt in build_types:
        for c in bt.children:
            if c.name == "release":
                release_block = c
                break
    if release_block is None:
        # Also handle qualified DSL: buildTypes.release { ... } cannot appear as named child,
        # so nothing to read; AGP defaults apply.
        return ReleaseConfig(resolved=True, present=False, minify=False, debuggable=False,
                             shrink_resources=False, uses_debug_signing=False)
    assignments = parse_assignments(release_block.direct)

    def read_bool(names: tuple[str, ...], default: bool) -> tuple[bool, bool]:
        raw = _last_raw(assignments, *names)
        if raw is None:
            return default, True
        val = _eval_bool(assignments, names, variables, gradle_props)
        if val is None:
            return False, False
        return bool(val), True

    minify, minify_ok = read_bool(("isMinifyEnabled", "minifyEnabled"), False)
    debuggable, debuggable_ok = read_bool(("isDebuggable", "debuggable"), False)
    shrink, shrink_ok = read_bool(("isShrinkResources", "shrinkResources"), False)
    signing_raw = _last_raw(assignments, "signingConfig")
    signing_config = None
    uses_debug = False
    if signing_raw is not None:
        signing_config = signing_raw
        if re.search(r"signingConfigs\s*(?:\.|\[\s*|\.getByName\s*\(\s*|\.named\s*\(\s*)[\"']?debug\b", signing_raw) \
                or re.search(r"\bsigningConfigs\.debug\b", signing_raw):
            uses_debug = True
    # Release build type defaults to non-debuggable, non-minified, no shrinking.
    return ReleaseConfig(
        resolved=minify_ok and debuggable_ok and shrink_ok,
        present=True,
        minify=minify,
        debuggable=debuggable,
        shrink_resources=shrink,
        uses_debug_signing=uses_debug,
        signing_config=signing_config,
        signing_expr=signing_raw,
    )


def _parse_dependencies_block(block: Block, catalog: VersionCatalog,
                              variables: dict[str, str]) -> list[GradleDependency]:
    deps: list[GradleDependency] = []
    clean_body = strip_comments(block.body)
    # Remove closure bodies like { exclude(...) } so nested lines don't confuse parsing,
    # but keep the line that owns the closure.
    for raw_line in clean_body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z_]\w*)\s*\(?\s*(.+)$", line)
        if not m:
            continue
        config, rest = m.group(1), m.group(2).strip()
        if config not in DEPENDENCY_CONFIGS:
            continue
        # Drop trailing closure blocks and extra args after the coordinate.
        deps_for_line = _parse_dependency_rhs(config, rest, catalog)
        deps.extend(deps_for_line)
    return deps


def _strip_trailing_closure(rest: str) -> str:
    # Remove a trailing "{ ... }" closure when present on the line.
    idx = rest.find("{")
    if idx != -1:
        rest = rest[:idx].strip()
    return rest


def _parse_dependency_rhs(config: str, rest: str, catalog: VersionCatalog) -> list[GradleDependency]:
    rest = rest.strip().rstrip(",").strip()
    # Drop trailing closure block
    rest = _strip_trailing_closure(rest)
    # Unwrap platform(...) / enforcedPlatform(...) / testFixtures(...)?
    for wrapper in ("platform", "enforcedPlatform"):
        if rest.startswith(wrapper + "(") and rest.endswith(")"):
            rest = rest[len(wrapper) + 1:-1].strip()
            rest = _strip_trailing_closure(rest)
    if not rest:
        return []
    raw = rest
    # project(":module") or project(path: ":module")
    m = re.match(r"project\s*\(\s*(?:path\s*:\s*)?[\"']([^\"']+)[\"']", rest)
    if m:
        return [GradleDependency(configuration=config, raw=raw, internal=True,
                                 resolved=True, project_path=m.group(1))]
    # Quoted coordinate
    m = re.match(r"[\"']([^\"']+)[\"']", rest)
    if m:
        coord = m.group(1)
        if coord.startswith("fileTree") or coord.startswith("files"):
            return []
        parts = coord.split("@")[0].split(":")
        if len(parts) < 2:
            return []
        group, artifact = parts[0], parts[1]
        version = parts[2] if len(parts) >= 3 and parts[2] else None
        resolved = not (version and ("$" in version or "http" in version))
        return [GradleDependency(configuration=config, raw=raw, group=group or None,
                                 artifact=artifact or None, version=version,
                                 resolved=resolved)]
    # Version catalog: libs.foo.bar or libs.bundles.foo
    m = re.match(r"libs\.([A-Za-z0-9_.]+)", rest)
    if m:
        accessor = m.group(1)
        if accessor.startswith("bundles."):
            bundle_key = accessor[len("bundles."):]
            libs = catalog.resolve_bundle(bundle_key)
            return [GradleDependency(configuration=config, raw=raw, group=l.group,
                                     artifact=l.artifact, version=l.version,
                                     resolved=bool(l.group and l.artifact))
                    for l in libs]
        lib = catalog.resolve_library(accessor)
        if lib is not None:
            return [GradleDependency(configuration=config, raw=raw, group=lib.group,
                                     artifact=lib.artifact, version=lib.version,
                                     resolved=bool(lib.group and lib.artifact))]
        # Unknown alias: keep raw so concept notes can mention it.
        return [GradleDependency(configuration=config, raw=raw, resolved=False)]
    # Map notation: group: "x", name: "y", version: "z" (rare) -> unresolved
    return [GradleDependency(configuration=config, raw=raw, resolved=False)]


def _parse_android_block(project_root: Path, gradle_path: str, rel_dir: str, rel_build: str,
                         name: str, plugins: list[str], android: Block,
                         variables: dict[str, str], gradle_props: dict[str, str],
                         catalog: VersionCatalog) -> AndroidModule:
    top = parse_assignments(android.direct)
    default_block = android.child("defaultConfig")
    default = parse_assignments(default_block.direct) if default_block is not None else {}

    # Plugins may be declared with convention plugin aliases; classify module type.
    module_type = "other"
    if ANDROID_APP_PLUGIN in plugins:
        module_type = "app"
    elif ANDROID_DYNAMIC_PLUGIN in plugins:
        module_type = "dynamic-feature"
    elif ANDROID_LIB_PLUGIN in plugins or ANDROID_KMP_LIB_PLUGIN in plugins:
        module_type = "library"
    elif ANDROID_TEST_PLUGIN in plugins:
        module_type = "test"
    else:
        # Fallback when the Android plugin comes from an unrecognized convention plugin alias.
        if _last_raw(default, "applicationId") is not None or _last_raw(top, "applicationId") is not None:
            module_type = "app"
        elif default_block is not None:
            module_type = "library"

    def both(names: tuple[str, ...]) -> tuple[bool, Any]:
        present, val = _resolve(default, names, variables, gradle_props)
        if present:
            return True, val
        return _resolve(top, names, variables, gradle_props)

    module = AndroidModule(
        path=gradle_path, directory=rel_dir, name=name, module_type=module_type,
        build_file=rel_build, plugins=plugins, android_found=True, variables=variables,
    )
    if module_type == "other":
        module.notes.append("Android plugin could not be resolved from a catalog alias; treating module as non-app.")

    _, module.namespace = _resolve(top, ("namespace",), variables, gradle_props)
    _, module.compile_sdk = _resolve(top, ("compileSdk", "compileSdkVersion", "compileSdkPreview"), variables, gradle_props)
    if not is_resolved(module.compile_sdk):
        # Kotlin DSL sometimes uses compileSdk = 36 / compileSdk { version = release(36) }
        pass

    for attr, names in (("application_id", ("applicationId",)),
                        ("version_code", ("versionCode",)),
                        ("version_name", ("versionName",)),
                        ("min_sdk", ("minSdk", "minSdkVersion")),
                        ("target_sdk", ("targetSdk", "targetSdkVersion"))):
        present, value = _resolve(default, names, variables, gradle_props)
        setattr(module, attr, value if present else UNRESOLVED)
    # AGP defaults applicationId to namespace when no applicationId is declared at all.
    if _last_raw(default, "applicationId") is None and _last_raw(top, "applicationId") is None \
            and is_resolved(module.namespace) and not module.notes:
        module.application_id = module.namespace
    present, suffix = _resolve(default, ("applicationIdSuffix",), variables, gradle_props)
    module.application_id_suffix = suffix if present and isinstance(suffix, str) else None

    # buildFeatures
    bf = android.child("buildFeatures")
    if bf is not None:
        bfa = parse_assignments(bf.direct)
        module.compose_enabled = _eval_bool(bfa, ("compose",), variables, gradle_props)
        module.build_config_enabled = _eval_bool(bfa, ("buildConfig",), variables, gradle_props)
        module.view_binding_enabled = _eval_bool(bfa, ("viewBinding",), variables, gradle_props)

    # buildTypes
    build_types_block = android.child("buildTypes")
    if build_types_block is not None:
        module.build_types = [c.name for c in build_types_block.children]
    module.release = _parse_release_config(android, variables, gradle_props)

    # signingConfigs
    signing_block = android.child("signingConfigs")
    if signing_block is not None:
        module.signing_configs = [c.name for c in signing_block.children]

    # productFlavors
    flavors_block = android.child("productFlavors")
    if flavors_block is not None:
        for fb in flavors_block.children:
            fa = parse_assignments(fb.direct)
            module.flavors.append(_flavor_info(fb.name, fa, variables, gradle_props,
                                               module.application_id_suffix))
    # flavorDimensions
    dim_raw = _last_raw(top, "flavorDimensions")
    if dim_raw:
        module.flavor_dimensions = re.findall(r"[\"']([^\"']+)[\"']", dim_raw)

    # Compose inference from plugin id
    if "org.jetbrains.kotlin.plugin.compose" in plugins:
        module.compose_enabled = True

    return module


def parse_project_structure(project_root: Path) -> ProjectModel:
    """Discover modules, parse build files and build a ProjectModel (no source code scanning)."""
    project_root = project_root.resolve()
    model = ProjectModel(root=project_root, name=project_root.name)
    model.gradle_props = _read_gradle_properties(project_root / "gradle.properties")
    model.catalog = load_version_catalog(project_root)
    if model.catalog.parse_error:
        model.notes.append(f"Could not parse gradle/libs.versions.toml: {model.catalog.parse_error}")

    settings_file = None
    for candidate in ("settings.gradle.kts", "settings.gradle"):
        if (project_root / candidate).exists():
            settings_file = project_root / candidate
            break
    if settings_file is not None:
        model.settings_file = settings_file.name
        try:
            stext = strip_comments(settings_file.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            stext = ""
        m = re.search(r"rootProject\.name\s*=\s*[\"']([^\"']+)[\"']", stext)
        if m:
            model.name = m.group(1)
    else:
        stext = ""

    # Root build file variables & plugin versions (for concept reporting)
    root_build = None
    for candidate in ("build.gradle.kts", "build.gradle"):
        if (project_root / candidate).exists():
            root_build = project_root / candidate
            break
    root_plugins: list[str] = []
    if root_build is not None:
        try:
            rtext = root_build.read_text(encoding="utf-8", errors="replace")
        except OSError:
            rtext = ""
        rtree = parse_gradle_text(rtext)
        collect_variables(rtree.direct, model.root_variables)
        for ext in rtree.find_all("ext"):
            collect_variables(ext.direct, model.root_variables)
        # Root-level variable definitions are also often in buildscript/ext blocks; keep direct only.
        root_plugins = detect_plugins(rtext, model.catalog)

    # Module directories from settings includes
    module_paths: list[str] = []
    for m in re.finditer(r"\binclude\s*\(?([^)\n]+)\)?", stext):
        for q in re.findall(r"[\"'](:[^\"']+)[\"']", m.group(1)):
            if q not in module_paths:
                module_paths.append(q)
    # Fallback: discover directories containing build.gradle(.kts) if settings missing/limited
    if not module_paths:
        for child in sorted(project_root.iterdir()) if project_root.exists() else []:
            if child.is_dir() and not child.name.startswith(".") and child.name not in ("build", "gradle", "buildSrc"):
                if (child / "build.gradle.kts").exists() or (child / "build.gradle").exists():
                    module_paths.append(":" + child.name)
        if not module_paths and root_build is not None and re.search(r"\bandroid\s*\{", strip_comments(root_build.read_text(errors="replace"))):
            module_paths.append(":")
    elif (project_root / "app").is_dir() and ":app" not in module_paths and (
            (project_root / "app" / "build.gradle.kts").exists() or (project_root / "app" / "build.gradle").exists()):
        module_paths.append(":app")

    for gradle_path in module_paths:
        rel = gradle_path.lstrip(":")
        module_dir = project_root / rel if rel else project_root
        if not module_dir.is_dir():
            model.notes.append(f"Settings includes {gradle_path}, but directory {rel or '.'} does not exist.")
            continue
        mod = parse_module_with_dependencies(project_root, module_dir, gradle_path, model.catalog,
                                             model.gradle_props, model.root_variables)
        if mod is None:
            continue
        if mod.module_type == "app":
            model.app_modules.append(mod)
        elif mod.module_type in ("library", "dynamic-feature", "test"):
            model.library_modules.append(mod)
        else:
            model.other_modules.append(mod)

    model.is_android_project = bool(model.app_modules)
    model.plugin_ids = sorted({p for m in model.android_modules() for p in m.plugins if not p.startswith("alias:")})
    if model.catalog.plugin_versions.get(ANDROID_APP_PLUGIN):
        model.agp_version = model.catalog.plugin_versions[ANDROID_APP_PLUGIN]
    else:
        # Try to find an AGP version in root build file plugins or buildscript classpath
        for pid, ver in model.catalog.plugin_versions.items():
            if pid == "com.android.application":
                model.agp_version = ver
    for kotlin_id in ("org.jetbrains.kotlin.android", "org.jetbrains.kotlin.multiplatform", "kotlin-android"):
        if kotlin_id in model.catalog.plugin_versions:
            model.kotlin_version = model.catalog.plugin_versions[kotlin_id]
            break
    if model.kotlin_version is None:
        for pid, ver in model.catalog.plugin_versions.items():
            if pid.startswith("org.jetbrains.kotlin."):
                model.kotlin_version = ver
                break

    # Wrapper
    wrapper_props = project_root / "gradle" / "wrapper" / "gradle-wrapper.properties"
    wrapper_issues: list[str] = []
    if not wrapper_props.exists():
        model.wrapper_pinned = False
        wrapper_issues.append("gradle/wrapper/gradle-wrapper.properties is missing")
    else:
        try:
            wtext = wrapper_props.read_text(encoding="utf-8", errors="replace")
        except OSError:
            wtext = ""
        m = re.search(r"distributionUrl\s*=\s*(.+)", wtext)
        url = m.group(1).strip().replace("\\:", ":") if m else ""
        vm = re.search(r"gradle-([0-9][0-9A-Za-z.\-]*)-(?:bin|all)\.zip", url)
        if vm:
            model.wrapper_version = vm.group(1)
            if "snapshot" in model.wrapper_version.lower() or "nightly" in url.lower() or "latest" in model.wrapper_version.lower():
                wrapper_issues.append(f"distributionUrl is not pinned to a stable release: {url}")
            model.wrapper_pinned = not wrapper_issues
        else:
            model.wrapper_pinned = False
            wrapper_issues.append("distributionUrl does not reference a pinned gradle-<version>-bin/all.zip")
        for req in ("gradle/wrapper/gradle-wrapper.jar", "gradlew"):
            if not (project_root / req).exists():
                wrapper_issues.append(f"{req} is missing")
    model.wrapper_issues = wrapper_issues
    if model.wrapper_issues and model.wrapper_pinned is None:
        model.wrapper_pinned = False
    if model.wrapper_issues:
        model.wrapper_pinned = False
    _ = root_plugins
    return model


def parse_module_with_dependencies(project_root: Path, module_dir: Path, gradle_path: str,
                                   catalog: VersionCatalog, gradle_props: dict[str, str],
                                   root_variables: dict[str, str]) -> AndroidModule | None:
    """Parse a module build file including its dependencies block."""
    build_kts = module_dir / "build.gradle.kts"
    build_groovy = module_dir / "build.gradle"
    build_file = build_kts if build_kts.exists() else (build_groovy if build_groovy.exists() else None)
    if build_file is None:
        return None
    try:
        text = build_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    tree = parse_gradle_text(text)
    plugins = detect_plugins(text, catalog)
    rel_dir = str(module_dir.relative_to(project_root)) if module_dir != project_root else "."
    rel_build = str(build_file.relative_to(project_root))
    name = module_dir.name if module_dir != project_root else project_root.name
    variables = dict(root_variables)
    collect_variables(tree.direct, variables)
    for ext in tree.find_all("ext"):
        collect_variables(ext.direct, variables)

    android_block: Block | None = None
    android_candidates = [c for c in tree.children if c.name == "android"]
    if android_candidates:
        android_block = android_candidates[0]
    else:
        found = tree.find_all("android")
        if found:
            android_block = found[0]

    if android_block is not None:
        module = _parse_android_block(project_root, gradle_path, rel_dir, rel_build, name,
                                      plugins, android_block, variables, gradle_props, catalog)
    else:
        module = AndroidModule(path=gradle_path, directory=rel_dir, name=name, module_type="other",
                               build_file=rel_build, plugins=plugins, android_found=False,
                               variables=variables)
        # Only keep modules that either have a known plugin or declare dependencies; build-logic modules
        # are otherwise irrelevant noise. Mark with note for transparency.
        has_android_plugin = any(p in ANDROID_PLUGINS for p in plugins)
        if not has_android_plugin and not any(p.startswith("org.jetbrains.kotlin") for p in plugins) \
                and not tree.children_named("dependencies"):
            return None
        module.notes.append("No android { } block found; configuration may be provided by a convention plugin.")
        # If a dependency mentions an Android SDK artifact, the module likely uses an unrecognized Android plugin.
        if not has_android_plugin:
            module.module_type = "other"

    # Dependencies are always parsed from the root-level dependencies block(s)
    for dep_block in tree.children_named("dependencies"):
        module.dependencies.extend(_parse_dependencies_block(dep_block, catalog, variables))
    return module
