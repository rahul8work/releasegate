"""Evidence parsers: JUnit XML, JaCoCo XML, R8 mapping and release approval JSON."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_today() -> date:
    return utc_now().date()


def parse_iso_utc(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp. Naive timestamps are treated as UTC. Returns aware datetime or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_iso_date(value: Any) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        return None


def _safe_int(value: Any) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


@dataclass
class TestEvidence:
    provided: bool = False
    paths: list[str] = field(default_factory=list)
    suites: int = 0
    tests: int = 0
    failures: int = 0
    errors: int = 0
    skipped: int = 0
    failed_cases: list[str] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.provided and not self.parse_errors and not self.failed_cases and self.failures == 0 and self.errors == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "provided": self.provided,
            "paths": list(self.paths),
            "suites": self.suites,
            "tests": self.tests,
            "failures": self.failures,
            "errors": self.errors,
            "skipped": self.skipped,
            "failed_cases": list(self.failed_cases),
            "parse_errors": list(self.parse_errors),
        }


def parse_junit_reports(paths: list[str | Path]) -> TestEvidence:
    ev = TestEvidence(provided=bool(paths), paths=[str(p) for p in paths])
    for path in paths:
        p = Path(path)
        if not p.exists() or not p.is_file():
            ev.parse_errors.append(f"Test report not found: {p}")
            continue
        try:
            tree = ET.parse(str(p))
        except (ET.ParseError, OSError) as exc:
            ev.parse_errors.append(f"Cannot parse JUnit XML {p}: {exc}")
            continue
        root = tree.getroot()
        suites: list[ET.Element] = []
        if root.tag == "testsuite":
            suites = [root]
        elif root.tag == "testsuites":
            suites = [c for c in list(root) if c.tag == "testsuite"]
            if not suites and root.find("testsuite") is None and root.attrib.get("tests") is not None:
                suites = [root]
        else:
            # Some tools wrap testsuites in another root element.
            suites = [el for el in root.iter() if el.tag == "testsuite"]
        if not suites:
            ev.parse_errors.append(f"No <testsuite> elements found in {p}")
            continue
        for suite in suites:
            ev.suites += 1
            ev.tests += _safe_int(suite.attrib.get("tests", 0))
            ev.failures += _safe_int(suite.attrib.get("failures", 0))
            ev.errors += _safe_int(suite.attrib.get("errors", 0))
            ev.skipped += _safe_int(suite.attrib.get("skipped", 0))
            for case in suite.iter("testcase"):
                bad = case.find("failure")
                if bad is None:
                    bad = case.find("error")
                if bad is not None:
                    cls = case.attrib.get("classname", "")
                    name = case.attrib.get("name", "")
                    label = f"{cls}.{name}" if cls else name
                    kind = "failure" if case.find("failure") is not None else "error"
                    msg = (bad.attrib.get("message") or (bad.text or "").strip().splitlines()[0] if (bad.attrib.get("message") or (bad.text or "").strip()) else "")
                    detail = f"{label} [{kind}]" + (f": {msg[:180]}" if msg else "")
                    if len(ev.failed_cases) < 25:
                        ev.failed_cases.append(detail)
        # Some reports list failures only in counts; make sure failed counts surface.
        if (ev.failures or ev.errors) and not ev.failed_cases:
            ev.failed_cases.append(f"{p.name}: {ev.failures} failure(s), {ev.errors} error(s)")
    return ev


@dataclass
class CoverageEvidence:
    provided: bool = False
    paths: list[str] = field(default_factory=list)
    line_covered: int = 0
    line_missed: int = 0
    branch_covered: int = 0
    branch_missed: int = 0
    parse_errors: list[str] = field(default_factory=list)

    @property
    def line_percent(self) -> float | None:
        total = self.line_covered + self.line_missed
        if total <= 0:
            return None
        return self.line_covered * 100.0 / total

    @property
    def branch_percent(self) -> float | None:
        total = self.branch_covered + self.branch_missed
        if total <= 0:
            return None
        return self.branch_covered * 100.0 / total

    def to_dict(self) -> dict[str, Any]:
        return {
            "provided": self.provided,
            "paths": list(self.paths),
            "line_covered": self.line_covered,
            "line_missed": self.line_missed,
            "branch_covered": self.branch_covered,
            "branch_missed": self.branch_missed,
            "line_percent": round(self.line_percent, 2) if self.line_percent is not None else None,
            "branch_percent": round(self.branch_percent, 2) if self.branch_percent is not None else None,
            "parse_errors": list(self.parse_errors),
        }


def parse_coverage_reports(paths: list[str | Path]) -> CoverageEvidence:
    ev = CoverageEvidence(provided=bool(paths), paths=[str(p) for p in paths])
    for path in paths:
        p = Path(path)
        if not p.exists() or not p.is_file():
            ev.parse_errors.append(f"Coverage report not found: {p}")
            continue
        try:
            tree = ET.parse(str(p))
        except (ET.ParseError, OSError) as exc:
            ev.parse_errors.append(f"Cannot parse coverage XML {p}: {exc}")
            continue
        root = tree.getroot()
        counters = root.findall("counter")
        if not counters:
            # Some JaCoCo reports are per-package only; aggregate every counter descendant.
            counters = [el for el in root.iter("counter")
                        if el.attrib.get("type") in ("LINE", "BRANCH")]
        line_found = False
        for counter in counters:
            ctype = counter.attrib.get("type")
            missed = _safe_int(counter.attrib.get("missed"))
            covered = _safe_int(counter.attrib.get("covered"))
            if ctype == "LINE":
                ev.line_missed += missed
                ev.line_covered += covered
                line_found = True
            elif ctype == "BRANCH":
                ev.branch_missed += missed
                ev.branch_covered += covered
        if not line_found:
            ev.parse_errors.append(f"No LINE counter found in JaCoCo XML {p}")
    return ev


@dataclass
class MappingEvidence:
    path: str | None = None
    source: str | None = None  # explicit | discovered | None
    found: bool = False
    valid: bool = False
    size_bytes: int = 0
    class_mappings: int = 0
    total_lines: int = 0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "source": self.source,
            "found": self.found,
            "valid": self.valid,
            "size_bytes": self.size_bytes,
            "class_mappings": self.class_mappings,
            "total_lines": self.total_lines,
            "error": self.error,
        }


def _validate_mapping(path: Path, source: str) -> MappingEvidence:
    ev = MappingEvidence(path=str(path), source=source, found=True)
    if not path.exists() or not path.is_file():
        ev.found = False
        ev.error = f"Mapping file not found: {path}"
        return ev
    try:
        ev.size_bytes = path.stat().st_size
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        ev.error = f"Cannot read mapping file {path}: {exc}"
        return ev
    lines = text.splitlines()
    ev.total_lines = len(lines)
    ev.class_mappings = sum(1 for line in lines if " -> " in line and not line.startswith((" ", "#")))
    if ev.size_bytes == 0 or ev.class_mappings == 0:
        ev.error = "Mapping file is empty or does not contain class mappings ('original -> obfuscated')"
        return ev
    ev.valid = True
    return ev


def inspect_mapping(explicit_path: str | Path | None, project_root: str | Path | None,
                     artifact_paths: list[str]) -> MappingEvidence:
    if explicit_path is not None:
        p = Path(explicit_path)
        if not p.exists():
            return MappingEvidence(path=str(p), source="explicit", found=False, valid=False,
                                   error=f"Mapping file not found: {p}")
        return _validate_mapping(p, "explicit")
    # Auto-discovery relative to build outputs and project root.
    candidates: list[Path] = []
    for art in artifact_paths:
        ap = Path(art).resolve()
        cur = ap.parent
        for _ in range(5):
            candidates.append(cur / "mapping" / "release" / "mapping.txt")
            cur = cur.parent
    if project_root is not None:
        root = Path(project_root)
        for pattern in ("**/build/outputs/mapping/release/mapping.txt", "**/build/outputs/mapping/*/mapping.txt"):
            try:
                candidates.extend(sorted(root.glob(pattern)))
            except OSError:
                pass
    seen: set[str] = set()
    for cand in candidates:
        key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        if cand.is_file():
            return _validate_mapping(cand.resolve(), "discovered")
    return MappingEvidence(found=False, valid=False, error="No R8 mapping.txt supplied or found in build outputs")


@dataclass
class ApprovalEvidence:
    provided: bool = False
    path: str | None = None
    exists: bool = False
    parse_error: str | None = None
    data: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "provided": self.provided,
            "path": self.path,
            "exists": self.exists,
            "parse_error": self.parse_error,
        }


def load_release_evidence(path: str | Path | None) -> ApprovalEvidence:
    if path is None:
        return ApprovalEvidence()
    p = Path(path)
    ev = ApprovalEvidence(provided=True, path=str(p))
    if not p.exists() or not p.is_file():
        ev.parse_error = f"Release evidence file not found: {p}"
        return ev
    ev.exists = True
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        ev.parse_error = f"Cannot parse release evidence JSON {p}: {exc}"
        return ev
    if not isinstance(raw, dict):
        ev.parse_error = "Release evidence JSON root must be an object"
        return ev
    ev.data = raw
    return ev


@dataclass
class PlayPolicyEvidence:
    """Optional --play-policy JSON: Play Console declarations, attestations, DEX/vitals/memory metrics."""

    provided: bool = False
    path: str | None = None
    exists: bool = False
    parse_error: str | None = None
    data: dict[str, Any] | None = None
    valid: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "provided": self.provided,
            "path": self.path,
            "exists": self.exists,
            "parse_error": self.parse_error,
            "valid": self.valid,
        }


def load_play_policy_evidence(path: str | Path | None) -> PlayPolicyEvidence:
    """Load optional play-policy.json evidence."""
    if path is None:
        return PlayPolicyEvidence()
    p = Path(path)
    ev = PlayPolicyEvidence(provided=True, path=str(p))
    if not p.exists() or not p.is_file():
        ev.parse_error = f"Play policy evidence file not found: {p}"
        return ev
    ev.exists = True
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        ev.parse_error = f"Cannot parse play-policy JSON {p}: {exc}"
        return ev
    if not isinstance(raw, dict):
        ev.parse_error = "Play policy evidence JSON root must be an object"
        return ev
    if raw.get("schema") != 1:
        ev.parse_error = f"play-policy JSON must declare schema = 1 (got {raw.get('schema')!r})"
        return ev
    ev.data = raw
    ev.valid = True
    return ev
