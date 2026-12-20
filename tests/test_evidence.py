"""Unit tests for evidence parsers (JUnit XML, JaCoCo XML, R8 mapping, release approval JSON)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from releasegate.evidence import (  # noqa: E402
    inspect_mapping,
    load_release_evidence,
    parse_coverage_reports,
    parse_iso_date,
    parse_iso_utc,
    parse_junit_reports,
)

JUNIT_PASS = """<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="release" tests="3" failures="0" errors="0" skipped="1">
  <testsuite name="com.example.MainTest" tests="3" skipped="1" failures="0" errors="0" time="0.42">
    <testcase classname="com.example.MainTest" name="testA" time="0.1"/>
    <testcase classname="com.example.MainTest" name="testB" time="0.2"/>
    <testcase classname="com.example.MainTest" name="testC" time="0.0"><skipped/></testcase>
  </testsuite>
</testsuites>
"""

JUNIT_FAIL = """<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="com.example.MainTest" tests="2" skipped="0" failures="1" errors="1" time="0.5">
  <testcase classname="com.example.MainTest" name="testOk" time="0.1"/>
  <testcase classname="com.example.MainTest" name="testBroken" time="0.2">
    <failure message="expected 1 but was 2">stack trace here</failure>
  </testcase>
  <testcase classname="com.example.MainTest" name="testExplodes" time="0.2">
    <error message="NPE">stack trace</error>
  </testcase>
</testsuite>
"""

JACOCO = """<?xml version="1.0" encoding="UTF-8"?>
<report name="app">
  <sessioninfo id="x" start="1" dump="2"/>
  <package name="com/example">
    <counter type="INSTRUCTION" missed="10" covered="90"/>
    <counter type="LINE" missed="3" covered="17"/>
    <counter type="BRANCH" missed="2" covered="6"/>
  </package>
  <counter type="INSTRUCTION" missed="10" covered="90"/>
  <counter type="LINE" missed="3" covered="17"/>
  <counter type="BRANCH" missed="2" covered="6"/>
</report>
"""

VALID_MAPPING = """# compiler: R8
# pg_map_id: abc123
com.example.MainActivity -> a.b:
    android.os.Bundle onCreate(android.os.Bundle) -> a
    1:2:void onCreate(android.os.Bundle):10:20 -> a
com.example.Helper -> a.c:
    void helper() -> b
"""


class JunitTest(unittest.TestCase):
    def test_pass_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "TEST-pass.xml"
            p.write_text(JUNIT_PASS, encoding="utf-8")
            ev = parse_junit_reports([p])
        self.assertTrue(ev.provided)
        self.assertTrue(ev.passed)
        self.assertEqual((ev.suites, ev.tests, ev.failures, ev.errors, ev.skipped), (1, 3, 0, 0, 1))
        self.assertEqual(ev.failed_cases, [])
        self.assertEqual(ev.parse_errors, [])

    def test_fail_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "TEST-fail.xml"
            p.write_text(JUNIT_FAIL, encoding="utf-8")
            ev = parse_junit_reports([p])
        self.assertFalse(ev.passed)
        self.assertEqual((ev.tests, ev.failures, ev.errors), (2, 1, 1))
        self.assertEqual(len(ev.failed_cases), 2)
        self.assertIn("MainTest.testBroken [failure]: expected 1 but was 2", ev.failed_cases[0])
        self.assertIn("testExplodes [error]: NPE", ev.failed_cases[1])

    def test_multiple_reports_aggregate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "a.xml"
            b = Path(td) / "b.xml"
            a.write_text(JUNIT_PASS, encoding="utf-8")
            b.write_text(JUNIT_PASS, encoding="utf-8")
            ev = parse_junit_reports([a, b])
        self.assertEqual(ev.tests, 6)
        self.assertEqual(ev.suites, 2)
        self.assertEqual(len(ev.paths), 2)
        self.assertTrue(ev.passed)

    def test_missing_malformed_and_empty_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad = root / "bad.xml"
            bad.write_text("<testsuite", encoding="utf-8")
            empty = root / "empty.xml"
            empty.write_text("<testsuites></testsuites>", encoding="utf-8")
            missing = root / "missing.xml"
            ev = parse_junit_reports([bad, empty, missing])
        self.assertFalse(ev.passed)
        self.assertEqual(len(ev.parse_errors), 3)
        self.assertTrue(any("not found" in e for e in ev.parse_errors))
        self.assertTrue(any("Cannot parse" in e for e in ev.parse_errors))
        self.assertTrue(any("No <testsuite>" in e for e in ev.parse_errors))

    def test_not_provided(self) -> None:
        ev = parse_junit_reports([])
        self.assertFalse(ev.provided)
        self.assertFalse(ev.passed)


class CoverageTest(unittest.TestCase):
    def test_jacoco_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "jacoco.xml"
            p.write_text(JACOCO, encoding="utf-8")
            ev = parse_coverage_reports([p])
        self.assertTrue(ev.provided)
        self.assertEqual((ev.line_covered, ev.line_missed), (17, 3))
        self.assertAlmostEqual(ev.line_percent, 85.0)
        self.assertAlmostEqual(ev.branch_percent, 75.0)
        self.assertEqual(ev.parse_errors, [])

    def test_missing_line_counter_and_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            no_line = root / "nolines.xml"
            no_line.write_text('<report name="x"><counter type="BRANCH" missed="1" covered="1"/></report>', encoding="utf-8")
            bad = root / "bad.xml"
            bad.write_text("<report>", encoding="utf-8")
            ev = parse_coverage_reports([no_line, bad, root / "missing.xml"])
        self.assertIsNone(ev.line_percent)
        self.assertEqual(len(ev.parse_errors), 3)
        self.assertIn("No LINE counter", ev.parse_errors[0])
        self.assertIn("Cannot parse", ev.parse_errors[1])
        self.assertIn("not found", ev.parse_errors[2])

    def test_not_provided(self) -> None:
        ev = parse_coverage_reports([])
        self.assertFalse(ev.provided)
        self.assertIsNone(ev.line_percent)


class MappingTest(unittest.TestCase):
    def test_explicit_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "mapping.txt"
            p.write_text(VALID_MAPPING, encoding="utf-8")
            ev = inspect_mapping(p, None, [])
        self.assertTrue(ev.valid)
        self.assertTrue(ev.found)
        self.assertEqual(ev.source, "explicit")
        self.assertEqual(ev.class_mappings, 2)
        self.assertEqual(ev.total_lines, len(VALID_MAPPING.splitlines()))
        self.assertIsNone(ev.error)

    def test_invalid_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            empty = root / "empty.txt"
            empty.write_text("", encoding="utf-8")
            garbage = root / "garbage.txt"
            garbage.write_text("this is not an R8 mapping file\n", encoding="utf-8")
            ev_empty = inspect_mapping(empty, None, [])
            ev_garbage = inspect_mapping(garbage, None, [])
            ev_missing = inspect_mapping(root / "missing.txt", None, [])
        self.assertFalse(ev_empty.valid)
        self.assertFalse(ev_garbage.valid)
        self.assertFalse(ev_missing.valid)
        self.assertFalse(ev_missing.found)
        self.assertEqual(ev_missing.source, "explicit")
        self.assertTrue(ev_garbage.error)

    def test_auto_discovery_from_artifact_layout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mapping = root / "app/build/outputs/mapping/release/mapping.txt"
            mapping.parent.mkdir(parents=True)
            mapping.write_text(VALID_MAPPING, encoding="utf-8")
            artifact = root / "app/build/outputs/bundle/release/app-release.aab"
            ev = inspect_mapping(None, root, [str(artifact)])
            ev_glob = inspect_mapping(None, root, [])
        self.assertTrue(ev.valid)
        self.assertEqual(ev.source, "discovered")
        self.assertEqual(ev.path, str(mapping.resolve()))
        self.assertTrue(ev_glob.valid)
        self.assertEqual(ev_glob.path, str(mapping.resolve()))

    def test_auto_discovery_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ev = inspect_mapping(None, Path(td), [str(Path(td) / "x/y/app.aab")])
        self.assertFalse(ev.found)
        self.assertFalse(ev.valid)
        self.assertIsNone(ev.source)


class ReleaseEvidenceTest(unittest.TestCase):
    def test_load_valid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "release-evidence.json"
            p.write_text(json.dumps({"schema": 1, "approver": "a@b.c", "nested": {"x": 1}}), encoding="utf-8")
            ev = load_release_evidence(p)
        self.assertTrue(ev.provided)
        self.assertTrue(ev.exists)
        self.assertIsNone(ev.parse_error)
        self.assertEqual(ev.data["approver"], "a@b.c")

    def test_missing_malformed_and_non_object(self) -> None:
        self.assertFalse(load_release_evidence(None).provided)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            missing = load_release_evidence(root / "missing.json")
            bad_text = root / "bad.json"
            bad_text.write_text("{not json", encoding="utf-8")
            bad = load_release_evidence(bad_text)
            array = root / "array.json"
            array.write_text("[1, 2, 3]", encoding="utf-8")
            non_object = load_release_evidence(array)
        self.assertTrue(missing.provided)
        self.assertFalse(missing.exists)
        self.assertIn("not found", missing.parse_error)
        self.assertIsNotNone(bad.parse_error)
        self.assertIn("Cannot parse", bad.parse_error)
        self.assertIn("root must be an object", non_object.parse_error)
        self.assertIsNone(non_object.data)


class DateTest(unittest.TestCase):
    def test_iso_parsing(self) -> None:
        self.assertEqual(parse_iso_utc("2026-12-19T08:00:00Z"), datetime(2026, 12, 19, 8, 0, tzinfo=timezone.utc))
        self.assertEqual(parse_iso_utc("2026-12-19T09:30:00+01:30"), datetime(2026, 12, 19, 8, 0, tzinfo=timezone.utc))
        self.assertEqual(parse_iso_utc("2026-12-19T08:00:00"), datetime(2026, 12, 19, 8, 0, tzinfo=timezone.utc))
        self.assertIsNone(parse_iso_utc("yesterday"))
        self.assertIsNone(parse_iso_utc(""))
        self.assertIsNone(parse_iso_utc(None))
        self.assertEqual(parse_iso_date("2026-12-31").isoformat(), "2026-12-31")
        self.assertIsNone(parse_iso_date("31/12/2026"))
        self.assertIsNone(parse_iso_date(123))


if __name__ == "__main__":
    unittest.main()
