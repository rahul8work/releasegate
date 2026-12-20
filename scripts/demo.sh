#!/usr/bin/env bash
# End-to-end ReleaseGate demo against the real upstream GitHub sample artifacts
# and the intentionally insecure test fixtures. Safe to run locally and in CI:
# every command's exit code is asserted and reports are written to examples/reports/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
RG="$ROOT/releasegate"
OUT="$ROOT/examples/reports"
UPSTREAM="$ROOT/examples/upstream-sample"
ART="$ROOT/examples/artifacts"
mkdir -p "$OUT"
export NO_COLOR=1

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

expect_exit() {
  local expected="$1"; shift
  set +e
  "$@"
  local rc=$?
  set -e
  if [ "$rc" -ne "$expected" ]; then
    echo "ERROR: expected exit $expected but got $rc for: $*" >&2
    exit 1
  fi
}

echo "ReleaseGate demo — $("$RG" --version)"
echo "Using upstream sample: $UPSTREAM ($(git -C "$UPSTREAM" rev-parse --short HEAD 2>/dev/null || echo 'commit 08d1c31'))"
echo

echo "[1/7] Unsigned release AAB -> expect BLOCKED (exit 1)"
expect_exit 1 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate.toml" \
  --artifact "$ART/upstream-release-unsigned.aab" --format console --no-color \
  > "$OUT/01-unsigned-aab.blocked.txt"
expect_exit 1 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate.toml" \
  --artifact "$ART/upstream-release-unsigned.aab" --format json \
  --output "$OUT/01-unsigned-aab.blocked.json" 2>/dev/null
echo "  BLOCKED as expected -> examples/reports/01-unsigned-aab.blocked.{txt,json}"

echo "[2/7] Debug APK signed with debug key -> expect BLOCKED (exit 1)"
expect_exit 1 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate.toml" \
  --artifact "$ART/upstream-debug.apk" --format console --no-color \
  > "$OUT/02-debug-apk.blocked.txt"
expect_exit 1 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate.toml" \
  --artifact "$ART/upstream-debug.apk" --format json \
  --output "$OUT/02-debug-apk.blocked.json" 2>/dev/null
echo "  BLOCKED as expected -> examples/reports/02-debug-apk.blocked.{txt,json}"

echo "[3/7] Signed release AAB with demo policy -> expect PASS (exit 0)"
expect_exit 0 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate.toml" \
  --artifact "$ART/upstream-release-signed.aab" --format console --no-color \
  > "$OUT/03-signed-aab.pass.txt"
expect_exit 0 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate.toml" \
  --artifact "$ART/upstream-release-signed.aab" --format markdown \
  --output "$OUT/03-signed-aab.pass.md" 2>/dev/null
expect_exit 0 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate.toml" \
  --artifact "$ART/upstream-release-signed.aab" --format sarif \
  --output "$OUT/03-signed-aab.sarif" 2>/dev/null
expect_exit 0 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate.toml" \
  --artifact "$ART/upstream-release-signed.aab" --format json \
  --output "$OUT/03-signed-aab.pass.json" 2>/dev/null
echo "  PASS as expected -> console, markdown, SARIF and JSON reports written"

echo "[4/7] Strict policy without evidence -> expect BLOCKED (exit 1)"
expect_exit 1 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate-strict.toml" \
  --artifact "$ART/upstream-release-signed.aab" --format console --no-color \
  > "$OUT/04-strict-missing-evidence.blocked.txt"
expect_exit 1 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate-strict.toml" \
  --artifact "$ART/upstream-release-signed.aab" --format json \
  --output "$OUT/04-strict-missing-evidence.blocked.json" 2>/dev/null
echo "  BLOCKED as expected -> examples/reports/04-strict-missing-evidence.blocked.{txt,json}"

echo "[5/7] Strict policy with test, coverage, mapping and approval evidence -> expect PASS (exit 0)"
SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$ART/upstream-release-signed.aab")"
SHA="$SHA" python3 - "$TMP/release-evidence.json" <<'PY'
import json, os, sys
from datetime import datetime, timedelta, timezone
now = datetime.now(timezone.utc)
def ts(delta):
    return (now - delta).isoformat(timespec="seconds").replace("+00:00", "Z")
data = {
    "schema": 1,
    "approver": "release-captain@example.com",
    "approved_at": ts(timedelta(hours=1)),
    "track": "production",
    "artifact_sha256": [os.environ["SHA"]],
    "ticket": "REL-2026-0042",
    "smoke_tests": {
        "passed": True,
        "performed_at": ts(timedelta(hours=2)),
        "by": "qa-oncall@example.com",
        "notes": "Cold start, list load and crash-free smoke on emulator and physical device.",
    },
    "rollback_plan": "Halt staged rollout in Play Console, keep previous versionCode on the production track, and disable the new remote feature flag via kill switch.",
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
PY
cp "$TMP/release-evidence.json" "$OUT/05-release-evidence.used.json"
expect_exit 0 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate-strict.toml" \
  --artifact "$ART/upstream-release-signed.aab" \
  --test-report "$ROOT/examples/evidence/junit.xml" \
  --coverage-xml "$ROOT/examples/evidence/jacoco.xml" \
  --mapping "$ROOT/examples/evidence/mapping.txt" \
  --release-evidence "$TMP/release-evidence.json" \
  --play-policy "$ROOT/examples/evidence/play-policy.json" \
  --format console --no-color > "$OUT/05-strict-with-evidence.pass.txt"
expect_exit 0 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate-strict.toml" \
  --artifact "$ART/upstream-release-signed.aab" \
  --test-report "$ROOT/examples/evidence/junit.xml" \
  --coverage-xml "$ROOT/examples/evidence/jacoco.xml" \
  --mapping "$ROOT/examples/evidence/mapping.txt" \
  --release-evidence "$TMP/release-evidence.json" \
  --play-policy "$ROOT/examples/evidence/play-policy.json" \
  --format markdown --output "$OUT/05-strict-with-evidence.pass.md" 2>/dev/null
expect_exit 0 "$RG" check --project "$UPSTREAM" --policy "$ROOT/examples/releasegate-strict.toml" \
  --artifact "$ART/upstream-release-signed.aab" \
  --test-report "$ROOT/examples/evidence/junit.xml" \
  --coverage-xml "$ROOT/examples/evidence/jacoco.xml" \
  --mapping "$ROOT/examples/evidence/mapping.txt" \
  --release-evidence "$TMP/release-evidence.json" \
  --play-policy "$ROOT/examples/evidence/play-policy.json" \
  --format json --output "$OUT/05-strict-with-evidence.pass.json" 2>/dev/null
echo "  PASS as expected -> evidence bound to sha256 ${SHA:0:16}…"

echo "[6/7] Intentionally insecure APK + bad project fixture -> expect BLOCKED (exit 1)"
expect_exit 1 "$RG" check --project "$ROOT/tests/fixtures/bad-project" \
  --artifact "$ROOT/tests/fixtures/insecure-debug.apk" --no-policy --format console --no-color \
  > "$OUT/06-insecure-fixture.blocked.txt"
expect_exit 1 "$RG" check --project "$ROOT/tests/fixtures/bad-project" \
  --artifact "$ROOT/tests/fixtures/insecure-debug.apk" --no-policy --format markdown \
  --output "$OUT/06-insecure-fixture.blocked.md" 2>/dev/null
expect_exit 1 "$RG" check --project "$ROOT/tests/fixtures/bad-project" \
  --artifact "$ROOT/tests/fixtures/insecure-debug.apk" --no-policy --format json \
  --output "$OUT/06-insecure-fixture.blocked.json" 2>/dev/null
echo "  BLOCKED as expected -> examples/reports/06-insecure-fixture.blocked.{txt,md,json}"

echo "[7/7] Inspect project concept + detailed artifact (not gated) -> expect exit 0"
expect_exit 0 "$RG" inspect --project "$UPSTREAM" --artifact "$ART/upstream-release-signed.aab" \
  --format json --output "$OUT/07-inspect-upstream.json" 2>/dev/null
echo "  INSPECT complete -> examples/reports/07-inspect-upstream.json"
echo

python3 - "$OUT" <<'PY'
import json, sys
from pathlib import Path
out = Path(sys.argv[1])
rows = [
    ("01 unsigned AAB (demo policy)", "01-unsigned-aab.blocked.json"),
    ("02 debug APK (demo policy)", "02-debug-apk.blocked.json"),
    ("03 signed AAB (demo policy)", "03-signed-aab.pass.json"),
    ("04 strict, missing evidence", "04-strict-missing-evidence.blocked.json"),
    ("05 strict + full evidence", "05-strict-with-evidence.pass.json"),
    ("06 insecure fixture (defaults)", "06-insecure-fixture.blocked.json"),
]
print(f"{'Scenario':<34} {'Decision':<8} {'Pass':>4} {'Fail':>4} {'Skip':>4} {'Waiv':>4} {'Block':>5}")
print("-" * 72)
for label, json_name in rows:
    d = json.loads((out / json_name).read_text(encoding="utf-8"))
    s = d["summary"]
    print(f"{label:<34} {d['decision'].upper():<8} {s['passed']:>4} {s['failed']:>4} {s['skipped']:>4} {s['waived']:>4} {s['blocking']:>5}")
PY
echo "Demo completed successfully. Reports are in examples/reports/."
