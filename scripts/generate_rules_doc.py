#!/usr/bin/env python3
"""Regenerate docs/rules.md from the rule catalog in src/releasegate/rules.py."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from releasegate.rules import rules_markdown  # noqa: E402


def main() -> int:
    out = ROOT / "docs" / "rules.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(rules_markdown().rstrip() + "\n", encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
