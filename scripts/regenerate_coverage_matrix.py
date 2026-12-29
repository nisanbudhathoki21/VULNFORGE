#!/usr/bin/env python3
"""Regenerate docs/COVERAGE_MATRIX.md from the registry and roadmap. Never hand-edit that file."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vulnforge.engine.coverage_roadmap import render_coverage_markdown  # noqa: E402

target = ROOT / "docs" / "COVERAGE_MATRIX.md"
text = render_coverage_markdown()
if "--check" in sys.argv:
    current = target.read_text(encoding="utf-8")
    if current != text:
        print("docs/COVERAGE_MATRIX.md is out of date; run scripts/regenerate_coverage_matrix.py")
        sys.exit(1)
    print("docs/COVERAGE_MATRIX.md is up to date")
else:
    target.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {target.relative_to(ROOT)}")
