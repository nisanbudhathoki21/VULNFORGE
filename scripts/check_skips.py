#!/usr/bin/env python3
"""Fail CI when a test was skipped for a reason that is not on the platform allowlist.

Usage: python scripts/check_skips.py <junit.xml> --platform {linux,windows}

Rules
  * Optional components (Playwright, Chromium, Node.js, FastAPI) are never allowed to skip in CI; they fail
    instead (VULNFORGE_REQUIRE_OPTIONAL=1, see vulnforge/tests/_optional.py).
  * A platform limitation may skip only when its reason starts with an allowlisted prefix for that platform.
    Each prefix corresponds to a documented technical limitation (see docs/TESTING_MODEL.md).
  * Zero collected tests is a failure.
"""
from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ET
from collections import Counter

# Platform limitations, each with a technical reason. Do not add prefixes without a documented reason.
ALLOWED_SKIPS = {
    "linux": [],
    "windows": [
        # os.name == "posix" guards: Windows has no POSIX mode bits. The keyring ACL is reported as
        # NOT_VERIFIED_ON_WINDOWS and covered by a Windows-specific test.
        "POSIX mode bits:",
        # The harness sends SIGINT to a child process; Windows has no equivalent delivery in this harness.
        "POSIX SIGINT delivery:",
    ],
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("junit")
    parser.add_argument("--platform", required=True, choices=sorted(ALLOWED_SKIPS))
    args = parser.parse_args(argv)

    root = ET.parse(args.junit).getroot()
    cases = root.iter("testcase")
    total = 0
    skipped = []
    failed = 0
    for case in cases:
        total += 1
        if case.find("failure") is not None or case.find("error") is not None:
            failed += 1
        node = case.find("skipped")
        if node is not None:
            skipped.append((f"{case.get('classname')}::{case.get('name')}", node.get("message") or ""))

    allowed_prefixes = tuple(ALLOWED_SKIPS[args.platform])
    unexpected = [(name, msg) for name, msg in skipped if not msg.startswith(allowed_prefixes)]
    reasons = Counter(msg.split(":")[0] + (":" if ":" in msg else "") for _, msg in skipped)

    print(f"[{args.platform}] collected={total} failed={failed} skipped={len(skipped)} unexpected_skips={len(unexpected)}")
    for reason, count in reasons.most_common():
        print(f"  skip category '{reason or '(no reason)'}': {count}")
    for name, msg in unexpected:
        print(f"  UNEXPECTED SKIP {name}: {msg[:200]}")

    if total == 0:
        print("FAIL: no tests were collected")
        return 1
    if unexpected:
        print("FAIL: skips without an allowlisted platform reason")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
