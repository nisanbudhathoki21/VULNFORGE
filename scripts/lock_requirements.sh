#!/usr/bin/env bash
# Regenerate the hashed lock files. Requires uv (https://docs.astral.sh/uv/).
# Primary locks: Python 3.11-3.13, constrained to the tested pins in requirements/constraints.txt.
# Python 3.10 locks: newest compatible releases (fastapi/starlette/uvicorn need >=3.11 at tested pins).
set -euo pipefail
cd "$(dirname "$0")/.."
uv pip compile requirements/runtime.in -c requirements/constraints.txt --universal --python-version 3.11 --generate-hashes --no-header -o requirements/runtime.txt
uv pip compile requirements/dev.in -c requirements/constraints.txt --universal --python-version 3.11 --generate-hashes --no-header -o requirements/dev.txt
uv pip compile requirements/runtime.in --universal --python-version 3.10 --generate-hashes --no-header -o requirements/py310/runtime.txt
uv pip compile requirements/dev.in --universal --python-version 3.10 --generate-hashes --no-header -o requirements/py310/dev.txt
