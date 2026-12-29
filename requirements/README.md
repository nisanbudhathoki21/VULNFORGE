# Dependency locks

| File | Python | Purpose |
| --- | --- | --- |
| `runtime.in` | any | Direct runtime dependencies, as ranges (edit this to change a dependency). |
| `dev.in` | any | Development and CI dependencies (includes `runtime.in`). |
| `constraints.txt` | 3.11-3.13 | Exact versions the full suite was run against. Applied when generating the primary locks. |
| `runtime.txt`, `dev.txt` | 3.11-3.13 | **Primary hash-locked files.** Exact pins with SHA-256 hashes, valid on Linux, macOS, and Windows. |
| `py310/runtime.txt`, `py310/dev.txt` | 3.10 | Hash-locked files for Python 3.10. Newest releases that support 3.10. |

## Why two sets

`fastapi`, `starlette`, and `uvicorn` at the tested versions require Python 3.11 or newer, but `pyproject.toml`
declares `requires-python >=3.10`. Rather than silently change the supported range, Python 3.10 gets its own lock with
the newest compatible releases. Changing `requires-python` to `>=3.11` would retire the separate 3.10 lock. That is a
support-policy decision and is not made here.

## Installing

```bash
python -m pip install --require-hashes -r requirements/dev.txt        # Python 3.11-3.13
python -m pip install --require-hashes -r requirements/py310/dev.txt  # Python 3.10
python -m pip install --no-deps -e .
```

`requirements.txt` at the repository root is an unpinned compatibility file. It is not the reproducible install path.

## Regenerating

```bash
scripts/lock_requirements.sh   # needs uv (https://docs.astral.sh/uv/); pinned to 0.14.0 in CI
```

Regeneration is deterministic: running it twice on the same inputs produces byte-identical files (checked in Stage 1).
CI fails if the committed locks differ from a regeneration.

## Upgrading

Change a range in `runtime.in` or `dev.in`, then update `constraints.txt` only when you intend to move a tested
version. Run the full suite on every supported Python version and on Windows before merging. Do not upgrade a
package only because a newer version exists.
