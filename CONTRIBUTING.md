# Contributing to VULNFORGE

Thanks for helping. VULNFORGE is an evidence-led assessment tool, so the bar for a change is that its claims are
backed by tests and by evidence the code actually produces. Read [SECURITY.md](SECURITY.md) before changing anything
that sends requests, stores evidence, or renders results.

## Development environment

Supported Python versions: **3.10, 3.11, 3.12, 3.13** (see `requires-python` in `pyproject.toml`). CI runs the full
suite on all four Python versions on Linux and on Python 3.13 on Windows.

Install from the hash-locked dependency files so your environment matches CI:

```bash
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install --require-hashes -r requirements/dev.txt   # Python 3.10: requirements/py310/dev.txt
python -m pip install --no-deps -e .
python -m playwright install chromium   # needed for dashboard UI tests
```

Node.js 20 or newer is needed for the dashboard helper tests. The lock files are described in
[requirements/README.md](requirements/README.md).

Do not install unpinned dependencies into the project environment to make a test pass. If a dependency must change,
change the range in `requirements/*.in`, run `scripts/lock_requirements.sh`, and commit the regenerated lock files
in the same change, with the reason.

## Running the checks

Run these before opening a pull request:

```bash
ruff check .                                   # static analysis (configuration in pyproject.toml)
python -m compileall -q vulnforge labs
scripts/lock_requirements.sh && git diff --exit-code -- requirements   # locks are in sync
scripts/regenerate_coverage_matrix.py --check  # docs/COVERAGE_MATRIX.md is generated, not hand-edited

VULNFORGE_REQUIRE_OPTIONAL=1 python -m pytest vulnforge/tests labs -q -rfEs --junitxml=test-results/junit.xml
python scripts/check_skips.py test-results/junit.xml --platform linux
```

The full suite takes roughly 20 minutes on Linux. For a focused change, run the affected test files first, then the
full suite before you ask for review.

### Test policy

- **Optional components must not skip in CI.** Set `VULNFORGE_REQUIRE_OPTIONAL=1` (CI does). A missing Playwright,
  Chromium, Node.js, or FastAPI then fails the test instead of skipping it. See `vulnforge/tests/_optional.py`.
- **Platform skips need a technical reason and an allowlist entry.** A skip is only acceptable when the platform
  genuinely lacks the mechanism under test. Every such skip must have a reason that starts with an entry in
  `scripts/check_skips.py`. A new skip reason requires a new allowlist entry with a justification in the same
  change. CI fails on any other skip.
- **Do not weaken assertions to make a test pass.** If an assertion is wrong, fix the expectation with an explanation,
  or fix the code. Never delete a failing assertion.
- **Do not hard-code environment paths.** Use `tmp_path` or `tempfile.gettempdir()`. Tests must run on Windows.
- **Tests use local targets only.** Use the loopback labs in `labs/` or the mock fixtures in `conftest.py`. Do not
  make network requests to real third-party hosts.

## Code quality

- **Lint.** `ruff check .` must pass. The rule set is correctness-focused and documented in `pyproject.toml`. Do not
  add a file-level or directory-level exclusion to hide a finding. If a line must be exempt, use a targeted
  `# noqa: CODE` with a short reason on the same line.
- **Scope of changes.** Keep a pull request to one concern. Do not reformat unrelated code; the project does not use an
  auto-formatter, and a whole-file reformat hides the real change in review.
- **Behaviour changes need tests.** A new detector, verifier, or CLI option needs tests that fail without the change.
- **Evidence labels.** Do not add a result label that claims more than the code has verified. A fingerprint or a
  detector-to-CWE mapping is not a detection. Keep AI-generated or heuristic hypotheses separate from verified findings.
- **Secrets.** Never commit credentials, tokens, or real target data. Read API keys from environment variables. Redact
  secrets in any evidence you add to tests or docs.
- **Generated files.** `docs/COVERAGE_MATRIX.md` is generated from `vulnforge/engine/coverage_roadmap.py` and the
  registry. Change the source and run `scripts/regenerate_coverage_matrix.py`. Do not edit the output by hand.

## Pull request expectations

1. Describe **what** changed, **why**, and **how you tested it**. Paste the actual test command and result.
2. List any skipped tests and their reasons. A PR that adds a skip without an allowlist entry will not be merged.
3. Note any change to dependencies, lock files, CI, or the security model.
4. Keep commits focused and reviewable. Do not rewrite history on a branch that others have reviewed.
5. Do not claim a platform works unless it ran. If you could not test Windows, say so.
6. Include a short test-evidence summary for any change to scanning, evidence integrity, or the dashboard.

Maintainers may ask for a split if a change mixes concerns.

## Reporting bugs and security issues

- Functional bugs: open an issue with the version or commit, the command, the expected result, and the actual output.
  Redact secrets and target data.
- Security issues: follow [SECURITY.md](SECURITY.md). Do not open a public issue.

## Licence

By contributing you agree that your contribution is licensed under the project licence (MIT; see `LICENSE`).
