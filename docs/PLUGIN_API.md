# Plugin API (API version 2, Phase 2 Batch 1)

## Interface

`vulnforge.plugins.base.DetectorPlugin` declares metadata and one method:

```python
class DetectorPlugin(abc.ABC):
    id: str                       # "vf2-<lowercase-words>", unique
    name: str
    category: str
    severity: str                 # critical | high | medium | low | info
    confidence_base: float        # 0.0 - 1.0
    cwe: str                      # "" or "CWE-<number>"
    owasp: str
    description: str
    remediation: str
    references: tuple[str, ...]   # immutable default; lists are accepted and normalized
    passive: bool                 # True: must not send requests
    check_class: str              # required when passive is False; must be a registered class
    prerequisites: tuple[str, ...]
    verification_requirements: str
    api_version: int              # must equal PLUGIN_API_VERSION (2)

    def run(self, ctx: ScanContext) -> list[Finding]: ...
```

Register with `@register` on the class. Modules under `vulnforge/plugins/` are imported automatically.

## Loading

`load_plugin_report()` returns a `PluginLoadReport` with `plugins` and `issues`. Each issue is a `PluginLoadIssue` with `kind` one of:

| kind | meaning |
|---|---|
| `import_error` | the module raised during import; the message is sanitized and truncated |
| `metadata_invalid` | `validate_plugin_class()` reported at least one problem; the plugin is excluded |
| `duplicate_id` | another plugin already holds the same `id`; the later one is excluded |
| `instantiation_error` | the constructor raised; the plugin is excluded |

Issues are logged on the `vulnforge.plugins` logger, stored on the scan context (`plugin_load_issues`), written to the JSON report, and printed by `vulnforge plugins`. A faulty `on_issue` callback cannot break the loader.

`load_builtin_plugins()` keeps its original return type (a list of valid instances). `last_load_report()` returns the most recent report.

## Execution

Only `vulnforge.plugins.runner.run_plugins` executes plugins. For each plugin it:

1. Skips the plugin with `SKIPPED_STOPPED` if the scan was stopped.
2. For an active plugin, applies `active_plugin_gate`. The gate requires an explicit active request, an active-capable safety profile, a registered and selected `check_class`, an explicitly confirmed authorization, and a scoped `Requester`. The passive pipeline never runs active plugins; they are recorded as `SKIPPED_GATED`.
3. Runs the plugin inside a try/except. A failure is recorded as `FAILED` with the error type and a redacted, truncated message.
4. For a passive plugin, compares the requester's exchange count before and after. Any new request marks the run `REQUEST_VIOLATION` and discards its output.
5. Requires the output to be a list of `Finding` objects. Anything else is `INVALID_OUTPUT` and is discarded.
6. Caps every passive finding at `CANDIDATE`. Passive analysis cannot produce `LIKELY` or `VERIFIED`.
7. Suppresses duplicates with the stable fingerprint in `vulnforge/core/identity.py`.

Each plugin produces one `PluginExecution` record, whatever its outcome:

```json
{"plugin_id": "...", "name": "...", "passive": true, "status": "COMPLETED",
 "started_at": 0.0, "duration_ms": 1.2, "findings_emitted": 3, "findings_recorded": 2,
 "duplicates_suppressed": 1, "status_capped": 0, "error_type": "", "error_message": ""}
```

Statuses: `COMPLETED`, `FAILED`, `INVALID_OUTPUT`, `REQUEST_VIOLATION`, `SKIPPED_STOPPED`, `SKIPPED_GATED`.

## Evidence and lifecycle

See `vulnforge/core/lifecycle.py`. Five states: `OBSERVATION`, `CANDIDATE`, `LIKELY`, `VERIFIED`, `NOT_REPRODUCIBLE`. Promotion is checked by `check_promotion()`:

- `CANDIDATE` needs one indicator.
- `LIKELY` needs two independent indicators.
- `VERIFIED` needs a named verification method, at least one linked evidence item, and a passing negative control.
- `NOT_REPRODUCIBLE` needs a recorded failed verification attempt.

Stored findings keep the legacy `status` values (`CANDIDATE`, `REPRODUCED`, `VERIFIED`, `KILLED`). `state_for_legacy()` maps them to the five states without changing any record.

## Active verifiers (not plugins)

Active checks are dedicated verifier modules, not registered plugins. Each runs only when its check ID is in the active profile allowlist and its class is in the selected portfolio.

| Module | Check IDs | Class | Allowed in |
|---|---|---|---|
| `vulnforge/engine/reflection_verification.py` | `reflected_input_validation` | `xss` | safe-active, controlled-active, lab, full |
| `vulnforge/engine/active_file_checks.py` | `path_traversal_validation` | `path_traversal` | controlled-active, lab |
| `vulnforge/engine/active_file_checks.py` | `exposed_file_probe` | `configuration` | safe-active, controlled-active, lab, full |

Rules that apply to all three:

- `VERIFIED` requires the stored record to set `status = "VERIFIED"` as well as `reproduction_status`. Setting only the latter demotes the finding during finalization.
- Stored evidence keeps signature family and counts, not response bodies or secret values.
- A safe-active run sends exposure probes by design. Its tests assert that no traversal request is sent, not that zero requests are sent.

## Limitations

- Only passive plugins are executed by the pipeline. No active plugin is registered yet; the active gate is implemented and tested but not yet used by a detector.
- A plugin's `prerequisites` are advisory text. They are not evaluated automatically.
- Verification is not yet a plugin interface. Verifiers are still the dedicated modules in `vulnforge/engine/`.
