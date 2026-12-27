# Evidence integrity: keyring, sealing, verification and recovery

This document describes the evidence keyring as implemented in `vulnforge/research/keyring.py`,
`vulnforge/research/evidence_policy.py`, the `keyring` CLI subcommand and the scan path in `vulnforge/cli.py`.
Every statement below is backed by a named test. Limitations are listed in section 9.

## 1. What is protected

Each stored test record is sealed with an HMAC-SHA256 integrity block when a scan is saved. The seal covers the
canonical JSON of the record without its `integrity` block, with a fixed domain prefix. A change to any sealed field
makes verification fail with `TAMPERED`. Fingerprint digests are keyed with a key derived from the active keyring
key, and digests made under different key IDs are never compared.

The seal is applied **after redaction and before the database write** (`Store.save_scan(scan, sealer=...)`). Sealing
before redaction was a defect found in this stage: redaction rewrote values under key names such as `token_digest`,
so clean records reported `TAMPERED`. The test `test_evidence_cli_e2e.py::test_sealed_records_verify_in_a_separate_process_and_contain_no_key_material`
covers the corrected order.

## 2. Keyring location

| Platform | Default path | Override |
|---|---|---|
| Linux / macOS | `$XDG_CONFIG_HOME/vulnforge/evidence_keyring.json`, else `~/.config/vulnforge/evidence_keyring.json` | `VULNFORGE_KEYRING` (absolute path) or `--keyring <file>` |
| Windows | `%APPDATA%\VULNFORGE\evidence_keyring.json` (fallback `~\AppData\Roaming`) | same |

The key file is never inside a scan database, a report or the workspace. The default was confirmed by
`test_evidence_integrity.py::test_default_location_on_linux_and_windows_is_defined_by_the_platform`, which patches the
platform switch and environment; the Windows branch was not executed on a Windows host in this stage.

## 3. Permissions

- POSIX: a directory this code creates is mode 0700 (`test_a_keyring_directory_created_for_an_override_path_is_private`);
  the key file is created with mode 0600. A key file readable by group or others is refused (`KeyringInsecure`,
  exit 4) with a `chmod 600` instruction (`test_group_or_world_readable_keyring_is_refused_with_an_instruction`).
- Windows: POSIX mode bits cannot express owner-only access. The code reports `acl_check = NOT_VERIFIED_ON_WINDOWS`
  (`test_windows_reports_that_the_owner_only_acl_was_not_verified`). Owner-only ACLs must be set by the operator.

## 4. Lifecycle commands

```
vulnforge keyring init    [--keyring FILE]   # create the first key; refuses to overwrite an existing keyring
vulnforge keyring status  [--keyring FILE]   # print key IDs and file status (no key material)
vulnforge keyring rotate  [--keyring FILE]   # add a new active key; the previous key is retired, never deleted
vulnforge keyring verify  --db FILE [--scan-id ID] [--keyring FILE]   # read-only verification of stored records
```

Exit codes: `0` ok · `2` usage · `3` integrity failure (`TAMPERED`, `UNKNOWN_KEY`, `MALFORMED`, `UNSUPPORTED_VERSION`
found) · `4` keyring unavailable (missing, corrupt, insecure, inaccessible).

## 5. Scan behaviour

- A scan loads the keyring **before any request**. A missing, corrupt, insecure or inaccessible keyring stops the scan
  with exit 4 and `Scan not started`. Nothing is generated silently.
  - Tests: `test_a_missing_keyring_refuses_the_scan_and_does_not_create_one`, `test_a_corrupt_keyring_is_refused_and_is_not_regenerated`,
    `test_an_insecure_keyring_file_is_refused`, `test_keyring_path_that_is_a_directory_stops_the_scan_before_any_request`
    (zero lab requests in each case).
- `--unsealed` is the only way to scan without a keyring. Those records are reported `UNSEALED_LEGACY`, never `VERIFIED`
  (`test_unsealed_records_are_reported_as_unsealed_and_no_keyring_is_needed`).
- The scanner saves a checkpoint and then a final save. Both saves are sealed. The records are verified after the final save.

## 6. Verification

`verify` re-reads the keyring file and the database on every run. Nothing is cached between processes.

| Status | Meaning |
|---|---|
| `VERIFIED` | MAC matches a key in the keyring |
| `TAMPERED` | MAC does not match the record |
| `UNKNOWN_KEY` | the key ID is not in the keyring (for example after the keyring was lost) |
| `UNSEALED_LEGACY` | no integrity block; reported, not failed |
| `UNSUPPORTED_VERSION` / `MALFORMED` | unknown seal version or malformed block; never accepted |

Verified cross-process by `test_evidence_cli_e2e.py` (9 tests, separate `python -m vulnforge` processes, records read from
SQLite): sealed records verify in a separate process; a record changed after persistence is `TAMPERED` (exit 3);
a lost keyring gives `UNKNOWN_KEY`; fingerprint digests agree across processes with one keyring and differ with another.

## 7. Rotation

`rotate` adds a new active key and marks the old key `retired`. Retired keys stay in the file, so:

- records sealed before rotation still verify (`test_rotation_keeps_earlier_records_verifiable_and_new_scans_use_the_new_key`);
- scans after rotation seal with the new key.

## 8. Recovery

- **Lost or replaced keyring:** records sealed with the lost key report `UNKNOWN_KEY`. They are never re-sealed, never
  reported `VERIFIED`, and never trusted by the scanner. There is no recovery path inside VULNFORGE.
- **Corrupt keyring:** refused with exit 4 and left untouched. The scanner does not regenerate it
  (`test_corrupt_keyring_is_refused_not_regenerated`, `test_key_whose_id_does_not_match_its_material_is_corrupt`).
- **Backup:** `keyring init` prints a reminder to back up the file. The operator is responsible for the backup. A backup
  copy is itself secret material.
- **Re-creating a keyring over a lost one** produces a new key. Old records stay `UNKNOWN_KEY` (follows from the key-ID design; not separately tested). Nothing is restored.

## 9. Limitations

1. **HMAC is symmetric.** Anyone who holds the keyring can produce valid seals. Protection depends on the keyring file
   being private (section 3). An attacker who can replace both the database and the keyring can forge a consistent record set.
2. **No external anchor.** The seal is not timestamped or signed by a third party, and no transparency log exists.
3. **Windows ACLs are not verified** by the code (section 3).
4. **Unsealed scans** are supported on purpose and are labelled as such. They carry no integrity guarantee.
5. **Process-restart verification** means a separate process reading the keyring file. It does not test a machine reboot,
   a disk failure, or a restored backup.
6. **Redaction is a precondition.** Sealing protects redacted records. Sensitive values that were never redacted are sealed as they are.
7. **Interrupted scans** are sealed like any other scan. The scan is marked `aborted` and its incomplete records are `INTERRUPTED`
   (section 10). The seal does not show that a scan finished.

## 10. Scan outcome vocabulary (test-level status)

| Status | Meaning | Where it is set |
|---|---|---|
| `EXECUTED` | requests were sent and a result was recorded (the result may be `NOT_REPRODUCED`) | `json_type_confusion.py` |
| `NOT_RUN` | refused before any request (out of scope, budget too small for the candidate, no consent) | `_skip_record` |
| `BLOCKED` | a gate stopped the plan (safety mode does not allow the check) | `json_type_confusion.py` |
| `INCOMPLETE` | responses were obtained, but they could not support a conclusion (for example always-5xx) | `json_type_confusion.py` |
| `FAILED` | every request for the candidate failed at transport level, or the check raised an error | `json_type_confusion.py` |
| `INTERRUPTED` | an operator stop, or the request budget running out partway through a candidate, ended it (a candidate that never started is `NOT_RUN`) | `json_type_confusion.py` |

`result_state` (`REPRODUCIBLE`, `POTENTIAL`, `EXECUTED`, `INCONCLUSIVE`) is separate from `status`. A
`REPRODUCIBLE` result is never a confirmed vulnerability.
