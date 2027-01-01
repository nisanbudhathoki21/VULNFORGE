"""Evidence keyring: sealing, verification across real processes, rotation, failure modes, and location rules.

"Restart" means a separate Python process that reads only the keyring file. Nothing is shared in memory.
Each test that needs a key creates it once with init(); later reads use load(). No test writes to the real home.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from vulnforge.research import differential as D
from vulnforge.research import keyring as K

ROOT = Path(__file__).resolve().parents[2]
POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits: Windows uses NTFS ACLs; the Windows path is covered by test_windows_reports_that_the_owner_only_acl_was_not_verified")


def _run(code: str, keyfile: Path) -> str:
    env = {**os.environ, "VULNFORGE_KEYRING": str(keyfile), "PYTHONPATH": str(ROOT)}
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    return out.stdout.strip()


RECORD = {"kind": "differential", "test_id": "t-1", "digests": {"raw": "ab12"}, "status": 500,
          "json_shape": {"$.id": "integer"}}


def test_init_creates_a_private_keyring_outside_any_database(tmp_path):
    kf = tmp_path / "keys" / "ring.json"
    doc = K.init(kf)
    assert kf.exists() and doc["active"] in [k["kid"] for k in doc["keys"]]
    if os.name == "posix":
        assert oct(kf.stat().st_mode & 0o777) == "0o600"
    assert set(json.loads(kf.read_text(encoding="utf-8"))) == {"format", "version", "active", "keys"}


def test_init_refuses_to_overwrite_an_existing_keyring(tmp_path):
    kf = tmp_path / "ring.json"
    first = K.init(kf)
    with pytest.raises(K.ConfigError, match="already exists"):
        K.init(kf)
    assert K.load(kf)["active"] == first["active"]          # the original key survives


def test_missing_keyring_is_a_typed_error_and_nothing_is_generated(tmp_path):
    kf = tmp_path / "absent.json"
    with pytest.raises(K.KeyringMissing, match="keyring init"):
        K.load(kf)
    assert not kf.exists()


def test_corrupt_keyring_is_refused_not_regenerated(tmp_path):
    kf = tmp_path / "ring.json"
    kf.write_text("{ not json")
    os.chmod(kf, 0o600)                                     # permissions are fine; the content is not
    with pytest.raises(K.KeyringCorrupt):
        K.load(kf)
    assert kf.read_text(encoding="utf-8") == "{ not json"                   # untouched


def test_key_whose_id_does_not_match_its_material_is_corrupt(tmp_path):
    kf = tmp_path / "ring.json"
    doc = K.init(kf)
    doc["keys"][0]["kid"] = "k1-000000000000"
    doc["active"] = "k1-000000000000"
    kf.write_text(json.dumps(doc))
    with pytest.raises(K.KeyringCorrupt, match="does not match"):
        K.load(kf)


def test_wrong_length_key_material_is_corrupt(tmp_path):
    import base64
    kf = tmp_path / "ring.json"
    doc = K.init(kf)
    doc["keys"][0]["material"] = base64.b64encode(b"short").decode()
    kf.write_text(json.dumps(doc))
    with pytest.raises(K.KeyringCorrupt):
        K.load(kf)


@POSIX_ONLY
def test_group_or_world_readable_keyring_is_refused_with_an_instruction(tmp_path):
    kf = tmp_path / "ring.json"
    K.init(kf)
    os.chmod(kf, 0o644)
    with pytest.raises(K.KeyringInsecure, match="chmod 600"):
        K.load(kf)


def test_unreadable_keyring_is_reported_as_access_denied(tmp_path, monkeypatch):
    kf = tmp_path / "ring.json"
    K.init(kf)

    def deny(self, *a, **k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(Path, "read_text", deny)
    with pytest.raises(K.KeyringAccessDenied, match="not readable"):
        K.load(kf)


def test_default_location_on_linux_and_windows_is_defined_by_the_platform():
    linux = K.default_keyring_path({"XDG_CONFIG_HOME": "/xdg"}, platform="posix")
    assert linux == Path("/xdg/vulnforge/evidence_keyring.json")
    home_linux = K.default_keyring_path({}, platform="posix")
    assert home_linux.parts[-3:] == (".config", "vulnforge", "evidence_keyring.json")
    win = K.default_keyring_path({"APPDATA": r"C:\Users\op\AppData\Roaming"}, platform="nt")
    assert win == Path(r"C:\Users\op\AppData\Roaming") / "VULNFORGE" / "evidence_keyring.json"
    assert K.default_keyring_path({"VULNFORGE_KEYRING": "/custom/k.json"}, platform="nt") == Path("/custom/k.json")


def test_windows_reports_that_the_owner_only_acl_was_not_verified(tmp_path, monkeypatch):
    kf = tmp_path / "ring.json"
    K.init(kf)
    monkeypatch.setattr(K, "_is_windows", lambda: True)
    assert K.load(kf)["_acl_check"] == "NOT_VERIFIED_ON_WINDOWS"


def test_seal_then_verify_in_another_process_after_restart(tmp_path):
    kf = tmp_path / "ring.json"
    sealed = K.seal(RECORD, K.init(kf))
    stored = tmp_path / "record.json"
    stored.write_text(json.dumps(sealed))
    out = _run(
        "import json; from vulnforge.research import keyring as K;"
        f"r=json.load(open({str(stored)!r})); print(K.verify(r, K.load())['status'])",
        kf)
    assert out == "VERIFIED"


def test_verification_rereads_the_keyring_file(tmp_path):
    kf = tmp_path / "ring.json"
    doc = K.init(kf)
    sealed = K.seal(RECORD, doc)
    assert K.verify(sealed, K.load(kf))["status"] == "VERIFIED"
    kf.unlink()                                             # the key is gone; nothing is cached in memory
    with pytest.raises(K.KeyringMissing):
        K.load(kf)


def test_any_change_to_a_sealed_record_is_tampered(tmp_path):
    doc = K.init(tmp_path / "ring.json")
    sealed = K.seal(RECORD, doc)
    for mutate in (lambda r: r.update(status=200),
                   lambda r: r["digests"].update(raw="ff00"),
                   lambda r: r.update(extra="added")):
        t = json.loads(json.dumps(sealed))
        mutate(t)
        assert K.verify(t, doc)["status"] == "TAMPERED"


def test_a_forged_mac_is_tampered(tmp_path):
    doc = K.init(tmp_path / "ring.json")
    sealed = K.seal(RECORD, doc)
    sealed["integrity"]["mac"] = "0" * 64
    assert K.verify(sealed, doc)["status"] == "TAMPERED"


def test_rotation_keeps_old_records_verifiable_and_seals_new_ones_with_the_new_key(tmp_path):
    kf = tmp_path / "ring.json"
    old_doc = K.init(kf)
    old = K.seal(RECORD, old_doc)
    new_kid = K.rotate(kf)
    doc = K.load(kf)
    assert doc["active"] == new_kid and old["integrity"]["kid"] != new_kid
    assert K.verify(old, doc)["status"] == "VERIFIED"       # retired key still verifies
    new = K.seal(RECORD, doc)
    assert new["integrity"]["kid"] == new_kid and K.verify(new, doc)["status"] == "VERIFIED"
    retired = [k for k in doc["keys"] if k["kid"] == old["integrity"]["kid"]][0]
    assert retired["retired"] is not None and len(doc["keys"]) == 2


def test_lost_keyring_gives_unknown_key_not_success(tmp_path):
    sealed = K.seal(RECORD, K.init(tmp_path / "a.json"))
    other = K.init(tmp_path / "b.json")
    assert K.verify(sealed, other)["status"] == "UNKNOWN_KEY"


def test_legacy_records_without_integrity_are_reported_not_failed(tmp_path):
    result = K.verify(dict(RECORD), K.init(tmp_path / "ring.json"))
    assert result["status"] == "UNSEALED_LEGACY"


def test_unknown_seal_version_and_malformed_blocks_are_reported_not_accepted(tmp_path):
    doc = K.init(tmp_path / "ring.json")
    sealed = K.seal(RECORD, doc)
    assert K.verify({**sealed, "integrity": {**sealed["integrity"], "version": 99}}, doc)["status"] == "UNSUPPORTED_VERSION"
    assert K.verify({**RECORD, "integrity": "yes"}, doc)["status"] == "MALFORMED"


def test_sealed_record_and_keyring_status_contain_no_key_material(tmp_path):
    kf = tmp_path / "ring.json"
    doc = K.init(kf)
    sealed_text = json.dumps(K.seal(RECORD, doc)) + json.dumps(K.status(kf))
    assert not K.contains_key_material(sealed_text, doc)
    assert K.contains_key_material(kf.read_text(encoding="utf-8"), doc)     # the detector does detect material in the key file


def test_fingerprint_digests_agree_across_processes_that_share_the_keyring(tmp_path):
    kf = tmp_path / "ring.json"
    K.init(kf)
    code = ("import json; from vulnforge.research import keyring as K, differential as D;"
            "D.use_keyring(K.load());"
            "print(json.dumps(D.fingerprint(200,'application/json','{\"id\": 7}',{})['raw_digest']))")
    a = json.loads(_run(code, kf))
    b = json.loads(_run(code, kf))
    assert a == b


def test_fingerprints_under_different_key_ids_are_refused_not_compared(tmp_path):
    kf = tmp_path / "ring.json"
    D.use_keyring(K.init(kf))
    a = D.fingerprint(200, "application/json", '{"id": 7}', {})
    K.rotate(kf)
    D.use_keyring(K.load(kf))
    b = D.fingerprint(200, "application/json", '{"id": 7}', {})
    assert a["digest_key_id"] != b["digest_key_id"]
    result = D.compare(a, b)
    assert result["comparable"] is False and result["differences"] == []
    D.set_digest_key_for_tests(b"x" * 32)                   # restore a known state for other tests


@POSIX_ONLY
def test_a_keyring_directory_created_for_an_override_path_is_private(tmp_path):
    """The 0700 rule is not limited to the default location: a directory this code creates is owner-only."""
    target = tmp_path / "new-dir" / "deeper" / "evidence_keyring.json"
    K.init(str(target))
    assert target.exists()
    assert (target.parent.stat().st_mode & 0o777) == 0o700
    assert (target.stat().st_mode & 0o777) == 0o600

