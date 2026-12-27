"""Evidence integrity: sealing, verification after a real process restart, rotation, tampering, and key loss.

Restart means a separate Python process that reads only the keyring file. Nothing is shared in memory.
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


def _run(code: str, keyfile: Path, env_extra=None) -> str:
    env = {**os.environ, "VULNFORGE_KEYRING": str(keyfile), "PYTHONPATH": str(ROOT)}
    env.update(env_extra or {})
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    return out.stdout.strip()


RECORD = {"kind": "differential", "test_id": "t-1", "digests": {"raw": "ab12"}, "status": 500,
          "json_shape": {"$.id": "integer"}}


def test_first_use_creates_a_private_keyring_outside_the_database(tmp_path):
    kf = tmp_path / "keys" / "ring.json"
    doc = K.load(kf)
    assert kf.exists() and doc["active"] in [k["kid"] for k in doc["keys"]]
    if os.name == "posix":
        assert oct(kf.stat().st_mode & 0o777) == "0o600"
    # the keyring holds key material and nothing else sensitive: no evidence, no records
    assert set(json.loads(kf.read_text())) == {"format", "version", "active", "keys"}


def test_seal_then_verify_in_another_process_after_restart(tmp_path):
    kf = tmp_path / "ring.json"
    K.load(kf)
    sealed = K.seal(RECORD, K.load(kf))
    stored = tmp_path / "record.json"
    stored.write_text(json.dumps(sealed))
    out = _run(
        "import json,sys; from vulnforge.research import keyring as K;"
        f"r=json.load(open({str(stored)!r})); print(K.verify(r, K.load(create=False))['status'])",
        kf)
    assert out == "VERIFIED"


def test_verification_rereads_the_keyring_file_rather_than_trusting_memory(tmp_path):
    kf = tmp_path / "ring.json"
    sealed = K.seal(RECORD, K.load(kf))
    assert K.verify(sealed, K.load(kf))["status"] == "VERIFIED"       # same process
    assert K.verify(sealed, K.load(kf))["status"] == "VERIFIED"       # re-read, no caching assumptions


def test_any_change_to_a_sealed_record_is_tampered(tmp_path):
    kf = tmp_path / "ring.json"
    doc = K.load(kf)
    sealed = K.seal(RECORD, doc)
    for mutate in (lambda r: r.update(status=200),
                   lambda r: r["digests"].update(raw="ff00"),
                   lambda r: r.update(extra="added")):
        t = json.loads(json.dumps(sealed))
        mutate(t)
        assert K.verify(t, doc)["status"] == "TAMPERED"


def test_a_forged_key_id_does_not_help(tmp_path):
    kf = tmp_path / "ring.json"
    doc = K.load(kf)
    sealed = K.seal(RECORD, doc)
    sealed["integrity"]["mac"] = "0" * 64
    assert K.verify(sealed, doc)["status"] == "TAMPERED"


def test_rotation_keeps_old_records_verifiable_and_seals_new_ones_with_the_new_key(tmp_path):
    kf = tmp_path / "ring.json"
    old_doc = K.load(kf)
    old = K.seal(RECORD, old_doc)
    new_kid = K.rotate(kf)
    doc = K.load(kf)
    assert doc["active"] == new_kid and old["integrity"]["kid"] != new_kid
    assert K.verify(old, doc)["status"] == "VERIFIED"                  # retired key still verifies
    new = K.seal(RECORD, doc)
    assert new["integrity"]["kid"] == new_kid and K.verify(new, doc)["status"] == "VERIFIED"
    retired = [k for k in doc["keys"] if k["kid"] == old["integrity"]["kid"]][0]
    assert retired["retired"] is not None and len(doc["keys"]) == 2


def test_lost_keyring_gives_unknown_key_not_success(tmp_path):
    sealed = K.seal(RECORD, K.load(tmp_path / "a.json"))
    other = K.load(tmp_path / "b.json")                                # a different keyring
    assert K.verify(sealed, other)["status"] == "UNKNOWN_KEY"


def test_legacy_records_without_integrity_are_not_verified_and_not_failed(tmp_path):
    result = K.verify(dict(RECORD), K.load(tmp_path / "ring.json"))
    assert result["status"] == "UNSEALED_LEGACY"


def test_unknown_seal_version_and_malformed_blocks_are_reported_not_accepted(tmp_path):
    doc = K.load(tmp_path / "ring.json")
    sealed = K.seal(RECORD, doc)
    assert K.verify({**sealed, "integrity": {**sealed["integrity"], "version": 99}}, doc)["status"] == "UNSUPPORTED_VERSION"
    assert K.verify({**RECORD, "integrity": "yes"}, doc)["status"] == "MALFORMED"


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
def test_group_or_world_readable_keyring_is_refused(tmp_path):
    kf = tmp_path / "ring.json"
    K.load(kf)
    os.chmod(kf, 0o644)
    with pytest.raises(K.ConfigError):
        K.load(kf)


def test_corrupt_keyring_is_refused(tmp_path):
    kf = tmp_path / "ring.json"
    K.load(kf)
    doc = json.loads(kf.read_text())
    doc["active"] = "k1-missing"
    kf.write_text(json.dumps(doc))
    os.chmod(kf, 0o600)
    with pytest.raises(K.ConfigError):
        K.load(kf)


def test_sealed_record_contains_no_key_material(tmp_path):
    kf = tmp_path / "ring.json"
    doc = K.load(kf)
    sealed_text = json.dumps(K.seal(RECORD, doc))
    for k in doc["keys"]:
        assert k["material"] not in sealed_text


def test_fingerprint_digests_agree_across_processes_that_share_the_keyring(tmp_path):
    kf = tmp_path / "ring.json"
    K.load(kf)
    code = ("import json; from vulnforge.research import keyring as K, differential as D;"
            "D.use_keyring(K.load(create=False));"
            "print(json.dumps(D.fingerprint(200,'application/json','{\"id\": 7}',{})['raw_digest']))")
    a = json.loads(_run(code, kf))
    b = json.loads(_run(code, kf))
    assert a == b
    assert json.loads(_run(code.replace("D.use_keyring(K.load(create=False))", "pass"), kf)) != a


def test_fingerprints_under_different_key_ids_are_refused_not_compared(tmp_path):
    kf = tmp_path / "ring.json"
    doc = K.load(kf)
    D.use_keyring(doc)
    a = D.fingerprint(200, "application/json", '{"id": 7}', {})
    K.rotate(kf)
    D.use_keyring(K.load(kf))
    b = D.fingerprint(200, "application/json", '{"id": 7}', {})
    assert a["digest_key_id"] != b["digest_key_id"]
    result = D.compare(a, b)
    assert result["comparable"] is False and result["differences"] == []
    D.set_digest_key_for_tests(b"x" * 32)                              # restore a known state for other tests
