"""Evidence integrity: a persistent, versioned keyring for sealing records and keying digests.

Why this exists: digests used to be keyed with a random key created at import time and never stored, so nothing
written by one process could be verified or compared by another. This module keeps key material in a separate
file (default `~/.vulnforge/evidence_keyring.json`, override with the `VULNFORGE_KEYRING` environment variable),
never in the evidence database.

Key lifecycle
  * create:  first use creates the file with one 256-bit key (POSIX mode 0600; the directory is created 0700).
  * use:     the ACTIVE key seals new records and derives the digest key for fingerprints.
  * rotate:  `rotate()` adds a new active key and marks the previous key retired. Retired keys are NEVER deleted,
             so records sealed before rotation still verify.
  * restart: the file is read again. Nothing is held in memory across runs that a restart would lose.
  * loss:    a lost keyring makes sealed records UNKNOWN_KEY. They are not re-sealed or silently trusted.
  * permissions: on POSIX a keyring readable by group or others is refused (ConfigError).

Sealing
  * HMAC-SHA256 over canonical JSON (sorted keys, no whitespace) of the record, EXCLUDING its `integrity` block,
    with a fixed domain-separation prefix. Format version 1.
  * Verification statuses: VERIFIED, TAMPERED, UNKNOWN_KEY, UNSEALED_LEGACY (no integrity block; not failed, not
    verified), UNSUPPORTED_VERSION, MALFORMED.

Privacy: sealing covers the record as stored. Records must already be redacted (digests, structure, counts); this
module never adds raw values, and it never writes key material anywhere except the keyring file.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import json
import os
import secrets
import stat
from pathlib import Path
from typing import Any, Dict, Optional

FORMAT = "vulnforge-keyring"
KEYRING_VERSION = 1
SEAL_FORMAT = "vulnforge-seal"
SEAL_VERSION = 1
SEAL_DOMAIN = b"vulnforge-seal-v1\0"
FINGERPRINT_DOMAIN = b"vulnforge-fingerprint-digest-v1\0"
DEFAULT_PATH = Path.home() / ".vulnforge" / "evidence_keyring.json"


class ConfigError(RuntimeError):
    """The keyring is missing a required property or is unsafe to use."""


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _kid(material: bytes) -> str:
    return "k1-" + hashlib.sha256(b"kid\0" + material).hexdigest()[:12]


def keyring_path(path: Optional[os.PathLike | str] = None) -> Path:
    if path is not None:
        return Path(path)
    env = os.environ.get("VULNFORGE_KEYRING")
    return Path(env) if env else DEFAULT_PATH


def _check_permissions(path: Path) -> None:
    if os.name != "posix":
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise ConfigError(f"keyring {path} is readable by group or others (mode {mode:o}); chmod 600 it")


def _write(path: Path, doc: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix" and path.parent.name == ".vulnforge":
        os.chmod(path.parent, 0o700)                       # the default location is private to the user
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def load(path: Optional[os.PathLike | str] = None, *, create: bool = True) -> Dict[str, Any]:
    """Return the keyring document, creating it with one key if absent and `create` is true."""
    p = keyring_path(path)
    if not p.exists():
        if not create:
            raise ConfigError(f"no keyring at {p}")
        material = secrets.token_bytes(32)
        kid = _kid(material)
        doc = {"format": FORMAT, "version": KEYRING_VERSION, "active": kid,
               "keys": [{"kid": kid, "created": _now(), "retired": None,
                         "material": base64.b64encode(material).decode("ascii")}]}
        _write(p, doc)
        return doc
    _check_permissions(p)
    doc = json.loads(p.read_text(encoding="utf-8"))
    if doc.get("format") != FORMAT or doc.get("version") != KEYRING_VERSION:
        raise ConfigError(f"unsupported keyring format at {p}")
    ids = [k["kid"] for k in doc["keys"]]
    if doc["active"] not in ids or len(set(ids)) != len(ids):
        raise ConfigError(f"keyring {p} is inconsistent (active key missing or duplicated)")
    return doc


def rotate(path: Optional[os.PathLike | str] = None) -> str:
    """Add a new active key. The previous active key is retired, not deleted. Returns the new key id."""
    p = keyring_path(path)
    doc = load(p)
    material = secrets.token_bytes(32)
    kid = _kid(material)
    for k in doc["keys"]:
        if k["kid"] == doc["active"]:
            k["retired"] = _now()
    doc["keys"].append({"kid": kid, "created": _now(), "retired": None,
                        "material": base64.b64encode(material).decode("ascii")})
    doc["active"] = kid
    _write(p, doc)
    return kid


def _material(doc: Dict[str, Any], kid: str) -> Optional[bytes]:
    for k in doc["keys"]:
        if k["kid"] == kid:
            return base64.b64decode(k["material"])
    return None


def active_key_id(doc: Dict[str, Any]) -> str:
    return doc["active"]


def digest_key(doc: Dict[str, Any], kid: Optional[str] = None) -> tuple:
    """(key bytes, key id) for keying fingerprint digests. The raw key is never returned to storage code."""
    kid = kid or doc["active"]
    material = _material(doc, kid)
    if material is None:
        raise ConfigError(f"key {kid} is not in the keyring")
    return hmac.new(material, FINGERPRINT_DOMAIN, hashlib.sha256).digest(), kid


def canonical(record: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in record.items() if k != "integrity"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def seal(record: Dict[str, Any], doc: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of `record` with an `integrity` block sealed under the active key."""
    kid = doc["active"]
    material = _material(doc, kid)
    mac = hmac.new(material, SEAL_DOMAIN + canonical(record), hashlib.sha256).hexdigest()
    out = dict(record)
    out["integrity"] = {"format": SEAL_FORMAT, "version": SEAL_VERSION, "alg": "HMAC-SHA256", "kid": kid, "mac": mac}
    return out


def verify(record: Dict[str, Any], doc: Dict[str, Any]) -> Dict[str, Any]:
    """Check a sealed record against the keyring. Works after a restart: it reads only the keyring file."""
    block = record.get("integrity")
    if block is None:
        return {"status": "UNSEALED_LEGACY", "kid": None,
                "note": "no integrity block; the record is not verified and is not treated as failed"}
    if not isinstance(block, dict) or block.get("format") != SEAL_FORMAT:
        return {"status": "MALFORMED", "kid": None, "note": "integrity block is not a VULNFORGE seal"}
    if block.get("version") != SEAL_VERSION or block.get("alg") != "HMAC-SHA256":
        return {"status": "UNSUPPORTED_VERSION", "kid": block.get("kid"), "note": "unknown seal version or algorithm"}
    material = _material(doc, block.get("kid", ""))
    if material is None:
        return {"status": "UNKNOWN_KEY", "kid": block.get("kid"),
                "note": "the sealing key is not in this keyring (lost or a different keyring)"}
    expected = hmac.new(material, SEAL_DOMAIN + canonical(record), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(block.get("mac", ""))):
        return {"status": "TAMPERED", "kid": block.get("kid"), "note": "MAC does not match the record"}
    return {"status": "VERIFIED", "kid": block.get("kid"), "note": "MAC matches under the recorded key"}
