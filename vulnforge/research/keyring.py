"""Evidence integrity: a persistent, versioned keyring for sealing scan records and keying fingerprint digests.

Location (the key file is never inside a scan database, report, or the workspace):
  * `VULNFORGE_KEYRING` environment variable, if set (absolute path).
  * Linux/macOS: `$XDG_CONFIG_HOME/vulnforge/evidence_keyring.json`, else `~/.config/vulnforge/evidence_keyring.json`.
  * Windows:     `%APPDATA%\\VULNFORGE\\evidence_keyring.json`.
  A directory this code creates gets mode 0700 and the file mode 0600 on POSIX, for the default location and for an override. A file readable by group or others is
  refused. On Windows the file mode cannot express this: the file is in the user profile, and the owner-only ACL is
  NOT verified by this code (reported as acl_check "NOT_VERIFIED_ON_WINDOWS").

Lifecycle (no step creates a key silently):
  * init:      `init()` creates the first key. It refuses to overwrite an existing keyring.
  * scan:      a scan requires an existing, readable, uncorrupted keyring. A missing or unusable keyring stops the scan
               BEFORE any request is sent. `--unsealed` is the only explicit way to scan without sealing; the records
               are then marked UNSEALED and the scan summary says so.
  * rotate:    `rotate()` adds a new active key and marks the previous key retired. Retired keys are never deleted, so
               records sealed before rotation still verify.
  * restart:   every verification re-reads the keyring file. Nothing is cached between runs.
  * loss:      a lost or replaced keyring makes sealed records UNKNOWN_KEY. They are never re-sealed or trusted.

Sealing: HMAC-SHA256 over the canonical JSON of the record without its `integrity` block, with a fixed domain prefix.
Verification statuses: VERIFIED, TAMPERED, UNKNOWN_KEY, UNSEALED_LEGACY (no block; reported, not failed),
UNSUPPORTED_VERSION, MALFORMED.

Digests: fingerprints are keyed with a key derived from the ACTIVE key (`use_keyring`). Each fingerprint records the key id
it was made with, and digests under different key ids are never compared.

Privacy: this module seals and keys records that are already redacted. Key material is written only to the keyring file,
and `contains_key_material()` lets tests check that it does not appear in reports, logs, or databases.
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
KEY_BYTES = 32


class ConfigError(RuntimeError):
    """The keyring is unusable. The message says what to do; nothing is generated silently."""


class KeyringMissing(ConfigError):
    pass


class KeyringCorrupt(ConfigError):
    pass


class KeyringAccessDenied(ConfigError):
    pass


class KeyringInsecure(ConfigError):
    pass


def _is_windows() -> bool:
    """Single switch for platform-specific behaviour (tests patch this, never os.name)."""
    return os.name == "nt"


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _kid(material: bytes) -> str:
    return "k1-" + hashlib.sha256(b"kid\0" + material).hexdigest()[:12]


def default_keyring_path(environ: Optional[Dict[str, str]] = None, platform: Optional[str] = None) -> Path:
    env = os.environ if environ is None else environ
    plat = os.name if platform is None else platform
    override = env.get("VULNFORGE_KEYRING")
    if override:
        return Path(override)
    if plat == "nt" or (platform is None and _is_windows()):
        base = env.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "VULNFORGE" / "evidence_keyring.json"
    base = env.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "vulnforge" / "evidence_keyring.json"


def keyring_path(path: Optional[os.PathLike | str] = None) -> Path:
    return Path(path) if path is not None else default_keyring_path()


def _check_permissions(path: Path) -> str:
    """Return the ACL check label. Raises KeyringInsecure on POSIX when group or others can read the file."""
    if _is_windows():
        return "NOT_VERIFIED_ON_WINDOWS"
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise KeyringInsecure(f"keyring {path} is readable by group or others (mode {mode:o}); run: chmod 600 {path}")
    return "POSIX_MODE_0600"


def _write_new(path: Path, doc: Dict[str, Any]) -> None:
    # mode applies to a directory created here (subject to the umask); an existing directory is left as it is
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(tmp, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def init(path: Optional[os.PathLike | str] = None) -> Dict[str, Any]:
    """Create the first key. Refuses to overwrite: an existing keyring is never replaced."""
    p = keyring_path(path)
    if p.exists():
        raise ConfigError(f"a keyring already exists at {p}; use `keyring rotate` to add a key, or restore the file")
    material = secrets.token_bytes(KEY_BYTES)
    kid = _kid(material)
    doc = {"format": FORMAT, "version": KEYRING_VERSION, "active": kid,
           "keys": [{"kid": kid, "created": _now(), "retired": None,
                     "material": base64.b64encode(material).decode("ascii")}]}
    _write_new(p, doc)
    return doc


def load(path: Optional[os.PathLike | str] = None) -> Dict[str, Any]:
    """Read the keyring. Never creates one. Every failure is a typed ConfigError with an operator instruction."""
    p = keyring_path(path)
    if not p.exists():
        raise KeyringMissing(f"no evidence keyring at {p}; create one with `python -m vulnforge keyring init`")
    try:
        acl = _check_permissions(p)
        raw = p.read_text(encoding="utf-8")
    except PermissionError as exc:
        raise KeyringAccessDenied(f"keyring {p} is not readable by this user ({exc.strerror})") from exc
    except OSError as exc:
        raise KeyringAccessDenied(f"keyring {p} could not be read ({exc.strerror})") from exc
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise KeyringCorrupt(f"keyring {p} is not valid JSON; restore it from backup, do not regenerate it") from exc
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or doc.get("version") != KEYRING_VERSION:
        raise KeyringCorrupt(f"keyring {p} has an unsupported format or version")
    keys = doc.get("keys")
    if not isinstance(keys, list) or not keys:
        raise KeyringCorrupt(f"keyring {p} holds no keys")
    ids = []
    for k in keys:
        try:
            material = base64.b64decode(k["material"], validate=True)
        except (KeyError, TypeError, ValueError) as exc:
            raise KeyringCorrupt(f"keyring {p} holds a malformed key entry") from exc
        if len(material) != KEY_BYTES or _kid(material) != k.get("kid"):
            raise KeyringCorrupt(f"keyring {p} holds a key whose id does not match its material")
        ids.append(k["kid"])
    if doc.get("active") not in ids or len(set(ids)) != len(ids):
        raise KeyringCorrupt(f"keyring {p} is inconsistent (active key missing or duplicated)")
    doc["_acl_check"] = acl
    return doc


def rotate(path: Optional[os.PathLike | str] = None) -> str:
    """Add a new active key. The previous active key is retired, never deleted. Returns the new key id."""
    p = keyring_path(path)
    doc = load(p)
    doc.pop("_acl_check", None)
    material = secrets.token_bytes(KEY_BYTES)
    kid = _kid(material)
    for k in doc["keys"]:
        if k["kid"] == doc["active"]:
            k["retired"] = _now()
    doc["keys"].append({"kid": kid, "created": _now(), "retired": None,
                        "material": base64.b64encode(material).decode("ascii")})
    doc["active"] = kid
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)
    return kid


def status(path: Optional[os.PathLike | str] = None) -> Dict[str, Any]:
    """Public view of the keyring: key ids and dates only. Never key material."""
    doc = load(path)
    return {"path": str(keyring_path(path)), "active": doc["active"], "acl_check": doc.get("_acl_check"),
            "keys": [{"kid": k["kid"], "created": k["created"], "retired": k["retired"]} for k in doc["keys"]]}


def _material(doc: Dict[str, Any], kid: str) -> Optional[bytes]:
    for k in doc["keys"]:
        if k["kid"] == kid:
            return base64.b64decode(k["material"])
    return None


def active_key_id(doc: Dict[str, Any]) -> str:
    return doc["active"]


def digest_key(doc: Dict[str, Any], kid: Optional[str] = None) -> tuple:
    """(key bytes, key id) for keying fingerprint digests. The raw key never leaves this module."""
    kid = kid or doc["active"]
    material = _material(doc, kid)
    if material is None:
        raise ConfigError(f"key {kid} is not in the keyring")
    return hmac.new(material, FINGERPRINT_DOMAIN, hashlib.sha256).digest(), kid


def canonical(record: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in record.items() if k != "integrity"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def seal(record: Dict[str, Any], doc: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of `record` with an `integrity` block sealed under the ACTIVE key."""
    kid = doc["active"]
    material = _material(doc, kid)
    mac = hmac.new(material, SEAL_DOMAIN + canonical(record), hashlib.sha256).hexdigest()
    out = dict(record)
    out["integrity"] = {"format": SEAL_FORMAT, "version": SEAL_VERSION, "alg": "HMAC-SHA256", "kid": kid, "mac": mac}
    return out


def verify(record: Dict[str, Any], doc: Dict[str, Any]) -> Dict[str, Any]:
    """Check one sealed record against the keyring. Reads only what the keyring document provides."""
    block = record.get("integrity")
    if block is None:
        return {"status": "UNSEALED_LEGACY", "kid": None,
                "note": "no integrity block; not verified, and not treated as failed"}
    if not isinstance(block, dict) or block.get("format") != SEAL_FORMAT:
        return {"status": "MALFORMED", "kid": None, "note": "integrity block is not a VULNFORGE seal"}
    if block.get("version") != SEAL_VERSION or block.get("alg") != "HMAC-SHA256":
        return {"status": "UNSUPPORTED_VERSION", "kid": block.get("kid"), "note": "unknown seal version or algorithm"}
    material = _material(doc, str(block.get("kid", "")))
    if material is None:
        return {"status": "UNKNOWN_KEY", "kid": block.get("kid"),
                "note": "the sealing key is not in this keyring (lost, or a different keyring)"}
    expected = hmac.new(material, SEAL_DOMAIN + canonical(record), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(block.get("mac", ""))):
        return {"status": "TAMPERED", "kid": block.get("kid"), "note": "MAC does not match the record"}
    return {"status": "VERIFIED", "kid": block.get("kid"), "note": "MAC matches under the recorded key"}


def contains_key_material(text: str, doc: Dict[str, Any]) -> bool:
    """True if any key's base64 material, or its derived digest key in hex, appears in `text`."""
    for k in doc["keys"]:
        material = k["material"]
        if material and material in text:
            return True
        raw = base64.b64decode(material)
        digest_hex = hmac.new(raw, FINGERPRINT_DOMAIN, hashlib.sha256).hexdigest()
        if digest_hex in text or raw.hex() in text:
            return True
    return False
