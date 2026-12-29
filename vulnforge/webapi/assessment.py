"""Assessment configuration for the Web/API engine: lab, unfamiliar-lab, and authorized environments.

A single JSON file describes one assessment. It is validated strictly (unknown keys are refused), and
it produces the only objects the engines may use: an AuthorizationContext (scope gate and audit),
a Profile with the assessment's budgets, and a Requester. Engines never build their own scope.

Environments
    lab                  developer-created local labs (regression). Private targets allowed.
    unfamiliar-lab       independently maintained, locally run vulnerable apps. Private targets allowed.
    authorized-staging   written authorization, explicit hosts, time window, approver. Private hosts only if set.
    authorized-production  as staging, plus the non-destructive `production-safe` profile only.

Secrets
    The file names environment variables that hold credentials (`auth.principals.<name>.env`). Values
    are read in memory at run time, placed only into request headers, and never written to the
    manifest, audit records, or evidence. Literal secret-looking keys are refused.

Approval boundary
    The file records the human approver and the authorization reference. This module checks that
    they are present and well-formed. It does not make the decision: the approval is the human's
    act, and the file is evidence of it. An agent identity can never be the approver.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from ..core.authorization import AuthorizationContext, parse_scope_time
from ..core.profiles import PROFILES, Profile

SCHEMA_VERSION = 1
ENVIRONMENTS = ("lab", "unfamiliar-lab", "authorized-staging", "authorized-production")
DEFAULT_AUTH_HEADER = "Authorization"

# Non-destructive profile for real systems. Read-only methods, no active payload classes, low rate.
PRODUCTION_SAFE = Profile(
    name="production-safe",
    description="Non-destructive assessment of an authorized real system: read-only methods, no active "
                "payloads, low rate and small budgets.",
    requests_per_second=2.0, max_concurrency=2, max_requests=2000,
    max_depth=3, max_pages=200, scan_timeout_s=3600,
    max_response_bytes=2_000_000, allows_active=False, allows_private_targets=False,
    active_check_classes=[],
)
# Ceilings enforced on authorized environments, whatever the file asks for.
PRODUCTION_CEILINGS = {"requests_per_second": 5.0, "max_concurrency": 4, "max_requests": 5000, "scan_timeout_s": 7200}

LAB_PROFILES = {"lab"}
AGENT_IDENTITIES = {"vulnforge", "director", "llm", "agent", "assistant", "system", "specialist", "verifier", "ai"}
SECRET_KEY = re.compile(r"(?i)(token|password|passwd|secret|cookie|api[_-]?key|credential)")

TOP_KEYS = {"schema_version", "name", "environment", "base_url", "authorization", "scope", "budget",
            "profile", "auth", "evidence_dir"}
AUTH_KEYS = {"reference", "approver", "approved_at", "not_before", "expires_at", "scope_document"}
SCOPE_KEYS = {"allowed_hosts", "allowed_ports", "allowed_prefixes", "excluded_hosts", "excluded_paths",
              "excluded_params", "allowed_methods", "allow_private"}
BUDGET_KEYS = {"max_requests", "requests_per_second", "max_concurrency", "scan_timeout_s"}


class AssessmentConfigError(ValueError):
    """The assessment file is invalid or does not meet the rules for its environment."""


@dataclass
class Assessment:
    name: str
    environment: str
    base_url: str
    profile: Profile
    authorization: AuthorizationContext
    evidence_dir: Path
    config_sha256: str
    manifest: Dict[str, Any]
    principal_env: Dict[str, str] = field(default_factory=dict)   # principal -> env var name (no values)
    header_name: str = DEFAULT_AUTH_HEADER

    @property
    def active_allowed(self) -> bool:
        return bool(self.profile.allows_active)

    def principal_headers(self) -> Dict[str, Dict[str, str]]:
        """Resolve credentials from the environment, in memory only. Missing variables are an error."""
        out: Dict[str, Dict[str, str]] = {}
        for principal, env_name in self.principal_env.items():
            value = os.environ.get(env_name, "")
            if not value:
                raise AssessmentConfigError(f"credential for principal '{principal}' is not set in environment variable {env_name}")
            out[principal] = {self.header_name: f"Bearer {value}"}
        return out

    def emergency_stop(self, reason: str = "operator emergency stop") -> None:
        """Stop every request this assessment would send. Takes effect before the next request."""
        self.authorization.stop(reason)

    def write_audit(self) -> Path:
        """Write the per-request scope decisions and stop events next to the evidence."""
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        path = self.evidence_dir / "assessment-audit.json"
        path.write_text(json.dumps({"decisions": self.authorization.audit_dump(),
                                    "stopped": self.authorization.stopped,
                                    "stop_reason": getattr(self.authorization, "stop_reason", None),
                                    "stats": dict(self.authorization.stats)}, indent=2, sort_keys=True),
                        encoding="utf-8")
        return path


def _reject_unknown(section: str, given: Dict[str, Any], allowed: set) -> None:
    unknown = sorted(set(given) - allowed)
    if unknown:
        raise AssessmentConfigError(f"{section}: unknown key(s) {', '.join(unknown)}")


def _ensure_no_literal_secrets(node: Any, path: str = "") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            here = f"{path}.{k}" if path else k
            if SECRET_KEY.search(str(k)) and not str(k).endswith("env") and k not in ("principals",):
                if isinstance(v, str) and v:
                    raise AssessmentConfigError(f"{here}: literal credential in the file; use an environment variable name instead")
            _ensure_no_literal_secrets(v, here)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _ensure_no_literal_secrets(v, f"{path}[{i}]")


def _str_list(section: str, value: Any, *, required: bool = False) -> List[str]:
    if value is None:
        if required:
            raise AssessmentConfigError(f"{section} is required")
        return []
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise AssessmentConfigError(f"{section} must be a list of strings")
    if required and not value:
        raise AssessmentConfigError(f"{section} must not be empty")
    return value


def _human_approver(value: str) -> None:
    v = value.strip().lower()
    if not v or len(v) < 3:
        raise AssessmentConfigError("authorization.approver must name a human approver")
    if v in AGENT_IDENTITIES or any(v.startswith(a + "-") or v.endswith("-" + a) for a in AGENT_IDENTITIES):
        raise AssessmentConfigError("authorization.approver is an agent identity; only a human may approve")


def load_assessment(path: Path | str, *, now: Optional[datetime] = None) -> Assessment:
    """Validate an assessment file and build its authorization, profile, and manifest."""
    p = Path(path)
    raw_bytes = p.read_bytes()
    try:
        cfg = json.loads(raw_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise AssessmentConfigError(f"assessment file is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(cfg, dict):
        raise AssessmentConfigError("assessment file must be a JSON object")
    _reject_unknown("assessment", cfg, TOP_KEYS)
    _ensure_no_literal_secrets(cfg)
    if cfg.get("schema_version") != SCHEMA_VERSION:
        raise AssessmentConfigError(f"schema_version must be {SCHEMA_VERSION}")
    name = str(cfg.get("name") or "").strip()
    if not name:
        raise AssessmentConfigError("name is required")
    env = cfg.get("environment")
    if env not in ENVIRONMENTS:
        raise AssessmentConfigError(f"environment must be one of {', '.join(ENVIRONMENTS)}")
    now_ts = (now or datetime.now(timezone.utc)).timestamp()

    # ---- target
    base_url = str(cfg.get("base_url") or "")
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise AssessmentConfigError("base_url must be an absolute http(s) URL with a host")
    if parsed.username or parsed.password:
        raise AssessmentConfigError("base_url must not embed credentials")

    # ---- authorization
    auth = cfg.get("authorization") or {}
    if not isinstance(auth, dict):
        raise AssessmentConfigError("authorization must be an object")
    _reject_unknown("authorization", auth, AUTH_KEYS)
    authorized = env in ("authorized-staging", "authorized-production")
    if authorized:
        ref = str(auth.get("reference") or "").strip()
        if not ref:
            raise AssessmentConfigError("authorization.reference is required for authorized environments")
        _human_approver(str(auth.get("approver") or ""))
        if not auth.get("approved_at"):
            raise AssessmentConfigError("authorization.approved_at is required for authorized environments")
        doc = str(auth.get("scope_document") or "").strip()
        if not doc:
            raise AssessmentConfigError("authorization.scope_document is required (path to the written authorization)")
        doc_path = (p.parent / doc) if not Path(doc).is_absolute() else Path(doc)
        if not doc_path.is_file():
            raise AssessmentConfigError(f"authorization.scope_document not found: {doc}")
        approved_ts = parse_scope_time(auth.get("approved_at"), "authorization.approved_at")
        if approved_ts is None or approved_ts > now_ts:
            raise AssessmentConfigError("authorization.approved_at must be in the past")
        if not auth.get("expires_at"):
            raise AssessmentConfigError("authorization.expires_at is required for authorized environments")
    not_before = parse_scope_time(auth.get("not_before"), "authorization.not_before")
    expires_at = parse_scope_time(auth.get("expires_at"), "authorization.expires_at")
    if expires_at is not None and expires_at <= now_ts:
        raise AssessmentConfigError("authorization window has expired")

    # ---- scope
    scope = cfg.get("scope") or {}
    if not isinstance(scope, dict):
        raise AssessmentConfigError("scope must be an object")
    _reject_unknown("scope", scope, SCOPE_KEYS)
    allowed_hosts = _str_list("scope.allowed_hosts", scope.get("allowed_hosts"), required=True)
    if authorized and any(h.startswith("*") for h in allowed_hosts):
        raise AssessmentConfigError("authorized environments require explicit hosts, not wildcards")
    allowed_ports = scope.get("allowed_ports") or [parsed.port or (443 if parsed.scheme == "https" else 80)]
    host_bare = parsed.hostname.lower().rstrip(".")
    if not any(h.lower().lstrip("*.") == host_bare or (h.startswith("*.") and host_bare.endswith("." + h[2:].lower()))
               for h in allowed_hosts):
        raise AssessmentConfigError("base_url host is not in scope.allowed_hosts")
    allow_private = bool(scope.get("allow_private", False))
    if authorized and allow_private and env == "authorized-production":
        raise AssessmentConfigError("private targets are not permitted for authorized-production")
    methods = scope.get("allowed_methods", ["GET", "HEAD", "OPTIONS"])

    # ---- profile and budget
    profile_name = str(cfg.get("profile") or "")
    budget = cfg.get("budget") or {}
    if not isinstance(budget, dict):
        raise AssessmentConfigError("budget must be an object")
    _reject_unknown("budget", budget, BUDGET_KEYS)
    if env == "authorized-production":
        if profile_name != PRODUCTION_SAFE.name:
            raise AssessmentConfigError("authorized-production requires profile 'production-safe'")
        base = PRODUCTION_SAFE
    elif profile_name == PRODUCTION_SAFE.name:
        base = PRODUCTION_SAFE
    else:
        if env == "authorized-staging":
            raise AssessmentConfigError("authorized-staging requires profile 'production-safe' (active profiles are lab-only)")
        if profile_name not in LAB_PROFILES:
            raise AssessmentConfigError("lab and unfamiliar-lab environments require profile 'lab'")
        base = PROFILES["lab"]
    if env == "unfamiliar-lab" and parsed.hostname.lower() not in ("127.0.0.1", "localhost", "::1"):
        raise AssessmentConfigError("unfamiliar-lab targets must be loopback")
    if env == "lab" and parsed.hostname.lower() not in ("127.0.0.1", "localhost", "::1"):
        raise AssessmentConfigError("lab targets must be loopback")

    overrides: Dict[str, Any] = {}
    fields = {"requests_per_second": float, "max_concurrency": int, "max_requests": int, "scan_timeout_s": int}
    for key, typ in fields.items():
        if key in budget:
            try:
                value = typ(budget[key])
            except (TypeError, ValueError) as exc:
                raise AssessmentConfigError(f"budget.{key} must be a number") from exc
            if value <= 0:
                raise AssessmentConfigError(f"budget.{key} must be positive")
            if authorized and key in PRODUCTION_CEILINGS and value > PRODUCTION_CEILINGS[key]:
                raise AssessmentConfigError(f"budget.{key} exceeds the authorized-environment ceiling {PRODUCTION_CEILINGS[key]}")
            overrides[key] = value
    profile = dataclasses.replace(base, **overrides)

    # ---- authentication: environment variable names only
    auth_cfg = cfg.get("auth") or {}
    if not isinstance(auth_cfg, dict):
        raise AssessmentConfigError("auth must be an object")
    _reject_unknown("auth", auth_cfg, {"principals"})
    principal_env: Dict[str, str] = {}
    for pname, spec in (auth_cfg.get("principals") or {}).items():
        if not isinstance(spec, dict) or set(spec) - {"env"} or not isinstance(spec.get("env"), str):
            raise AssessmentConfigError(f"auth.principals.{pname} must be {{\"env\": \"VARIABLE_NAME\"}}")
        if not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,127}", spec["env"]):
            raise AssessmentConfigError(f"auth.principals.{pname}.env must be an uppercase environment variable name")
        principal_env[str(pname)] = spec["env"]

    # ---- evidence isolation
    ev = str(cfg.get("evidence_dir") or "").strip()
    if not ev:
        raise AssessmentConfigError("evidence_dir is required")
    evidence_dir = Path(ev) if Path(ev).is_absolute() else (p.parent / ev)
    if evidence_dir.exists() and any(evidence_dir.iterdir()):
        raise AssessmentConfigError(f"evidence_dir already contains files; use a new directory ({evidence_dir})")

    authz_kwargs = dict(
        allowed_hosts=allowed_hosts,
        allowed_ports=[int(x) for x in allowed_ports],
        excluded_hosts=_str_list("scope.excluded_hosts", scope.get("excluded_hosts")),
        excluded_paths=_str_list("scope.excluded_paths", scope.get("excluded_paths")),
        excluded_params=_str_list("scope.excluded_params", scope.get("excluded_params")),
        # The lab profile name is what the existing gate recognises for loopback-only lab runs.
        profile_name="lab" if env in ("lab", "unfamiliar-lab") else profile.name,
        allow_private=True if env in ("lab", "unfamiliar-lab") else allow_private,
        confirmed=True,
        allowed_methods=list(methods),
        not_before=not_before,
        expires_at=expires_at,
    )
    authz = AuthorizationContext(**authz_kwargs)

    digest = hashlib.sha256(raw_bytes).hexdigest()
    manifest = {
        "schema_version": SCHEMA_VERSION, "name": name, "environment": env, "base_url": base_url,
        "config_sha256": digest,
        "authorization": {k: auth.get(k) for k in sorted(AUTH_KEYS) if k in auth} if authorized else {},
        "scope": {"allowed_hosts": allowed_hosts, "allowed_ports": [int(x) for x in allowed_ports],
                  "excluded_hosts": authz_kwargs["excluded_hosts"], "excluded_paths": authz_kwargs["excluded_paths"],
                  "excluded_params": authz_kwargs["excluded_params"], "allowed_methods": list(methods),
                  "allow_private": authz_kwargs["allow_private"]},
        "profile": {k: getattr(profile, k) for k in ("name", "requests_per_second", "max_concurrency",
                                                       "max_requests", "scan_timeout_s", "allows_active")},
        "principals": sorted(principal_env),   # names only; the environment variables are not recorded either
    }
    return Assessment(name=name, environment=env, base_url=base_url, profile=profile, authorization=authz,
                      evidence_dir=evidence_dir, config_sha256=digest, manifest=manifest,
                      principal_env=principal_env)


def prepare_evidence_dir(assessment: Assessment) -> Path:
    """Create the isolated evidence directory and write the manifest. Refuses a non-empty directory."""
    d = assessment.evidence_dir
    if d.exists() and any(d.iterdir()):
        raise AssessmentConfigError(f"evidence_dir already contains files ({d})")
    d.mkdir(parents=True, exist_ok=True)
    (d / "assessment-manifest.json").write_text(json.dumps(assessment.manifest, indent=2, sort_keys=True), encoding="utf-8")
    return d
