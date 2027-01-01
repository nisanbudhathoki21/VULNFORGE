"""
Attack Chain Reasoner - Multi-stage attack path discovery with MCTS + LLM.

This is the brain that connects individual vulnerabilities into devastating attack chains.
Uses Monte Carlo Tree Search (MCTS) guided by LLM reasoning to find optimal attack paths.
"""
from __future__ import annotations

import asyncio
import json
import math
import random
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Callable

from .llm_client import LLMClientBase, LLMMessage, LLMConfig, create_llm_client
from .semantic_analyzer import SemanticFinding, CodeLocation


class AssetType(str, Enum):
    """Types of assets in the attack surface."""
    WEB_APPLICATION = "web_application"
    API_ENDPOINT = "api_endpoint"
    DATABASE = "database"
    FILE_SYSTEM = "file_system"
    CLOUD_SERVICE = "cloud_service"
    IDENTITY_PROVIDER = "identity_provider"
    MESSAGE_QUEUE = "message_queue"
    CACHE = "cache"
    SECRETS_STORE = "secrets_store"
    CONTAINER = "container"
    SERVERLESS_FUNCTION = "serverless_function"
    KUBERNETES_CLUSTER = "kubernetes_cluster"
    CI_CD_PIPELINE = "ci_cd_pipeline"
    SOURCE_REPOSITORY = "source_repository"
    EMAIL_SYSTEM = "email_system"
    DNS = "dns"
    NETWORK_DEVICE = "network_device"
    USER_ACCOUNT = "user_account"
    SERVICE_ACCOUNT = "service_account"
    API_KEY = "api_key"
    OAUTH_TOKEN = "oauth_token"
    JWT_TOKEN = "jwt_token"
    SESSION_COOKIE = "session_cookie"
    SSH_KEY = "ssh_key"
    TLS_CERTIFICATE = "tls_certificate"


class PrivilegeLevel(str, Enum):
    """Privilege levels in the attack chain."""
    NONE = "none"                    # No access
    PUBLIC = "public"                # Public/unauthenticated access
    LOW_USER = "low_user"           # Standard user
    ELEVATED_USER = "elevated_user" # Power user, admin panel access
    APPLICATION_ADMIN = "app_admin"  # Application administrator
    SYSTEM_ADMIN = "sys_admin"       # System/OS administrator
    DOMAIN_ADMIN = "domain_admin"    # Domain/Active Directory admin
    CLOUD_ADMIN = "cloud_admin"      # Cloud account admin (root)
    ROOT = "root"                    # Full system compromise


class AttackObjective(str, Enum):
    """Attack objectives."""
    DATA_EXFILTRATION = "data_exfiltration"
    RCE = "remote_code_execution"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"
    PERSISTENCE = "persistence"
    DEFENSE_EVASION = "defense_evasion"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    COLLECTION = "collection"
    COMMAND_AND_CONTROL = "c2"
    IMPACT = "impact"  # Ransomware, data destruction, etc.
    FINANCIAL_THEFT = "financial_theft"
    ACCOUNT_TAKEOVER = "account_takeover"
    BUSINESS_LOGIC_ABUSE = "business_logic_abuse"


@dataclass
class AttackAsset:
    """An asset in the attack surface graph."""
    id: str
    name: str
    type: AssetType
    location: str  # URL, IP, hostname, etc.
    privilege_required: PrivilegeLevel = PrivilegeLevel.NONE
    privilege_granted: PrivilegeLevel = PrivilegeLevel.NONE
    technologies: List[str] = field(default_factory=list)
    vulnerabilities: List[str] = field(default_factory=list)  # Finding IDs
    connections: List[str] = field(default_factory=list)  # Connected asset IDs
    metadata: Dict[str, Any] = field(default_factory=dict)
    compromised: bool = False
    compromise_method: Optional[str] = None


@dataclass
class AttackStep:
    """A single step in an attack chain."""
    id: str
    name: str
    description: str
    from_asset: str  # Asset ID
    to_asset: str    # Asset ID
    vulnerability_used: Optional[str] = None  # Finding ID
    technique: str = ""  # MITRE ATT&CK technique
    privilege_required: PrivilegeLevel = PrivilegeLevel.NONE
    privilege_gained: PrivilegeLevel = PrivilegeLevel.NONE
    success_probability: float = 0.5
    complexity: str = "medium"  # low, medium, high, expert
    stealth: str = "medium"     # low, medium, high
    time_estimate: str = "minutes"  # seconds, minutes, hours, days
    prerequisites: List[str] = field(default_factory=list)  # Other step IDs
    evidence: Dict[str, Any] = field(default_factory=dict)
    mitre_technique_id: Optional[str] = None  # e.g., T1190

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "from_asset": self.from_asset,
            "to_asset": self.to_asset,
            "vulnerability_used": self.vulnerability_used,
            "technique": self.technique,
            "privilege_required": self.privilege_required.value,
            "privilege_gained": self.privilege_gained.value,
            "success_probability": self.success_probability,
            "complexity": self.complexity,
            "stealth": self.stealth,
            "time_estimate": self.time_estimate,
            "prerequisites": self.prerequisites,
            "evidence": self.evidence,
            "mitre_technique_id": self.mitre_technique_id,
        }


@dataclass
class AttackChain:
    """A complete attack chain from initial access to objective."""
    id: str
    name: str
    description: str
    objective: AttackObjective
    steps: List[AttackStep] = field(default_factory=list)
    assets_involved: List[str] = field(default_factory=list)
    initial_access: Optional[str] = None  # Asset ID
    final_privilege: PrivilegeLevel = PrivilegeLevel.NONE
    total_probability: float = 0.0
    total_time_estimate: str = "unknown"
    overall_complexity: str = "medium"
    stealth_rating: str = "medium"
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)

    def add_step(self, step: AttackStep):
        self.steps.append(step)
        self.assets_involved.extend([step.from_asset, step.to_asset])
        self.assets_involved = list(set(self.assets_involved))
        self._recalculate_metrics()

    def _recalculate_metrics(self):
        if not self.steps:
            return

        # Total probability (assuming independence - conservative)
        self.total_probability = 1.0
        for step in self.steps:
            self.total_probability *= step.success_probability

        # Final privilege
        self.final_privilege = max(
            (step.privilege_gained for step in self.steps),
            key=lambda p: list(PrivilegeLevel).index(p)
        )

        # Time estimate
        time_order = {"seconds": 0, "minutes": 1, "hours": 2, "days": 3}
        max_time = max(
            (time_order.get(step.time_estimate, 1) for step in self.steps),
            default=1
        )
        self.total_time_estimate = list(time_order.keys())[max_time]

        # Complexity
        complexity_order = {"low": 0, "medium": 1, "high": 2, "expert": 3}
        max_complexity = max(
            (complexity_order.get(step.complexity, 1) for step in self.steps),
            default=1
        )
        self.overall_complexity = list(complexity_order.keys())[max_complexity]

        # Stealth
        stealth_order = {"low": 0, "medium": 1, "high": 2}
        min_stealth = min(
            (stealth_order.get(step.stealth, 1) for step in self.steps),
            default=1
        )
        self.stealth_rating = list(stealth_order.keys())[min_stealth]

        # MITRE
        self.mitre_tactics = list(set(
            self._technique_to_tactic(step.mitre_technique_id)
            for step in self.steps if step.mitre_technique_id
        ))
        self.mitre_techniques = list(set(
            step.mitre_technique_id for step in self.steps if step.mitre_technique_id
        ))

    def _technique_to_tactic(self, technique_id: str) -> str:
        """Map MITRE technique to tactic."""
        # Simplified mapping
        tactic_map = {
            "T1190": "Initial Access",
            "T1133": "Initial Access",
            "T1078": "Credential Access",
            "T1003": "Credential Access",
            "T1555": "Credential Access",
            "T1068": "Privilege Escalation",
            "T1069": "Privilege Escalation",
            "T1080": "Privilege Escalation",
            "T1021": "Lateral Movement",
            "T1550": "Lateral Movement",
            "T1080": "Lateral Movement",
            "T1505": "Persistence",
            "T1543": "Persistence",
            "T1556": "Persistence",
            "T1005": "Collection",
            "T1020": "Collection",
            "T1041": "Exfiltration",
            "T1048": "Exfiltration",
            "T1489": "Impact",
            "T1485": "Impact",
        }
        return tactic_map.get(technique_id, "Unknown")

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "objective": self.objective.value,
            "steps": [s.to_dict() for s in self.steps],
            "assets_involved": self.assets_involved,
            "initial_access": self.initial_access,
            "final_privilege": self.final_privilege.value,
            "total_probability": self.total_probability,
            "total_time_estimate": self.total_time_estimate,
            "overall_complexity": self.overall_complexity,
            "stealth_rating": self.stealth_rating,
            "mitre_tactics": self.mitre_tactics,
            "mitre_techniques": self.mitre_techniques,
            "evidence": self.evidence,
        }


# MITRE ATT&CK Technique Database
MITRE_TECHNIQUES = {
    # Initial Access
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access", "prereqs": []},
    "T1133": {"name": "External Remote Services", "tactic": "Initial Access", "prereqs": []},
    "T1136": {"name": "Create Account", "tactic": "Initial Access", "prereqs": ["Valid Account"]},
    "T1078": {"name": "Valid Accounts", "tactic": "Credential Access", "prereqs": []},

    # Execution
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution", "prereqs": []},
    "T1059.004": {"name": "Unix Shell", "tactic": "Execution", "prereqs": ["T1059"]},
    "T1059.001": {"name": "PowerShell", "tactic": "Execution", "prereqs": ["T1059"]},
    "T1059.007": {"name": "JavaScript", "tactic": "Execution", "prereqs": ["T1059"]},
    "T1203": {"name": "Exploitation for Client Execution", "tactic": "Execution", "prereqs": []},

    # Persistence
    "T1505": {"name": "Server Software Component", "tactic": "Persistence", "prereqs": []},
    "T1505.003": {"name": "Web Shell", "tactic": "Persistence", "prereqs": ["T1505"]},
    "T1543": {"name": "Create or Modify System Process", "tactic": "Persistence", "prereqs": []},
    "T1556": {"name": "Modify Authentication Process", "tactic": "Persistence", "prereqs": []},

    # Privilege Escalation
    "T1068": {"name": "Exploitation for Privilege Escalation", "tactic": "Privilege Escalation", "prereqs": []},
    "T1069": {"name": "Permission Groups Discovery", "tactic": "Privilege Escalation", "prereqs": []},
    "T1080": {"name": "Taint Shared Content", "tactic": "Privilege Escalation", "prereqs": []},

    # Defense Evasion
    "T1027": {"name": "Obfuscated Files or Information", "tactic": "Defense Evasion", "prereqs": []},
    "T1036": {"name": "Masquerading", "tactic": "Defense Evasion", "prereqs": []},
    "T1070": {"name": "Indicator Removal", "tactic": "Defense Evasion", "prereqs": []},
    "T1562": {"name": "Impair Defenses", "tactic": "Defense Evasion", "prereqs": []},

    # Credential Access
    "T1003": {"name": "OS Credential Dumping", "tactic": "Credential Access", "prereqs": ["Admin"]},
    "T1555": {"name": "Credentials from Password Stores", "tactic": "Credential Access", "prereqs": []},
    "T1555.003": {"name": "Credentials from Web Browsers", "tactic": "Credential Access", "prereqs": []},
    "T1528": {"name": "Steal Application Access Token", "tactic": "Credential Access", "prereqs": []},

    # Discovery
    "T1082": {"name": "System Information Discovery", "tactic": "Discovery", "prereqs": []},
    "T1083": {"name": "File and Directory Discovery", "tactic": "Discovery", "prereqs": []},
    "T1087": {"name": "Account Discovery", "tactic": "Discovery", "prereqs": []},
    "T1069": {"name": "Permission Groups Discovery", "tactic": "Discovery", "prereqs": []},
    "T1018": {"name": "Remote System Discovery", "tactic": "Discovery", "prereqs": []},
    "T1057": {"name": "Process Discovery", "tactic": "Discovery", "prereqs": []},

    # Lateral Movement
    "T1021": {"name": "Remote Services", "tactic": "Lateral Movement", "prereqs": ["Valid Account"]},
    "T1021.004": {"name": "Pass the Hash", "tactic": "Lateral Movement", "prereqs": ["T1021", "T1003"]},
    "T1550": {"name": "Use Alternate Authentication Material", "tactic": "Lateral Movement", "prereqs": []},
    "T1550.002": {"name": "Pass the Ticket", "tactic": "Lateral Movement", "prereqs": ["T1550"]},

    # Collection
    "T1005": {"name": "Data from Local System", "tactic": "Collection", "prereqs": []},
    "T1020": {"name": "Data Staged", "tactic": "Collection", "prereqs": []},
    "T1039": {"name": "Data from Network Shared Drive", "tactic": "Collection", "prereqs": []},
    "T1530": {"name": "Data from Cloud Storage", "tactic": "Collection", "prereqs": ["Cloud Access"]},

    # Command and Control
    "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control", "prereqs": []},
    "T1071.001": {"name": "Web Protocols", "tactic": "Command and Control", "prereqs": ["T1071"]},
    "T1090": {"name": "Proxy", "tactic": "Command and Control", "prereqs": []},
    "T1090.001": {"name": "Internal Proxy", "tactic": "Command and Control", "prereqs": ["T1090"]},

    # Exfiltration
    "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration", "prereqs": ["C2"]},
    "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration", "prereqs": []},
    "T1048.003": {"name": "Exfiltration Over Unencrypted Non-C2 Protocol", "tactic": "Exfiltration", "prereqs": []},

    # Impact
    "T1489": {"name": "Service Stop", "tactic": "Impact", "prereqs": ["Admin"]},
    "T1485": {"name": "Data Destruction", "tactic": "Impact", "prereqs": ["Admin"]},
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "Impact", "prereqs": ["Admin"]},
}


class MCTSNode:
    """Node in the Monte Carlo Tree Search."""

    def __init__(
        self,
        state: "AttackState",
        parent: Optional["MCTSNode"] = None,
        action: Optional[AttackStep] = None,
    ):
        self.state = state
        self.parent = parent
        self.action = action  # The step that led to this state
        self.children: List[MCTSNode] = []
        self.visits = 0
        self.value = 0.0  # Cumulative reward
        self.untried_actions: List[AttackStep] = []
        self.depth = parent.depth + 1 if parent else 0

    def ucb1(self, exploration_constant: float = 1.414) -> float:
        """Upper Confidence Bound for Trees."""
        if self.visits == 0:
            return float('inf')
        exploitation = self.value / self.visits
        exploration = exploration_constant * math.sqrt(
            math.log(self.parent.visits) / self.visits
        )
        return exploitation + exploration

    def is_fully_expanded(self) -> bool:
        return len(self.untried_actions) == 0

    def is_terminal(self) -> bool:
        return self.state.is_goal_state()


class AttackState:
    """State in the attack chain search space."""

    def __init__(
        self,
        assets: Dict[str, AttackAsset],
        compromised_assets: Set[str],
        current_privilege: PrivilegeLevel,
        completed_steps: List[AttackStep],
        objective: AttackObjective,
    ):
        self.assets = assets
        self.compromised_assets = compromised_assets
        self.current_privilege = current_privilege
        self.completed_steps = completed_steps
        self.objective = objective
        self._available_actions: Optional[List[AttackStep]] = None

    def get_available_actions(self, attack_graph: "AttackGraph") -> List[AttackStep]:
        """Get all valid next steps from this state."""
        if self._available_actions is not None:
            return self._available_actions

        actions = []

        # For each compromised asset, find possible next steps
        for asset_id in self.compromised_assets:
            asset = self.assets[asset_id]

            # Check connections from this asset
            for conn_id in asset.connections:
                if conn_id in self.compromised_assets:
                    continue

                target = self.assets[conn_id]

                # Check if we have required privilege
                if self._has_privilege(asset, target):
                    # Find vulnerabilities that enable this connection
                    vulns = attack_graph.get_vulnerabilities_between(asset_id, conn_id)
                    for vuln_id in vulns:
                        step = self._create_step(asset, target, vuln_id, attack_graph)
                        if step:
                            actions.append(step)

        # Also consider new initial access vectors
        if not self.compromised_assets:
            for asset_id, asset in self.assets.items():
                if asset.privilege_required == PrivilegeLevel.PUBLIC:
                    vulns = asset.vulnerabilities
                    for vuln_id in vulns:
                        step = self._create_initial_step(asset, vuln_id, attack_graph)
                        if step:
                            actions.append(step)

        self._available_actions = actions
        return actions

    def _has_privilege(self, source: AttackAsset, target: AttackAsset) -> bool:
        """Check if source has privilege to access target."""
        # Simplified: check if current privilege meets target requirement
        priv_order = {p: i for i, p in enumerate(PrivilegeLevel)}
        return priv_order[self.current_privilege] >= priv_order[target.privilege_required]

    def _create_step(
        self,
        source: AttackAsset,
        target: AttackAsset,
        vuln_id: str,
        attack_graph: "AttackGraph",
    ) -> Optional[AttackStep]:
        """Create an attack step from source to target using vulnerability."""
        vuln = attack_graph.findings.get(vuln_id)
        if not vuln:
            return None

        # Determine technique and privilege gain
        technique, priv_gained = self._infer_technique_and_privilege(vuln, target)

        return AttackStep(
            id=f"step_{uuid.uuid4().hex[:8]}",
            name=f"Exploit {vuln.category} on {target.name}",
            description=f"Exploit {vuln.category} vulnerability ({vuln_id}) to compromise {target.name}",
            from_asset=source.id,
            to_asset=target.id,
            vulnerability_used=vuln_id,
            technique=technique,
            privilege_required=source.privilege_granted,
            privilege_gained=priv_gained,
            success_probability=self._estimate_success_probability(vuln),
            complexity=self._estimate_complexity(vuln),
            stealth=self._estimate_stealth(vuln),
            time_estimate=self._estimate_time(vuln),
            mitre_technique_id=self._map_to_mitre(vuln),
            evidence={"vulnerability": vuln.to_dict()},
        )

    def _create_initial_step(
        self,
        target: AttackAsset,
        vuln_id: str,
        attack_graph: "AttackGraph",
    ) -> Optional[AttackStep]:
        """Create initial access step."""
        vuln = attack_graph.findings.get(vuln_id)
        if not vuln:
            return None

        technique, priv_gained = self._infer_technique_and_privilege(vuln, target)

        return AttackStep(
            id=f"step_{uuid.uuid4().hex[:8]}",
            name=f"Initial Access via {vuln.category} on {target.name}",
            description=f"Exploit {vuln.category} vulnerability ({vuln_id}) for initial access to {target.name}",
            from_asset="external",
            to_asset=target.id,
            vulnerability_used=vuln_id,
            technique=technique,
            privilege_required=PrivilegeLevel.NONE,
            privilege_gained=priv_gained,
            success_probability=self._estimate_success_probability(vuln),
            complexity=self._estimate_complexity(vuln),
            stealth=self._estimate_stealth(vuln),
            time_estimate=self._estimate_time(vuln),
            mitre_technique_id=self._map_to_mitre(vuln),
            evidence={"vulnerability": vuln.to_dict()},
        )

    def _infer_technique_and_privilege(
        self, vuln: SemanticFinding, target: AttackAsset
    ) -> Tuple[str, PrivilegeLevel]:
        """Infer MITRE technique and privilege gained from vulnerability."""
        category_to_technique = {
            "sqli": ("T1190", PrivilegeLevel.APPLICATION_ADMIN),
            "rce": ("T1190", PrivilegeLevel.SYSTEM_ADMIN),
            "xss": ("T1059.007", PrivilegeLevel.LOW_USER),
            "auth_bypass": ("T1078", PrivilegeLevel.ELEVATED_USER),
            "ssti": ("T1190", PrivilegeLevel.SYSTEM_ADMIN),
            "deserialization": ("T1190", PrivilegeLevel.SYSTEM_ADMIN),
            "path_traversal": ("T1083", PrivilegeLevel.LOW_USER),
            "ssrf": ("T1190", PrivilegeLevel.LOW_USER),
            "xxe": ("T1190", PrivilegeLevel.LOW_USER),
            "command_injection": ("T1059", PrivilegeLevel.SYSTEM_ADMIN),
            "oauth_flaw": ("T1078", PrivilegeLevel.ELEVATED_USER),
            "mfa_bypass": ("T1078", PrivilegeLevel.ELEVATED_USER),
            "token_rotation": ("T1528", PrivilegeLevel.ELEVATED_USER),
            "password_reset": ("T1078", PrivilegeLevel.ELEVATED_USER),
        }

        technique_id, base_priv = category_to_technique.get(vuln.category, ("T1190", PrivilegeLevel.LOW_USER))

        # Upgrade privilege based on target
        if target.type in [AssetType.DATABASE, AssetType.SECRETS_STORE, AssetType.IDENTITY_PROVIDER]:
            return technique_id, PrivilegeLevel.APPLICATION_ADMIN
        elif target.type in [AssetType.CLOUD_SERVICE, AssetType.KUBERNETES_CLUSTER]:
            return technique_id, PrivilegeLevel.CLOUD_ADMIN
        elif target.type in [AssetType.CONTAINER, AssetType.SERVERLESS_FUNCTION]:
            return technique_id, PrivilegeLevel.SYSTEM_ADMIN

        return technique_id, base_priv

    def _estimate_success_probability(self, vuln: SemanticFinding) -> float:
        """Estimate probability of successful exploitation."""
        base = vuln.confidence
        severity_mod = {
            "CRITICAL": 1.0,
            "HIGH": 0.9,
            "MEDIUM": 0.7,
            "LOW": 0.5,
        }.get(vuln.severity, 0.5)
        return min(1.0, base * severity_mod)

    def _estimate_complexity(self, vuln: SemanticFinding) -> str:
        complexity_map = {
            "CRITICAL": "low",
            "HIGH": "medium",
            "MEDIUM": "high",
            "LOW": "expert",
        }
        return complexity_map.get(vuln.severity, "medium")

    def _estimate_stealth(self, vuln: SemanticFinding) -> str:
        stealth_map = {
            "xss": "low",
            "sqli": "medium",
            "rce": "low",
            "ssti": "low",
            "ssrf": "high",
            "xxe": "medium",
            "path_traversal": "high",
            "auth_bypass": "medium",
        }
        return stealth_map.get(vuln.category, "medium")

    def _estimate_time(self, vuln: SemanticFinding) -> str:
        time_map = {
            "xss": "minutes",
            "sqli": "minutes",
            "rce": "minutes",
            "ssti": "minutes",
            "ssrf": "seconds",
            "xxe": "minutes",
            "path_traversal": "seconds",
            "auth_bypass": "seconds",
            "deserialization": "minutes",
        }
        return time_map.get(vuln.category, "minutes")

    def _map_to_mitre(self, vuln: SemanticFinding) -> Optional[str]:
        category_to_mitre = {
            "sqli": "T1190",
            "rce": "T1190",
            "xss": "T1059.007",
            "auth_bypass": "T1078",
            "ssti": "T1190",
            "deserialization": "T1190",
            "path_traversal": "T1083",
            "ssrf": "T1190",
            "xxe": "T1190",
            "command_injection": "T1059",
            "oauth_flaw": "T1078",
            "mfa_bypass": "T1078",
            "token_rotation": "T1528",
            "password_reset": "T1078",
        }
        return category_to_mitre.get(vuln.category)

    def apply_action(self, action: AttackStep, attack_graph: "AttackGraph") -> "AttackState":
        """Apply an action to create new state."""
        new_compromised = self.compromised_assets | {action.to_asset}
        new_steps = self.completed_steps + [action]

        # Update privilege
        new_privilege = max(
            [self.current_privilege, action.privilege_gained],
            key=lambda p: list(PrivilegeLevel).index(p)
        )

        # Mark asset as compromised
        new_assets = self.assets.copy()
        target_asset = new_assets[action.to_asset]
        target_asset.compromised = True
        target_asset.compromise_method = action.vulnerability_used

        return AttackState(
            assets=new_assets,
            compromised_assets=new_compromised,
            current_privilege=new_privilege,
            completed_steps=new_steps,
            objective=self.objective,
        )

    def is_goal_state(self) -> bool:
        """Check if objective is achieved."""
        if self.objective == AttackObjective.RCE:
            return self.current_privilege in [PrivilegeLevel.SYSTEM_ADMIN, PrivilegeLevel.ROOT]
        elif self.objective == AttackObjective.DATA_EXFILTRATION:
            # Check if we compromised data stores
            return any(
                self.assets[a].type in [AssetType.DATABASE, AssetType.SECRETS_STORE, AssetType.FILE_SYSTEM]
                for a in self.compromised_assets
            )
        elif self.objective == AttackObjective.PRIVILEGE_ESCALATION:
            return self.current_privilege in [
                PrivilegeLevel.APPLICATION_ADMIN,
                PrivilegeLevel.SYSTEM_ADMIN,
                PrivilegeLevel.DOMAIN_ADMIN,
                PrivilegeLevel.CLOUD_ADMIN,
                PrivilegeLevel.ROOT
            ]
        elif self.objective == AttackObjective.ACCOUNT_TAKEOVER:
            return any(
                self.assets[a].type == AssetType.USER_ACCOUNT
                for a in self.compromised_assets
            )
        return False

    def evaluate(self) -> float:
        """Evaluate state value (0-1)."""
        if self.is_goal_state():
            return 1.0

        # Heuristic evaluation
        score = 0.0

        # Privilege progress
        priv_score = list(PrivilegeLevel).index(self.current_privilege) / len(PrivilegeLevel)
        score += priv_score * 0.3

        # Asset diversity
        asset_types = set(self.assets[a].type for a in self.compromised_assets)
        score += len(asset_types) / len(AssetType) * 0.2

        # Objective-specific
        if self.objective == AttackObjective.DATA_EXFILTRATION:
            data_assets = [a for a in self.compromised_assets
                          if self.assets[a].type in [AssetType.DATABASE, AssetType.SECRETS_STORE, AssetType.FILE_SYSTEM]]
            if data_assets:
                score += 0.5

        return min(1.0, score)


class AttackGraph:
    """Graph representation of the attack surface."""

    def __init__(self):
        self.assets: Dict[str, AttackAsset] = {}
        self.findings: Dict[str, SemanticFinding] = {}
        self.connections: Dict[str, List[str]] = defaultdict(list)

    def add_asset(self, asset: AttackAsset):
        self.assets[asset.id] = asset

    def add_finding(self, finding: SemanticFinding):
        self.findings[finding.id] = finding

    def add_connection(self, from_id: str, to_id: str):
        self.connections[from_id].append(to_id)

    def get_vulnerabilities_between(self, from_id: str, to_id: str) -> List[str]:
        """Get vulnerabilities that enable connection from -> to."""
        # For now, return all vulns on target that match the connection type
        target = self.assets.get(to_id)
        if not target:
            return []
        return target.vulnerabilities

    def build_from_findings(
        self,
        findings: List[SemanticFinding],
        target_url: str,
        framework_info: Dict = None,
    ):
        """Build attack graph from semantic findings."""
        # Create assets from findings
        external = AttackAsset(
            id="external",
            name="External Attacker",
            type=AssetType.WEB_APPLICATION,
            location="internet",
            privilege_required=PrivilegeLevel.NONE,
            privilege_granted=PrivilegeLevel.NONE,
        )
        self.add_asset(external)

        web_app = AttackAsset(
            id="webapp",
            name="Web Application",
            type=AssetType.WEB_APPLICATION,
            location=target_url,
            privilege_required=PrivilegeLevel.PUBLIC,
            privilege_granted=PrivilegeLevel.LOW_USER,
        )
        self.add_asset(web_app)
        self.add_connection("external", "webapp")

        # Add findings to web app
        for finding in findings:
            self.findings[finding.id] = finding
            web_app.vulnerabilities.append(finding.id)

            # Create additional assets based on vulnerability type
            self._create_derived_assets(finding)

        # Add framework-specific assets
        if framework_info:
            self._add_framework_assets(framework_info)

        # Build connections
        self._build_connections()

    def _create_derived_assets(self, finding: SemanticFinding):
        """Create additional assets based on vulnerability."""
        category = finding.category

        if category in ["sqli", "nosqli"]:
            db_asset = AttackAsset(
                id=f"database_{finding.id[:8]}",
                name="Database",
                type=AssetType.DATABASE,
                location=finding.location.file_path,
                privilege_required=PrivilegeLevel.APPLICATION_ADMIN,
                privilege_granted=PrivilegeLevel.SYSTEM_ADMIN,
            )
            self.add_asset(db_asset)
            self.add_connection("webapp", db_asset.id)

        elif category in ["rce", "command_injection", "ssti", "deserialization"]:
            server_asset = AttackAsset(
                id=f"server_{finding.id[:8]}",
                name="Application Server",
                type=AssetType.WEB_APPLICATION,
                location=finding.location.file_path,
                privilege_required=PrivilegeLevel.PUBLIC,
                privilege_granted=PrivilegeLevel.SYSTEM_ADMIN,
            )
            self.add_asset(server_asset)
            self.add_connection("webapp", server_asset.id)

        elif category in ["ssrf"]:
            internal_services = AttackAsset(
                id=f"internal_{finding.id[:8]}",
                name="Internal Services",
                type=AssetType.WEB_APPLICATION,
                location="internal_network",
                privilege_required=PrivilegeLevel.LOW_USER,
                privilege_granted=PrivilegeLevel.SYSTEM_ADMIN,
            )
            self.add_asset(internal_services)
            self.add_connection("webapp", internal_services.id)

        elif category in ["auth_bypass", "oauth_flaw", "mfa_bypass", "password_reset"]:
            admin_panel = AttackAsset(
                id=f"admin_{finding.id[:8]}",
                name="Admin Panel",
                type=AssetType.WEB_APPLICATION,
                location=finding.location.file_path,
                privilege_required=PrivilegeLevel.ELEVATED_USER,
                privilege_granted=PrivilegeLevel.APPLICATION_ADMIN,
            )
            self.add_asset(admin_panel)
            self.add_connection("webapp", admin_panel.id)

        elif category in ["path_traversal", "xxe", "header_injection"]:
            fs_asset = AttackAsset(
                id=f"filesystem_{finding.id[:8]}",
                name="File System",
                type=AssetType.FILE_SYSTEM,
                location=finding.location.file_path,
                privilege_required=PrivilegeLevel.LOW_USER,
                privilege_granted=PrivilegeLevel.LOW_USER,
            )
            self.add_asset(fs_asset)
            self.add_connection("webapp", fs_asset.id)

    def _add_framework_assets(self, framework_info: Dict):
        """Add framework-specific assets."""
        frameworks = framework_info.get("frameworks", [])

        for fw in frameworks:
            if fw == "react" or fw == "nextjs":
                # Next.js specific assets
                server_actions = AttackAsset(
                    id="nextjs_server_actions",
                    name="Next.js Server Actions",
                    type=AssetType.WEB_APPLICATION,
                    location="server",
                    privilege_required=PrivilegeLevel.PUBLIC,
                    privilege_granted=PrivilegeLevel.APPLICATION_ADMIN,
                )
                self.add_asset(server_actions)
                self.add_connection("webapp", server_actions.id)

                middleware = AttackAsset(
                    id="nextjs_middleware",
                    name="Next.js Middleware",
                    type=AssetType.WEB_APPLICATION,
                    location="edge",
                    privilege_required=PrivilegeLevel.PUBLIC,
                    privilege_granted=PrivilegeLevel.APPLICATION_ADMIN,
                )
                self.add_asset(middleware)
                self.add_connection("webapp", middleware.id)

            elif fw == "graphql":
                graphql_endpoint = AttackAsset(
                    id="graphql_endpoint",
                    name="GraphQL Endpoint",
                    type=AssetType.API_ENDPOINT,
                    location="/graphql",
                    privilege_required=PrivilegeLevel.PUBLIC,
                    privilege_granted=PrivilegeLevel.LOW_USER,
                )
                self.add_asset(graphql_endpoint)
                self.add_connection("webapp", graphql_endpoint.id)

    def _build_connections(self):
        """Build implicit connections between assets."""
        # All assets connect to database if it exists
        db_assets = [a for a in self.assets.values() if a.type == AssetType.DATABASE]
        server_assets = [a for a in self.assets.values() if a.type == AssetType.WEB_APPLICATION]

        for server in server_assets:
            for db in db_assets:
                if db.id not in self.connections[server.id]:
                    self.connections[server.id].append(db.id)

        # Internal services connect to everything
        internal_assets = [a for a in self.assets.values() if a.type == AssetType.WEB_APPLICATION and "internal" in a.id]
        for internal in internal_assets:
            for asset in self.assets.values():
                if asset.id != internal.id and asset.id not in self.connections[internal.id]:
                    self.connections[internal.id].append(asset.id)


class AttackChainReasoner:
    """
    Main attack chain reasoning engine using MCTS + LLM.

    This is the core intelligence that discovers devastating attack chains
    by combining:
    1. Semantic vulnerability findings
    2. Attack surface graph
    3. MCTS exploration
    4. LLM-guided reasoning
    5. MITRE ATT&CK alignment
    """

    def __init__(
        self,
        llm_config: Optional[LLMConfig] = None,
        enable_llm_guidance: bool = True,
        mcts_iterations: int = 1000,
        exploration_constant: float = 1.414,
        max_depth: int = 10,
    ):
        self.enable_llm_guidance = enable_llm_guidance
        self.mcts_iterations = mcts_iterations
        self.exploration_constant = exploration_constant
        self.max_depth = max_depth
        self.llm_client: Optional[LLMClientBase] = None

        if enable_llm_guidance and llm_config:
            self.llm_client = create_llm_client(
                llm_config.provider,
                llm_config.model,
                base_url=llm_config.base_url,
                api_key=llm_config.api_key,
            )

    async def find_attack_chains(
        self,
        findings: List[SemanticFinding],
        target_url: str,
        framework_info: Dict = None,
        objectives: List[AttackObjective] = None,
        max_chains: int = 10,
    ) -> List[AttackChain]:
        """
        Find optimal attack chains for given objectives.
        """
        if objectives is None:
            objectives = [
                AttackObjective.RCE,
                AttackObjective.DATA_EXFILTRATION,
                AttackObjective.PRIVILEGE_ESCALATION,
                AttackObjective.ACCOUNT_TAKEOVER,
                AttackObjective.BUSINESS_LOGIC_ABUSE,
            ]

        # Build attack graph
        attack_graph = AttackGraph()
        attack_graph.build_from_findings(findings, target_url, framework_info)

        all_chains = []

        for objective in objectives:
            chains = await self._find_chains_for_objective(
                attack_graph, objective, max_chains // len(objectives)
            )
            all_chains.extend(chains)

        # Sort by total probability * impact
        all_chains.sort(key=lambda c: c.total_probability * self._objective_impact(c.objective), reverse=True)

        return all_chains[:max_chains]

    def _objective_impact(self, objective: AttackObjective) -> float:
        """Impact weight for objective."""
        impacts = {
            AttackObjective.RCE: 1.0,
            AttackObjective.DATA_EXFILTRATION: 0.9,
            AttackObjective.PRIVILEGE_ESCALATION: 0.8,
            AttackObjective.ACCOUNT_TAKEOVER: 0.7,
            AttackObjective.BUSINESS_LOGIC_ABUSE: 0.8,
            AttackObjective.LATERAL_MOVEMENT: 0.6,
            AttackObjective.PERSISTENCE: 0.5,
            AttackObjective.CREDENTIAL_ACCESS: 0.7,
            AttackObjective.FINANCIAL_THEFT: 0.9,
        }
        return impacts.get(objective, 0.5)

    async def _find_chains_for_objective(
        self,
        attack_graph: AttackGraph,
        objective: AttackObjective,
        max_chains: int,
    ) -> List[AttackChain]:
        """Find chains for a specific objective using MCTS."""

        # Initial state
        initial_state = AttackState(
            assets=attack_graph.assets,
            compromised_assets=set(),
            current_privilege=PrivilegeLevel.NONE,
            completed_steps=[],
            objective=objective,
        )

        # MCTS root
        root = MCTSNode(state=initial_state)
        root.untried_actions = initial_state.get_available_actions(attack_graph)

        # MCTS search
        for iteration in range(self.mcts_iterations):
            node = self._select(root)
            reward = await self._simulate(node, attack_graph)
            self._backpropagate(node, reward)

        # Extract best chains from tree
        chains = self._extract_chains(root, attack_graph, objective, max_chains)

        # Enhance with LLM if enabled
        if self.enable_llm_guidance and self.llm_client:
            chains = await self._enhance_chains_with_llm(chains, attack_graph, objective)

        return chains

    def _select(self, node: MCTSNode) -> MCTSNode:
        """Select node using UCB1."""
        while not node.is_terminal() and node.is_fully_expanded():
            if not node.children:
                return node
            node = max(node.children, key=lambda c: c.ucb1(self.exploration_constant))
        return node

    def _expand(self, node: MCTSNode, attack_graph: AttackGraph) -> MCTSNode:
        """Expand node with a new action."""
        if not node.untried_actions:
            return node

        action = node.untried_actions.pop()
        new_state = node.state.apply_action(action, attack_graph)
        child = MCTSNode(state=new_state, parent=node, action=action)
        child.untried_actions = new_state.get_available_actions(attack_graph)
        node.children.append(child)
        return child

    async def _simulate(self, node: MCTSNode, attack_graph: AttackGraph) -> float:
        """Simulate from node to terminal state."""
        current = node.state
        steps = 0

        while not current.is_goal_state() and steps < self.max_depth:
            actions = current.get_available_actions(attack_graph)
            if not actions:
                break

            # Select action using heuristic
            action = self._select_simulation_action(current, actions)
            current = current.apply_action(action, attack_graph)
            steps += 1

        return current.evaluate()

    def _select_simulation_action(
        self, state: AttackState, actions: List[AttackStep]
    ) -> AttackStep:
        """Select action for simulation using heuristic."""
        # Prefer higher probability, higher privilege gain
        def score(action):
            return (action.success_probability * 0.5 +
                    list(PrivilegeLevel).index(action.privilege_gained) / len(PrivilegeLevel) * 0.5)

        return max(actions, key=score)

    def _backpropagate(self, node: MCTSNode, reward: float):
        """Backpropagate reward up the tree."""
        while node:
            node.visits += 1
            node.value += reward
            node = node.parent

    def _extract_chains(
        self,
        root: MCTSNode,
        attack_graph: AttackGraph,
        objective: AttackObjective,
        max_chains: int,
    ) -> List[AttackChain]:
        """Extract best chains from MCTS tree."""
        chains = []

        # Get best paths from root
        def get_best_paths(node: MCTSNode, path: List[AttackStep], depth: int):
            if depth > self.max_depth:
                return

            if node.state.is_goal_state() and path:
                chain = AttackChain(
                    id=f"chain_{uuid.uuid4().hex[:8]}",
                    name=f"{objective.value.title()} Chain",
                    description=f"Attack chain achieving {objective.value}",
                    objective=objective,
                    steps=path.copy(),
                )
                chains.append(chain)
                return

            # Sort children by value/visits
            sorted_children = sorted(
                node.children,
                key=lambda c: c.value / max(1, c.visits),
                reverse=True
            )

            for child in sorted_children[:3]:  # Top 3 branches
                if child.action:
                    get_best_paths(child, path + [child.action], depth + 1)

        get_best_paths(root, [], 0)

        # Deduplicate and sort
        unique_chains = self._deduplicate_chains(chains)
        unique_chains.sort(key=lambda c: c.total_probability, reverse=True)

        return unique_chains[:max_chains]

    def _deduplicate_chains(self, chains: List[AttackChain]) -> List[AttackChain]:
        """Remove duplicate chains."""
        seen = set()
        unique = []
        for chain in chains:
            key = tuple(s.id for s in chain.steps)
            if key not in seen:
                seen.add(key)
                unique.append(chain)
        return unique

    async def _enhance_chains_with_llm(
        self,
        chains: List[AttackChain],
        attack_graph: AttackGraph,
        objective: AttackObjective,
    ) -> List[AttackChain]:
        """Enhance chains with LLM reasoning."""
        if not self.llm_client or not chains:
            return chains

        for chain in chains[:5]:  # Enhance top 5
            try:
                chain_summary = self._chain_to_summary(chain, attack_graph)

                prompt = f"""You are an expert red team operator. Analyze this attack chain for {objective.value}:

ATTACK CHAIN:
{chain_summary}

OBJECTIVE: {objective.value}
TARGET ASSETS: {', '.join(chain.assets_involved)}
CURRENT PROBABILITY: {chain.total_probability:.2%}

IMPROVE THIS CHAIN BY:
1. Finding missing steps or prerequisites
2. Identifying additional vulnerabilities to exploit
3. Suggesting better techniques (MITRE ATT&CK)
4. Finding lateral movement opportunities
5. Suggesting persistence mechanisms
6. Identifying detection risks and evasion

Return JSON with:
- additional_steps: [{{
    name, description, from_asset, to_asset, technique,
    mitre_id, probability, complexity, stealth, time
  }}]
- improved_probability: float
- new_objectives_achieved: [objective]
- detection_risks: [risk]
- evasion_techniques: [technique]
- persistence_options: [option]"""

                messages = [
                    LLMMessage(role="system", content="You are an expert red team operator. Think like an APT. Be thorough and creative."),
                    LLMMessage(role="user", content=prompt),
                ]

                response = await self.llm_client.complete(messages, temperature=0.3)

                try:
                    llm_insights = json.loads(response.content)

                    # Add LLM-suggested steps
                    for step_data in llm_insights.get("additional_steps", []):
                        step = AttackStep(
                            id=f"step_llm_{uuid.uuid4().hex[:8]}",
                            name=step_data.get("name", "LLM-suggested step"),
                            description=step_data.get("description", ""),
                            from_asset=step_data.get("from_asset", ""),
                            to_asset=step_data.get("to_asset", ""),
                            technique=step_data.get("technique", ""),
                            mitre_technique_id=step_data.get("mitre_id"),
                            privilege_required=PrivilegeLevel(step_data.get("privilege_required", "none")),
                            privilege_gained=PrivilegeLevel(step_data.get("privilege_gained", "none")),
                            success_probability=step_data.get("probability", 0.5),
                            complexity=step_data.get("complexity", "medium"),
                            stealth=step_data.get("stealth", "medium"),
                            time_estimate=step_data.get("time", "minutes"),
                        )
                        chain.add_step(step)

                    # Update probability
                    chain.total_probability = max(
                        chain.total_probability,
                        llm_insights.get("improved_probability", chain.total_probability)
                    )

                    # Add insights
                    chain.evidence["llm_insights"] = llm_insights

                except json.JSONDecodeError:
                    pass

            except Exception:
                pass

        return chains

    def _chain_to_summary(self, chain: AttackChain, attack_graph: AttackGraph) -> str:
        """Convert chain to human-readable summary."""
        lines = [
            f"Objective: {chain.objective.value}",
            f"Steps: {len(chain.steps)}",
            f"Probability: {chain.total_probability:.2%}",
            f"Final Privilege: {chain.final_privilege.value}",
            f"Time: {chain.total_time_estimate}",
            f"Complexity: {chain.overall_complexity}",
            f"Stealth: {chain.stealth_rating}",
            "",
            "Steps:"
        ]

        for i, step in enumerate(chain.steps, 1):
            lines.append(
                f"  {i}. {step.name}"
                f" | Technique: {step.technique}"
                f" | MITRE: {step.mitre_technique_id or 'N/A'}"
                f" | Prob: {step.success_probability:.2f}"
                f" | {step.from_asset} -> {step.to_asset}"
            )
            if step.vulnerability_used:
                vuln = attack_graph.findings.get(step.vulnerability_used)
                if vuln:
                    lines.append(f"     Vuln: {vuln.category} ({vuln.severity}) at {vuln.location.file_path}:{vuln.location.start_line}")

        return "\n".join(lines)

    async def close(self):
        if self.llm_client:
            await self.llm_client.close()


# ============================================================
# Business Logic Attack Chains
# ============================================================

class BusinessLogicChainLibrary:
    """
    Pre-built attack chains for common business logic flaws.
    """

    CHAINS = {
        "ecommerce_price_manipulation": {
            "name": "E-Commerce Price Manipulation",
            "objective": AttackObjective.BUSINESS_LOGIC_ABUSE,
            "description": "Manipulate cart/checkout to pay arbitrary prices",
            "steps": [
                {
                    "name": "Add Item to Cart",
                    "description": "Add expensive item to cart",
                    "technique": "Cart Manipulation",
                },
                {
                    "name": "Modify Price Parameter",
                    "description": "Intercept checkout request, modify price to 0 or negative",
                    "technique": "Parameter Tampering",
                    "mitre_id": "T1565.001",
                },
                {
                    "name": "Bypass Validation",
                    "description": "Use race condition or coupon stacking to bypass server validation",
                    "technique": "Race Condition",
                    "mitre_id": "T1036",
                },
            ],
            "prerequisites": ["sqli", "auth_bypass", "rce"],
        },

        "coupon_abuse": {
            "name": "Coupon/Referral Abuse",
            "objective": AttackObjective.FINANCIAL_THEFT,
            "description": "Abuse coupon/referral system for unlimited credits",
            "steps": [
                {
                    "name": "Create Multiple Accounts",
                    "technique": "Account Creation",
                },
                {
                    "name": "Referral Loop",
                    "description": "Refer own accounts to accumulate credits",
                    "technique": "Business Logic Abuse",
                },
                {
                    "name": "Coupon Stacking",
                    "description": "Stack multiple coupons beyond intended limits",
                    "technique": "Parameter Tampering",
                    "mitre_id": "T1565.001",
                },
            ],
        },

        "gift_card_brute_force": {
            "name": "Gift Card Balance Enumeration",
            "objective": AttackObjective.FINANCIAL_THEFT,
            "description": "Brute force gift card numbers to find loaded cards",
            "steps": [
                {
                    "name": "Identify Gift Card Endpoint",
                    "technique": "Discovery",
                },
                {
                    "name": "Brute Force Card Numbers",
                    "description": "Enumerate sequential/random gift card numbers",
                    "technique": "Brute Force",
                    "mitre_id": "T1110",
                },
                {
                    "name": "Check Balance",
                    "technique": "Credential Access",
                },
                {
                    "name": "Drain Balance",
                    "technique": "Financial Theft",
                },
            ],
        },

        "race_condition_transfer": {
            "name": "Race Condition in Fund Transfer",
            "objective": AttackObjective.FINANCIAL_THEFT,
            "description": "Exploit race condition to transfer funds multiple times",
            "steps": [
                {
                    "name": "Initiate Transfer",
                    "technique": "Application Action",
                },
                {
                    "name": "Concurrent Requests",
                    "description": "Send multiple simultaneous transfer requests",
                    "technique": "Race Condition",
                    "mitre_id": "T1036",
                },
                {
                    "name": "Verify Multiple Credits",
                    "technique": "Verification",
                },
            ],
        },

        "privilege_escalation_via_idor": {
            "name": "IDOR to Privilege Escalation",
            "objective": AttackObjective.PRIVILEGE_ESCALATION,
            "description": "Use IDOR to access admin functions",
            "steps": [
                {
                    "name": "Find IDOR Endpoint",
                    "technique": "Discovery",
                },
                {
                    "name": "Enumerate Object IDs",
                    "technique": "Enumeration",
                },
                {
                    "name": "Access Admin Object",
                    "description": "Access admin user/order/document via IDOR",
                    "technique": "Broken Object Level Authorization",
                    "mitre_id": "T1083",
                },
                {
                    "name": "Escalate Privileges",
                    "technique": "Privilege Escalation",
                },
            ],
        },

        "api_key_leakage_chain": {
            "name": "API Key Leakage to Full Compromise",
            "objective": AttackObjective.RCE,
            "description": "Find API keys in client code, use for full system access",
            "steps": [
                {
                    "name": "Find API Key in JS",
                    "description": "Search client-side code for API keys",
                    "technique": "Credential Access",
                    "mitre_id": "T1552",
                },
                {
                    "name": "Use Key for API Access",
                    "description": "Authenticate to internal APIs with leaked key",
                    "technique": "Valid Accounts",
                    "mitre_id": "T1078",
                },
                {
                    "name": "Access Admin APIs",
                    "description": "Call admin endpoints with leaked credentials",
                    "technique": "Privilege Escalation",
                },
                {
                    "name": "Achieve RCE",
                    "description": "Use admin API to deploy code/upload shell",
                    "technique": "Remote Code Execution",
                    "mitre_id": "T1190",
                },
            ],
        },

        "oauth_token_theft": {
            "name": "OAuth Token Theft to Account Takeover",
            "objective": AttackObjective.ACCOUNT_TAKEOVER,
            "description": "Steal OAuth tokens via XSS/redirect, use for full account access",
            "steps": [
                {
                    "name": "Find XSS/Open Redirect",
                    "technique": "Initial Access",
                    "mitre_id": "T1190",
                },
                {
                    "name": "Steal OAuth Token",
                    "description": "Capture token from redirect/fragment",
                    "technique": "Credential Access",
                    "mitre_id": "T1528",
                },
                {
                    "name": "Use Token for API Access",
                    "technique": "Valid Accounts",
                    "mitre_id": "T1078",
                },
                {
                    "name": "Full Account Takeover",
                    "description": "Change email/password, enable 2FA",
                    "technique": "Account Takeover",
                },
            ],
        },
    }

    @classmethod
    def get_chain(cls, chain_id: str) -> Optional[Dict]:
        return cls.CHAINS.get(chain_id)

    @classmethod
    def get_all_chains(cls) -> List[Dict]:
        return list(cls.CHAINS.values())

    @classmethod
    def get_chains_for_objective(cls, objective: AttackObjective) -> List[Dict]:
        return [
            {"id": k, **v} for k, v in cls.CHAINS.items()
            if v["objective"] == objective
        ]

    @classmethod
    def get_chains_for_vulnerabilities(cls, vuln_categories: List[str]) -> List[Dict]:
        """Get chains that can be built from given vulnerability types."""
        matching = []
        for chain_id, chain in cls.CHAINS.items():
            prereqs = chain.get("prerequisites", [])
            if any(p in vuln_categories for p in prereqs):
                matching.append({"id": chain_id, **chain})
        return matching


# ============================================================
# Attack Chain Visualization
# ============================================================

class AttackChainVisualizer:
    """Generate visualizations for attack chains."""

    @staticmethod
    def to_mermaid(chain: AttackChain) -> str:
        """Generate Mermaid diagram for attack chain."""
        lines = ["graph TD"]

        # Style definitions
        lines.append("    classDef external fill:#ff6b6b,color:#fff")
        lines.append("    classDef compromised fill:#ffd93d,color:#333")
        lines.append("    classDef target fill:#6bcb77,color:#fff")
        lines.append("    classDef step fill:#4d96ff,color:#fff")

        # Nodes
        lines.append(f'    external["🌐 External Attacker"]:::external')

        for step in chain.steps:
            from_label = step.from_asset if step.from_asset != "external" else "external"
            to_label = step.to_asset

            lines.append(f'    {step.id}["{step.name}"]:::step')
            lines.append(f'    {from_label} -->|{step.technique}| {step.id}')
            lines.append(f'    {step.id} -->|{step.mitre_technique_id or ""}| {to_label}')

        # Mark compromised assets
        for asset_id in chain.assets_involved:
            lines.append(f'    class {asset_id} compromised')

        return "\n".join(lines)

    @staticmethod
    def to_graphviz(chain: AttackChain) -> str:
        """Generate Graphviz DOT format."""
        lines = [
            'digraph AttackChain {',
            '  rankdir=LR;',
            '  node [fontname="Arial", fontsize=10];',
            '  edge [fontname="Arial", fontsize=8];',
        ]

        # Nodes
        lines.append('  external [label="🌐 External", shape=box, style=filled, fillcolor="#ff6b6b", fontcolor=white];')

        for step in chain.steps:
            lines.append(f'  {step.id} [label="{step.name}\\n{step.technique}", shape=ellipse, style=filled, fillcolor="#4d96ff", fontcolor=white];')
            lines.append(f'  {step.from_asset} -> {step.id} [label="{step.technique}"];')
            lines.append(f'  {step.id} -> {step.to_asset} [label="{step.mitre_technique_id or ""}"];')

        lines.append('}')
        return "\n".join(lines)

    @staticmethod
    def to_json(chain: AttackChain) -> str:
        """Export chain as JSON."""
        return json.dumps(chain.to_dict(), indent=2)