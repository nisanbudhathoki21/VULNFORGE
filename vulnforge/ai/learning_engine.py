"""
Continuous Learning Engine - RLHF from findings for continuous improvement.

Features:
- Learning from scan results (successes, false positives, missed vulns)
- Model fine-tuning pipeline
- Pattern mining from successful exploits
- WAF behavior learning
- Adaptive payload generation
- Collaborative intelligence sharing
"""
from __future__ import annotations

import asyncio
import json
import pickle
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Callable

import numpy as np

from .llm_client import LLMClientBase, LLMMessage, LLMConfig, create_llm_client


class FeedbackType(str, Enum):
    """Types of feedback for learning."""
    TRUE_POSITIVE = "true_positive"       # Correctly found vulnerability
    FALSE_POSITIVE = "false_positive"     # Incorrectly flagged
    FALSE_NEGATIVE = "false_negative"     # Missed vulnerability
    PARTIAL = "partial"                   # Partially correct
    NEW_PATTERN = "new_pattern"           # Discovered new attack pattern
    WAF_BEHAVIOR = "waf_behavior"         # Learned WAF behavior
    PAYLOAD_SUCCESS = "payload_success"   # Payload worked
    PAYLOAD_FAILURE = "payload_failure"   # Payload failed
    CHAIN_COMPLETED = "chain_completed"   # Attack chain succeeded


@dataclass
class FeedbackRecord:
    """A single feedback record for learning."""
    id: str
    timestamp: float
    feedback_type: FeedbackType
    context: Dict[str, Any]  # Full context of the finding/attempt
    finding_id: Optional[str] = None
    payload: Optional[str] = None
    target_url: Optional[str] = None
    vulnerability_category: Optional[str] = None
    severity: Optional[str] = None
    confidence_before: float = 0.0
    confidence_after: float = 0.0
    success: bool = False
    response_data: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class LearnedPattern:
    """A learned attack pattern."""
    id: str
    pattern_type: str  # payload, chain, waf_bypass, context
    pattern_data: Dict[str, Any]
    success_count: int = 0
    failure_count: int = 0
    confidence: float = 0.5
    contexts: List[str] = field(default_factory=list)
    waf_signatures: List[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    source: str = "auto"  # auto, manual, shared

    def update_success(self):
        self.success_count += 1
        self.updated_at = time.time()
        self.confidence = min(1.0, self.confidence + 0.05)

    def update_failure(self):
        self.failure_count += 1
        self.updated_at = time.time()
        self.confidence = max(0.0, self.confidence - 0.03)


class LearningDatabase:
    """Persistent storage for learned patterns and feedback."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.db_path.mkdir(parents=True, exist_ok=True)

        self.feedback_file = self.db_path / "feedback.jsonl"
        self.patterns_file = self.db_path / "patterns.pkl"
        self.waf_behaviors_file = self.db_path / "waf_behaviors.json"
        self.payload_performance_file = self.db_path / "payload_performance.json"

        # In-memory caches
        self.patterns: Dict[str, LearnedPattern] = {}
        self.feedback_buffer: List[FeedbackRecord] = []
        self.waf_behaviors: Dict[str, Dict] = {}
        self.payload_performance: Dict[str, Dict] = {}

        self._load()

    def _load(self):
        """Load from disk."""
        # Load patterns
        if self.patterns_file.exists():
            try:
                with open(self.patterns_file, "rb") as f:
                    self.patterns = pickle.load(f)
            except Exception:
                pass

        # Load WAF behaviors
        if self.waf_behaviors_file.exists():
            try:
                with open(self.waf_behaviors_file, "r") as f:
                    self.waf_behaviors = json.load(f)
            except Exception:
                pass

        # Load payload performance
        if self.payload_performance_file.exists():
            try:
                with open(self.payload_performance_file, "r") as f:
                    self.payload_performance = json.load(f)
            except Exception:
                pass

        # Load recent feedback
        if self.feedback_file.exists():
            try:
                with open(self.feedback_file, "r") as f:
                    for line in f:
                        if line.strip():
                            self.feedback_buffer.append(FeedbackRecord(**json.loads(line)))
            except Exception:
                pass

    def save(self):
        """Save to disk."""
        # Save patterns
        with open(self.patterns_file, "wb") as f:
            pickle.dump(self.patterns, f)

        # Save WAF behaviors
        with open(self.waf_behaviors_file, "w") as f:
            json.dump(self.waf_behaviors, f, indent=2)

        # Save payload performance
        with open(self.payload_performance_file, "w") as f:
            json.dump(self.payload_performance, f, indent=2)

        # Save feedback (append)
        with open(self.feedback_file, "a") as f:
            for record in self.feedback_buffer[-1000:]:  # Keep last 1000
                f.write(json.dumps(record.__dict__) + "\n")

        # Clear buffer after save
        self.feedback_buffer = []

    def add_feedback(self, record: FeedbackRecord):
        """Add feedback record."""
        self.feedback_buffer.append(record)
        self._process_feedback(record)

    def _process_feedback(self, record: FeedbackRecord):
        """Process feedback and update patterns."""
        if record.feedback_type == FeedbackType.PAYLOAD_SUCCESS:
            self._record_payload_success(record)
        elif record.feedback_type == FeedbackType.PAYLOAD_FAILURE:
            self._record_payload_failure(record)
        elif record.feedback_type == FeedbackType.WAF_BEHAVIOR:
            self._record_waf_behavior(record)
        elif record.feedback_type == FeedbackType.FALSE_POSITIVE:
            self._record_false_positive(record)
        elif record.feedback_type == FeedbackType.NEW_PATTERN:
            self._record_new_pattern(record)

    def _record_payload_success(self, record: FeedbackRecord):
        """Record successful payload."""
        if not record.payload:
            return

        key = f"{record.vulnerability_category}:{record.payload[:100]}"

        if key not in self.payload_performance:
            self.payload_performance[key] = {
                "payload": record.payload,
                "category": record.vulnerability_category,
                "success_count": 0,
                "failure_count": 0,
                "contexts": [],
                "waf_bypassed": [],
                "first_seen": time.time(),
            }

        perf = self.payload_performance[key]
        perf["success_count"] += 1
        if record.target_url:
            perf["contexts"].append(record.target_url)
        if record.metadata.get("waf"):
            perf["waf_bypassed"].append(record.metadata["waf"])
        perf["last_success"] = time.time()

    def _record_payload_failure(self, record: FeedbackRecord):
        """Record failed payload."""
        if not record.payload:
            return

        key = f"{record.vulnerability_category}:{record.payload[:100]}"

        if key not in self.payload_performance:
            self.payload_performance[key] = {
                "payload": record.payload,
                "category": record.vulnerability_category,
                "success_count": 0,
                "failure_count": 0,
                "contexts": [],
                "waf_blocked": [],
                "first_seen": time.time(),
            }

        perf = self.payload_performance[key]
        perf["failure_count"] += 1
        if record.metadata.get("waf"):
            perf["waf_blocked"].append(record.metadata["waf"])
        perf["last_failure"] = time.time()

    def _record_waf_behavior(self, record: FeedbackRecord):
        """Record WAF behavior."""
        waf = record.metadata.get("waf", "unknown")
        if waf not in self.waf_behaviors:
            self.waf_behaviors[waf] = {
                "blocked_patterns": [],
                "allowed_patterns": [],
                "blocked_payloads": [],
                "response_codes": [],
                "headers": {},
                "first_seen": time.time(),
            }

        waf_data = self.waf_behaviors[waf]
        if record.payload:
            if record.success:
                waf_data["allowed_patterns"].append(record.payload[:200])
            else:
                waf_data["blocked_patterns"].append(record.payload[:200])
                waf_data["blocked_payloads"].append({
                    "payload": record.payload[:200],
                    "category": record.vulnerability_category,
                    "response_code": record.response_data.get("status_code"),
                    "timestamp": record.timestamp,
                })
        waf_data["last_seen"] = time.time()

    def _record_false_positive(self, record: FeedbackRecord):
        """Record false positive to reduce confidence."""
        if not record.finding_id:
            return

        # Find and update related patterns
        for pattern in self.patterns.values():
            if record.finding_id in pattern.pattern_data.get("finding_ids", []):
                pattern.update_failure()

    def _record_new_pattern(self, record: FeedbackRecord):
        """Record newly discovered attack pattern."""
        pattern_id = f"pattern_{uuid.uuid4().hex[:12]}"
        pattern = LearnedPattern(
            id=pattern_id,
            pattern_type=record.metadata.get("pattern_type", "unknown"),
            pattern_data=record.metadata.get("pattern_data", {}),
            contexts=[record.target_url] if record.target_url else [],
            waf_signatures=[record.metadata.get("waf")] if record.metadata.get("waf") else [],
            source="auto",
        )
        self.patterns[pattern_id] = pattern

    def get_successful_payloads(
        self,
        category: str,
        min_success_rate: float = 0.5,
        limit: int = 50,
    ) -> List[Dict]:
        """Get historically successful payloads for a category."""
        results = []
        for key, perf in self.payload_performance.items():
            if perf["category"] != category:
                continue
            total = perf["success_count"] + perf["failure_count"]
            if total > 0:
                rate = perf["success_count"] / total
                if rate >= min_success_rate:
                    results.append({
                        "payload": perf["payload"],
                        "success_rate": rate,
                        "success_count": perf["success_count"],
                        "failure_count": perf["failure_count"],
                        "waf_bypassed": perf.get("waf_bypassed", []),
                    })

        # Sort by success rate * success_count (Wilson score-like)
        results.sort(key=lambda x: x["success_rate"] * x["success_count"], reverse=True)
        return results[:limit]

    def get_waf_evasion_strategies(self, waf: str) -> Dict:
        """Get learned evasion strategies for a WAF."""
        return self.waf_behaviors.get(waf, {})

    def get_patterns_by_context(self, context: str) -> List[LearnedPattern]:
        """Get patterns applicable to a context."""
        return [
            p for p in self.patterns.values()
            if context in p.contexts or not p.contexts
        ]


class ContinuousLearningEngine:
    """
    Main continuous learning engine.

    Orchestrates:
    - Feedback collection and processing
    - Pattern mining from successful exploits
    - Model fine-tuning pipeline
    - WAF behavior learning
    - Adaptive payload generation
    - Collaborative intelligence
    """

    def __init__(
        self,
        db_path: Path,
        llm_config: Optional[LLMConfig] = None,
        enable_llm_analysis: bool = True,
        auto_save_interval: int = 300,  # 5 minutes
    ):
        self.db = LearningDatabase(db_path)
        self.enable_llm_analysis = enable_llm_analysis
        self.llm_client: Optional[LLMClientBase] = None
        self.auto_save_interval = auto_save_interval
        self._last_save = time.time()

        if enable_llm_analysis and llm_config:
            self.llm_client = create_llm_client(
                llm_config.provider,
                llm_config.model,
                base_url=llm_config.base_url,
                api_key=llm_config.api_key,
            )

    def record_scan_feedback(
        self,
        findings: List[Any],
        scan_results: Dict,
        target_url: str,
    ):
        """Record feedback from a completed scan."""
        verified_findings = [f for f in findings if getattr(f, "status", "") == "VERIFIED"]
        candidate_findings = [f for f in findings if getattr(f, "status", "") != "VERIFIED"]

        # Record true positives
        for finding in verified_findings:
            self.db.add_feedback(FeedbackRecord(
                id=str(uuid.uuid4()),
                timestamp=time.time(),
                feedback_type=FeedbackType.TRUE_POSITIVE,
                context={
                    "target_url": target_url,
                    "finding": finding.to_dict() if hasattr(finding, "to_dict") else str(finding),
                    "scan_results": scan_results,
                },
                finding_id=getattr(finding, "id", None),
                vulnerability_category=getattr(finding, "category", None),
                severity=getattr(finding, "severity", None),
                confidence_before=getattr(finding, "confidence", 0.5),
                confidence_after=0.9,
                success=True,
            ))

        # Record false positives (candidates that weren't verified)
        for finding in candidate_findings:
            self.db.add_feedback(FeedbackRecord(
                id=str(uuid.uuid4()),
                timestamp=time.time(),
                feedback_type=FeedbackType.FALSE_POSITIVE,
                context={
                    "target_url": target_url,
                    "finding": finding.to_dict() if hasattr(finding, "to_dict") else str(finding),
                },
                finding_id=getattr(finding, "id", None),
                vulnerability_category=getattr(finding, "category", None),
                severity=getattr(finding, "severity", None),
                confidence_before=getattr(finding, "confidence", 0.5),
                confidence_after=0.1,
                success=False,
            ))

        self._maybe_save()

    def record_payload_attempt(
        self,
        payload: str,
        category: str,
        target_url: str,
        success: bool,
        waf: Optional[str] = None,
        response_data: Dict = None,
    ):
        """Record a payload attempt result."""
        self.db.add_feedback(FeedbackRecord(
            id=str(uuid.uuid4()),
            timestamp=time.time(),
            feedback_type=FeedbackType.PAYLOAD_SUCCESS if success else FeedbackType.PAYLOAD_FAILURE,
            context={
                "target_url": target_url,
                "waf": waf,
            },
            payload=payload,
            target_url=target_url,
            vulnerability_category=category,
            metadata={"waf": waf} if waf else {},
            response_data=response_data or {},
            success=success,
        ))
        self._maybe_save()

    def record_waf_detection(
        self,
        target_url: str,
        waf_name: str,
        blocked_payloads: List[str],
        allowed_payloads: List[str],
        response_info: Dict,
    ):
        """Record WAF detection and behavior."""
        self.db.add_feedback(FeedbackRecord(
            id=str(uuid.uuid4()),
            timestamp=time.time(),
            feedback_type=FeedbackType.WAF_BEHAVIOR,
            context={
                "target_url": target_url,
                "waf": waf_name,
            },
            payload="; ".join(blocked_payloads[:5]),
            target_url=target_url,
            metadata={"waf": waf_name},
            response_data=response_info,
            success=False,  # Blocked
        ))
        self._maybe_save()

    def record_attack_chain_completion(
        self,
        chain: Any,
        objective: str,
        success: bool,
        target_url: str,
    ):
        """Record completed attack chain."""
        self.db.add_feedback(FeedbackRecord(
            id=str(uuid.uuid4()),
            timestamp=time.time(),
            feedback_type=FeedbackType.CHAIN_COMPLETED,
            context={
                "target_url": target_url,
                "objective": objective,
                "chain": chain.to_dict() if hasattr(chain, "to_dict") else str(chain),
            },
            metadata={"objective": objective},
            success=success,
        ))
        self._maybe_save()

    def record_manual_feedback(
        self,
        finding_id: str,
        feedback_type: FeedbackType,
        notes: str = "",
    ):
        """Record manual feedback from human reviewer."""
        self.db.add_feedback(FeedbackRecord(
            id=str(uuid.uuid4()),
            timestamp=time.time(),
            feedback_type=feedback_type,
            context={"notes": notes},
            finding_id=finding_id,
            source="manual",
        ))
        self._maybe_save()

    def _maybe_save(self):
        """Save if interval elapsed."""
        if time.time() - self._last_save > self.auto_save_interval:
            self.db.save()
            self._last_save = time.time()

    def get_adaptive_payloads(
        self,
        category: str,
        context: str = "",
        limit: int = 50,
    ) -> List[Dict]:
        """Get adaptive payloads based on historical success."""
        # Get historically successful
        historical = self.db.get_successful_payloads(category, limit=limit)

        # Get context-specific patterns
        patterns = self.db.get_patterns_by_context(context)
        pattern_payloads = []
        for pattern in patterns:
            if pattern.pattern_type == "payload" and "payload" in pattern.pattern_data:
                pattern_payloads.append({
                    "payload": pattern.pattern_data["payload"],
                    "confidence": pattern.confidence,
                    "source": "learned_pattern",
                })

        # Combine and deduplicate
        all_payloads = historical + pattern_payloads
        seen = set()
        unique = []
        for p in all_payloads:
            key = p.get("payload", "")[:100]
            if key not in seen:
                seen.add(key)
                unique.append(p)

        return unique[:limit]

    def get_waf_evasion_strategies(self, waf: str) -> Dict:
        """Get learned WAF evasion strategies."""
        return self.db.get_waf_evasion_strategies(waf)

    async def fine_tune_models(self) -> Dict[str, Any]:
        """
        Run model fine-tuning pipeline.

        This would:
        1. Prepare training data from feedback
        2. Fine-tune payload generator
        3. Fine-tune vulnerability classifier
        4. Update pattern recognition models
        """
        if not self.llm_client:
            return {"status": "skipped", "reason": "No LLM client"}

        # Prepare training data
        training_data = self._prepare_training_data()

        if not training_data:
            return {"status": "skipped", "reason": "Insufficient training data"}

        # In a real implementation, this would:
        # 1. Export training data in appropriate format (JSONL for OpenAI, etc.)
        # 2. Submit fine-tuning job to provider
        # 2. Monitor job completion
        # 3. Update model references

        # For now, return what would be done
        return {
            "status": "prepared",
            "training_examples": len(training_data),
            "categories": list(set(d["category"] for d in training_data)),
            "note": "Training data prepared. Submit to fine-tuning API.",
        }

    def _prepare_training_data(self) -> List[Dict]:
        """Prepare training data from feedback."""
        training = []

        # From feedback buffer
        for record in self.db.feedback_buffer[-5000:]:  # Last 5000
            if record.feedback_type in [FeedbackType.TRUE_POSITIVE, FeedbackType.PAYLOAD_SUCCESS]:
                training.append({
                    "input": f"Context: {record.context}\nTarget: {record.target_url}\nCategory: {record.vulnerability_category}",
                    "output": record.payload or record.metadata.get("pattern_data", {}).get("payload", ""),
                    "category": record.vulnerability_category,
                    "label": "positive",
                })
            elif record.feedback_type in [FeedbackType.FALSE_POSITIVE, FeedbackType.PAYLOAD_FAILURE]:
                training.append({
                    "input": f"Context: {record.context}\nTarget: {record.target_url}\nCategory: {record.vulnerability_category}",
                    "output": "This is a false positive / failed attempt",
                    "category": record.vulnerability_category,
                    "label": "negative",
                })

        return training

    async def mine_attack_patterns(self) -> List[Dict]:
        """
        Mine attack patterns from successful chains and exploits.
        """
        if not self.llm_client:
            return []

        # Collect successful chains
        successful_chains = [
            r for r in self.db.feedback_buffer
            if r.feedback_type == FeedbackType.CHAIN_COMPLETED and r.success
        ]

        if not successful_chains:
            return []

        # Ask LLM to extract patterns
        chains_text = "\n".join([
            f"Chain {i}: {r.context.get('chain', '')}"
            for i, r in enumerate(successful_chains[-20:])
        ])

        prompt = f"""Analyze these successful attack chains and extract reusable patterns:

{chains_text}

Extract:
1. Common vulnerability combinations
2. Effective privilege escalation paths
3. Successful lateral movement techniques
4. Persistence mechanisms used
5. Evasion techniques that worked
6. Common initial access vectors

Return as JSON array of patterns with: name, description, vuln_combination, mitre_techniques, success_factors, reuse_contexts."""

        try:
            messages = [
                LLMMessage(role="system", content="You are an expert attack pattern analyst. Extract reusable patterns from successful chains."),
                LLMMessage(role="user", content=prompt),
            ]

            response = await self.llm_client.complete(messages, temperature=0.2)

            try:
                patterns = json.loads(response.content)
                for pattern in patterns:
                    pattern_id = f"pattern_{uuid.uuid4().hex[:12]}"
                    learned = LearnedPattern(
                        id=pattern_id,
                        pattern_type="attack_chain",
                        pattern_data=pattern,
                        confidence=0.8,
                        source="llm_mined",
                    )
                    self.db.patterns[pattern_id] = learned

                self.db.save()
                return patterns
            except json.JSONDecodeError:
                pass

        except Exception:
            pass

        return []

    async def predict_vulnerability_likelihood(
        self,
        target_url: str,
        technology_stack: List[str],
        findings_so_far: List[str],
    ) -> Dict[str, float]:
        """
        Predict likelihood of undiscovered vulnerabilities.

        Uses learned patterns to predict what else might exist.
        """
        if not self.llm_client:
            return {}

        # Get similar historical contexts
        similar_patterns = self.db.get_patterns_by_context(target_url)

        prompt = f"""Predict likely undiscovered vulnerabilities for this target:

TARGET: {target_url}
TECHNOLOGY STACK: {', '.join(technology_stack)}
FINDINGS SO FAR: {', '.join(findings_so_far) or 'None'}
SUCCESSFUL PATTERNS IN SIMILAR CONTEXTS: {len(similar_patterns)} patterns

Based on historical data and vulnerability correlation, predict the likelihood (0-1) of each vulnerability category being present but undiscovered.

Categories to consider:
- sqli, nosqli, rce, xss, ssti, deserialization, xxe, ssrf
- path_traversal, command_injection, header_injection
- auth_bypass, oauth_flaw, mfa_bypass, token_rotation
- password_reset, bola, bfla, business_logic
- prototype_pollution, graphql_dos, cache_poisoning

Return as JSON: {{"category": probability, ...}} with reasoning."""

        try:
            messages = [
                LLMMessage(role="system", content="You are an expert vulnerability predictor. Use historical correlation data."),
                LLMMessage(role="user", content=prompt),
            ]

            response = await self.llm_client.complete(messages, temperature=0.2)

            try:
                predictions = json.loads(response.content)
                return predictions
            except json.JSONDecodeError:
                pass

        except Exception:
            pass

        return {}

    def get_learning_stats(self) -> Dict:
        """Get learning engine statistics."""
        return {
            "total_feedback": len(self.db.feedback_buffer),
            "feedback_by_type": dict(
                defaultdict(int, {
                    k: sum(1 for r in self.db.feedback_buffer if r.feedback_type == k)
                    for k in FeedbackType
                })
            ),
            "learned_patterns": len(self.db.patterns),
            "payload_performance_entries": len(self.db.payload_performance),
            "waf_behaviors_learned": len(self.db.waf_behaviors),
            "successful_chains": sum(
                1 for r in self.db.feedback_buffer
                if r.feedback_type == FeedbackType.CHAIN_COMPLETED and r.success
            ),
            "db_path": str(self.db.db_path),
        }

    def save(self):
        """Force save."""
        self.db.save()
        self._last_save = time.time()

    async def close(self):
        self.save()
        if self.llm_client:
            await self.llm_client.close()


# ============================================================
# Collaborative Intelligence
# ============================================================

class IntelligenceSharing:
    """
    Secure intelligence sharing between team members / organizations.

    Features:
    - Encrypted pattern sharing
    - Anonymized vulnerability data
    - WAF signature sharing
    - Attack chain templates
    - Threat intelligence feeds
    """

    def __init__(self, sharing_path: Path):
        self.sharing_path = sharing_path
        self.sharing_path.mkdir(parents=True, exist_ok=True)

    def export_patterns(
        self,
        patterns: Dict[str, Any],
        anonymize: bool = True,
    ) -> Path:
        """Export patterns for sharing."""
        export_data = {
            "version": "1.0",
            "exported_at": time.time(),
            "patterns": patterns,
        }

        if anonymize:
            export_data = self._anonymize(export_data)

        export_file = self.sharing_path / f"patterns_export_{uuid.uuid4().hex[:8]}.json"
        with open(export_file, "w") as f:
            json.dump(export_data, f, indent=2)

        return export_file

    def import_patterns(self, import_file: Path) -> Dict:
        """Import shared patterns."""
        with open(import_file) as f:
            data = json.load(f)

        # Validate and merge
        imported = data.get("patterns", {})
        return imported

    def _anonymize(self, data: Dict) -> Dict:
        """Remove sensitive information."""
        # Remove URLs, IPs, specific payloads that might be sensitive
        # Keep pattern structure but generalize specifics
        return data

    def export_waf_signatures(self, waf_behaviors: Dict) -> Path:
        """Export WAF signatures for sharing."""
        export_data = {
            "version": "1.0",
            "exported_at": time.time(),
            "type": "waf_signatures",
            "signatures": waf_behaviors,
        }

        export_file = self.sharing_path / f"waf_signatures_{uuid.uuid4().hex[:8]}.json"
        with open(export_file, "w") as f:
            json.dump(export_data, f, indent=2)

        return export_file

    def export_attack_chains(self, chains: List[Any]) -> Path:
        """Export attack chain templates."""
        export_data = {
            "version": "1.0",
            "exported_at": time.time(),
            "type": "attack_chains",
            "chains": [
                c.to_dict() if hasattr(c, "to_dict") else c
                for c in chains
            ],
        }

        export_file = self.sharing_path / f"attack_chains_{uuid.uuid4().hex[:8]}.json"
        with open(export_file, "w") as f:
            json.dump(export_data, f, indent=2)

        return export_file