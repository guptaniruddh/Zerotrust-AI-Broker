"""Hot-reloadable Least-Privilege Policy Engine & 4-Tier Zero Trust Decision Engine."""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
import yaml

from broker.detector import DetectionResult

CLASSIFICATION_ORDER = {
    "Public": 0,
    "Internal": 1,
    "Confidential": 2,
    "Restricted": 3,
}


@dataclass
class DecisionOutcome:
    decision: str  # ALLOW | ALLOW_WITH_MONITORING | STEP_UP_VALIDATION | BLOCK
    risk_score: float
    applied_policies: List[str]
    triggered_signals: List[str]
    explanation: str
    remediation: str


class PolicyEngine:
    """Loads YAML policies and automatically hot-reloads on file modification without restart."""

    def __init__(self, policy_path: str):
        self.policy_path = policy_path
        self._lock = threading.RLock()
        self._mtime: float = 0.0
        self._policy: Dict[str, Any] = {}
        self.reload(force=True)

    def reload(self, force: bool = False) -> bool:
        with self._lock:
            stat = os.stat(self.policy_path)
            if force or stat.st_mtime != self._mtime:
                with open(self.policy_path, "r", encoding="utf-8") as f:
                    self._policy = yaml.safe_load(f) or {}
                self._mtime = stat.st_mtime
                return True
            return False

    def get_fail_mode(self, tool_name: str) -> str:
        with self._lock:
            tool_cfg = self._policy.get("tool_fail_modes", {}).get(tool_name, {})
            return tool_cfg.get("mode", self._policy.get("default_fail_mode", "fail_closed"))

    def evaluate(
        self,
        agent_id: str,
        trust_score: float,
        tool_name: str,
        resource_classification: str,
        detection: DetectionResult,
    ) -> DecisionOutcome:
        self.reload()
        with self._lock:
            agents = self._policy.get("agents", {})
            agent_policy = agents.get(agent_id)
            applied_policies: List[str] = []
            signals = list(detection.signals)

            # 1. Unknown agent -> BLOCK
            if not agent_policy:
                return DecisionOutcome(
                    decision="BLOCK",
                    risk_score=1.0,
                    applied_policies=["default_action:BLOCK", "identity:unknown_agent"],
                    triggered_signals=signals + ["IDENTITY_UNVERIFIED: Agent not present in policy registry"],
                    explanation=f"Blocked call to '{tool_name}' because agent '{agent_id}' is not authorized in Acme Global policy.",
                    remediation="Issue a valid per-agent identity token and register least-privilege policy bounds.",
                )

            # 2. Explicit tool denial -> BLOCK
            if tool_name in agent_policy.get("denied_tools", []):
                applied_policies.append(f"{agent_id}.denied_tools:{tool_name}")
                return DecisionOutcome(
                    decision="BLOCK",
                    risk_score=max(detection.risk_score, 0.95),
                    applied_policies=applied_policies,
                    triggered_signals=signals + [f"PRIVILEGE_ESCALATION: Tool '{tool_name}' explicitly denied for {agent_id}"],
                    explanation=f"Blocked '{agent_id}' from calling '{tool_name}' due to explicit least-privilege denial.",
                    remediation="Route this task to an authorized agent role or request a scoped policy exception.",
                )

            # 3. Allowlist check -> BLOCK if not allowed
            allowed_tools = agent_policy.get("allowed_tools", [])
            if allowed_tools and tool_name not in allowed_tools:
                applied_policies.append(f"{agent_id}.allowed_tools:not_listed")
                return DecisionOutcome(
                    decision="BLOCK",
                    risk_score=max(detection.risk_score, 0.90),
                    applied_policies=applied_policies,
                    triggered_signals=signals + [f"LEAST_PRIVILEGE_VIOLATION: Tool '{tool_name}' outside allowlist for {agent_id}"],
                    explanation=f"Blocked '{agent_id}' from calling '{tool_name}' because it is not in the agent's permitted tool allowlist.",
                    remediation="Restrict workflow to approved tools or update the YAML policy via governance review.",
                )

            # 4. High-confidence threat detection -> BLOCK
            if detection.risk_score >= 0.80:
                applied_policies.append("threat_detection:block_threshold>=0.80")
                return DecisionOutcome(
                    decision="BLOCK",
                    risk_score=detection.risk_score,
                    applied_policies=applied_policies,
                    triggered_signals=signals,
                    explanation=f"Blocked '{tool_name}' for '{agent_id}' due to high-risk security signals ({', '.join(detection.categories)}).",
                    remediation="Inspect the prompt/context for injection or sensitive data leakage before retrying.",
                )

            # 5. Resource classification ceiling check -> BLOCK
            max_cls = agent_policy.get("max_data_classification", "Internal")
            if CLASSIFICATION_ORDER.get(resource_classification, 1) > CLASSIFICATION_ORDER.get(max_cls, 1):
                applied_policies.append(f"{agent_id}.max_data_classification:{max_cls}")
                return DecisionOutcome(
                    decision="BLOCK",
                    risk_score=max(detection.risk_score, 0.92),
                    applied_policies=applied_policies,
                    triggered_signals=signals + [f"DATA_CLASSIFICATION_EXCEEDED: {resource_classification} > {max_cls}"],
                    explanation=f"Blocked access to {resource_classification} resource; '{agent_id}' is capped at {max_cls}.",
                    remediation="Use redacted or lower-classification data, or delegate to a cleared agent.",
                )

            # 6. Step-Up Validation for privileged tools, Restricted resources, or medium-high risk
            is_step_up_tool = tool_name in agent_policy.get("step_up_tools", [])
            if is_step_up_tool or resource_classification == "Restricted" or detection.risk_score >= 0.55:
                applied_policies.append(f"{agent_id}.step_up_required:{tool_name}")
                return DecisionOutcome(
                    decision="STEP_UP_VALIDATION",
                    risk_score=max(detection.risk_score, 0.60),
                    applied_policies=applied_policies,
                    triggered_signals=signals or [f"SENSITIVE_ACTION: '{tool_name}' on {resource_classification} requires human/approver validation"],
                    explanation=f"Paused '{tool_name}' for '{agent_id}' pending step-up validation due to action impact or elevated risk.",
                    remediation="Obtain explicit step-up approval token from an authorized approver to proceed.",
                )

            # 7. Allow with Monitoring for Confidential resources, low trust score, or mild risk signals
            if resource_classification == "Confidential" or trust_score < 0.70 or detection.risk_score >= 0.25:
                applied_policies.append("monitoring:elevated_telemetry")
                return DecisionOutcome(
                    decision="ALLOW_WITH_MONITORING",
                    risk_score=max(detection.risk_score, 0.30),
                    applied_policies=applied_policies,
                    triggered_signals=signals or [f"ELEVATED_SENSITIVITY: {resource_classification} resource access under active telemetry"],
                    explanation=f"Allowed '{tool_name}' for '{agent_id}' with enhanced audit telemetry and response scanning.",
                    remediation="No immediate action required; SOC dashboard will monitor subsequent tool calls in this session.",
                )

            # 8. Clean Allow
            applied_policies.append(f"{agent_id}.allowed_tools:{tool_name}")
            return DecisionOutcome(
                decision="ALLOW",
                risk_score=detection.risk_score,
                applied_policies=applied_policies,
                triggered_signals=signals,
                explanation=f"Allowed '{tool_name}' for verified agent '{agent_id}' within least-privilege bounds on {resource_classification} resource.",
                remediation="None.",
            )
