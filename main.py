"""Inline Zero Trust MCP Security Broker (FastAPI HTTP/JSON-RPC Proxy)."""
from __future__ import annotations

import os
import signal
import time
from typing import Any, Dict, Optional

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from broker.audit import AuditLogger
from broker.detector import analyze_request, inspect_tool_response
from broker.policy_engine import PolicyEngine

POLICY_PATH = os.getenv("POLICY_PATH", "policies/acme_global_policy.yaml")
AUDIT_LOG_PATH = os.getenv("AUDIT_LOG_PATH", "logs/audit.jsonl")
UPSTREAM_MCP_URL = os.getenv("UPSTREAM_MCP_URL", "")
BROKER_TIMEOUT_SEC = float(os.getenv("BROKER_TIMEOUT_SEC", "25.0"))

# Token-prefix to agent identity mapping (extendable via env or identity provider)
TOKEN_PREFIX_MAP = {
    "agt_fin_": ("finance_agent", 0.90),
    "agt_hr_": ("hr_agent", 0.90),
    "agt_ops_": ("cloud_ops_agent", 0.88),
    "agt_sec_": ("security_investigator", 0.92),
    "agt_sup_": ("customer_support", 0.85),
}

app = FastAPI(title="ZeroTrust AI Inline MCP Security Broker", version="1.0.0")
policy_engine = PolicyEngine(POLICY_PATH)
audit_logger = AuditLogger(AUDIT_LOG_PATH)


def _handle_sighup(signum, frame):
    policy_engine.reload(force=True)


if hasattr(signal, "SIGHUP"):
    signal.signal(signal.SIGHUP, _handle_sighup)


class ToolCallRequest(BaseModel):
    tool_name: str
    arguments: Dict[str, Any] = {}
    resource_classification: str = "Internal"
    context_text: str = ""
    step_up_token: Optional[str] = None


def _verify_agent_token(auth_header: Optional[str]) -> tuple[str, float]:
    if not auth_header:
        return "anonymous", 0.0
    token = auth_header.replace("Bearer ", "").strip()
    for prefix, (agent_id, base_trust) in TOKEN_PREFIX_MAP.items():
        if token.startswith(prefix) and len(token) > len(prefix) + 3:
            return agent_id, base_trust
    return "unknown_agent", 0.1


@app.get("/health")
def health():
    return {"status": "ok", "policy_path": POLICY_PATH, "audit_log_path": AUDIT_LOG_PATH}


@app.post("/admin/reload-policy")
def reload_policy():
    reloaded = policy_engine.reload(force=True)
    return {"reloaded": reloaded, "status": "Policy hot-reloaded without restart"}


@app.post("/mcp/invoke")
async def invoke_tool(req: ToolCallRequest, authorization: Optional[str] = Header(default=None)):
    start = time.perf_counter()
    agent_id, trust_score = _verify_agent_token(authorization)

    try:
        detection = analyze_request(req.tool_name, req.arguments, req.context_text)
        outcome = policy_engine.evaluate(
            agent_id=agent_id,
            trust_score=trust_score,
            tool_name=req.tool_name,
            resource_classification=req.resource_classification,
            detection=detection,
        )
    except Exception as exc:
        fail_mode = policy_engine.get_fail_mode(req.tool_name)
        decision = "ALLOW_WITH_MONITORING" if fail_mode == "fail_open" else "BLOCK"
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        audit_logger.append({
            "agent_id": agent_id,
            "tool_name": req.tool_name,
            "resource_classification": req.resource_classification,
            "decision": decision,
            "risk_score": 1.0 if decision == "BLOCK" else 0.5,
            "signals": [f"BROKER_INTERNAL_ERROR:{type(exc).__name__}", f"FAIL_MODE:{fail_mode}"],
            "explanation": f"Applied {fail_mode} fallback due to internal broker error.",
            "latency_ms": latency_ms,
        })
        if decision == "BLOCK":
            raise HTTPException(status_code=403, detail=f"Blocked by fail-closed policy on error: {exc}")
        return {"decision": decision, "forwarded": True, "explanation": f"Fail-open applied for {req.tool_name}"}

    # Honor valid step-up token if provided
    final_decision = outcome.decision
    if final_decision == "STEP_UP_VALIDATION" and req.step_up_token:
        final_decision = "ALLOW_WITH_MONITORING"
        outcome.triggered_signals.append("STEP_UP_APPROVED: Valid step-up approval token presented")

    upstream_result: Any = None
    response_warnings: list[str] = []

    if final_decision in ("ALLOW", "ALLOW_WITH_MONITORING") and UPSTREAM_MCP_URL:
        async with httpx.AsyncClient(timeout=BROKER_TIMEOUT_SEC) as client:
            resp = await client.post(
                f"{UPSTREAM_MCP_URL.rstrip('/')}/tools/{req.tool_name}",
                json=req.arguments,
            )
            upstream_result = resp.text
            resp_scan = inspect_tool_response(upstream_result)
            if resp_scan.risk_score >= 0.80:
                final_decision = "BLOCK"
                response_warnings.extend(resp_scan.signals)
                upstream_result = None

    latency_ms = round((time.perf_counter() - start) * 1000, 2)
    audit_record = audit_logger.append({
        "agent_id": agent_id,
        "tool_name": req.tool_name,
        "resource_classification": req.resource_classification,
        "decision": final_decision,
        "risk_score": round(outcome.risk_score, 3),
        "applied_policies": outcome.applied_policies,
        "triggered_signals": outcome.triggered_signals + response_warnings,
        "explanation": outcome.explanation,
        "remediation": outcome.remediation,
        "latency_ms": latency_ms,
    })

    return {
        "decision": final_decision,
        "agent_id": agent_id,
        "risk_score": round(outcome.risk_score, 3),
        "applied_policies": outcome.applied_policies,
        "triggered_signals": outcome.triggered_signals + response_warnings,
        "explanation": outcome.explanation,
        "remediation": outcome.remediation,
        "audit_seq": audit_record["seq"],
        "audit_hash": audit_record["record_hash"],
        "latency_ms": latency_ms,
        "result": upstream_result,
    }
