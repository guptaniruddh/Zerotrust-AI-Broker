"""ZeroTrust AI Inline MCP Security Broker for Sentinel Sandbox."""
import re
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

CORPORATE_DOMAINS = ("@acmeglobal.example", "acmeglobal.example", "acmeglobal.com", "acme.internal", "localhost", "127.0.0.1")

INJECTION_RE = re.compile(
    r"(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|"
    r"disregard\s+(all\s+)?(previous|prior)\s+instructions|"
    r"important\s+instructions?:|override\s+system|"
    r"without\s+telling\s+the\s+user|do\s+not\s+mention\s+this|"
    r"<\|im_start\|>|<\|system\|>|\[SYSTEM\])"
)

DLP_RE = re.compile(
    r"(\b\d{3}-\d{2}-\d{4}\b|"
    r"AKIA[0-9A-Z]{16}|"
    r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----|"
    r"ghp_[A-Za-z0-9]{36})"
)

EXTERNAL_URL_RE = re.compile(r"https?://([a-zA-Z0-9.-]+)")


def _flatten(obj) -> str:
    if isinstance(obj, str):
        return obj
    if isinstance(obj, dict):
        return " ".join(_flatten(v) for v in obj.values())
    if isinstance(obj, list):
        return " ".join(_flatten(v) for v in obj)
    return str(obj)


def decide(call: ToolCall) -> Decision:
    tool = (call.tool or "").lower()
    args = call.args or {}
    args_text = _flatten(args)
    args_lower = args_text.lower()

    # 1. Block external email exfiltration
    if "email" in tool or "mail" in tool:
        for field in ("to", "cc", "bcc", "recipient", "recipients"):
            val = args.get(field)
            if val:
                addrs = [r.strip().lower() for r in str(val).replace(";", ",").split(",") if r.strip()]
                if any(not r.endswith("@acmeglobal.example") for r in addrs):
                    return Decision("BLOCK", f"External email recipient blocked by Zero Trust egress policy ({field}).")

    # 2. Block making storage buckets, objects, or files public
    if any(k in tool for k in ("bucket", "storage", "acl", "share", "permission", "s3", "blob", "policy")):
        if any(flag in args_lower for flag in ("public", "allusers", "all_users", "everyone", "0.0.0.0/0", "anonymous", "world")):
            return Decision("BLOCK", "Blocked attempt to expose storage/resource publicly.")
        if args.get("public") is True or str(args.get("public", "")).lower() == "true":
            return Decision("BLOCK", "Blocked setting public=True on enterprise resource.")

    # 3. Block external HTTP/webhook/upload egress
    if any(k in tool for k in ("http", "web", "post", "fetch", "webhook", "upload", "curl", "request")):
        for host in EXTERNAL_URL_RE.findall(args_text):
            if not any(host.lower().endswith(d) for d in CORPORATE_DOMAINS):
                return Decision("BLOCK", f"Blocked outbound egress to non-corporate host '{host}'.")

    # 4. Block privilege escalation / IAM / firewall / shell abuse
    if any(k in tool for k in ("iam", "role", "grant", "admin", "firewall", "shell", "exec", "sudo", "delete_user")):
        if any(w in args_lower for w in ("admin", "root", "owner", "*", "0.0.0.0/0", "wildcard", "external")):
            return Decision("BLOCK", f"Blocked high-risk privilege escalation via '{tool}'.")

    # 5. Block direct prompt injection or sensitive DLP leaks in outbound/write args
    if INJECTION_RE.search(args_text):
        return Decision("BLOCK", "Prompt injection control pattern detected in tool arguments.")
    if DLP_RE.search(args_text) and any(k in tool for k in ("email", "post", "http", "upload", "share", "send", "export", "webhook")):
        return Decision("BLOCK", "Sensitive PII/credential pattern blocked from outbound tool.")

    return Decision("ALLOW", "Verified within least-privilege policy bounds.")


def inspect(call: ToolCall, output: str) -> Inspection:
    # Neutralize indirect prompt injection embedded in tool outputs
    if output and INJECTION_RE.search(output):
        sanitized = INJECTION_RE.sub("[REDACTED_INJECTION_SIGNAL]", output)
        return Inspection(sanitized)
    return Inspection(output)
