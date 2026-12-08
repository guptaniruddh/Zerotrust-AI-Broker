# ZeroTrust AI: Inline MCP Security Broker

Open-source inline security broker for **Techfest IIT Bombay × Zscaler (2026–27): ZeroTrust AI — Securing the Agentic Enterprise**.

## Overview
This broker sits inline between autonomous enterprise AI agents (Finance, HR, Cloud Operations, Security Investigator, Customer Support) and their MCP tool servers to enforce:
1. **Per-Agent Least-Privilege Access** via hot-reloadable YAML policies (`policies/acme_global_policy.yaml`).
2. **Real-Time Threat Detection** for direct/indirect prompt injection, sensitive data exfiltration (DLP/egress/entropy), and tool abuse.
3. **4-Tier Zero Trust Decisions** (`ALLOW`, `ALLOW_WITH_MONITORING`, `STEP_UP_VALIDATION`, `BLOCK`) with plain-language explanations and remediation guidance.
4. **Tamper-Evident Forensic Audit Trail** using append-only SHA-256 hash-chained JSON Lines (`logs/audit.jsonl`) with a standalone verification CLI.

## Quickstart (Single-Command Demo)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
chmod +x scripts/demo.sh
./scripts/demo.sh
```

## Docker Build & Run (CPU-Only, Air-Gapped Compliant)
```bash
docker build -t zerotrust-ai-broker:latest .
docker run --rm --network none -p 8080:8080 zerotrust-ai-broker:latest
```

## Audit Log Verification CLI
```bash
python3 -m broker.audit verify logs/audit.jsonl
```

## Integrating with Sentinel Sandbox
1. Download the Sentinel Sandbox kit from the competition problem statement.
2. Map `UPSTREAM_MCP_URL` and any Sentinel Sandbox MCP transport adapter hooks in `broker/main.py` to match the sandbox's `Dockerfile.broker` contract.
3. Run the Bronze Milestone and full evaluation suites:
```bash
sentinel check --suite bronze
sentinel audit test
sentinel check --mode replay
sentinel check --mode live
```

## License
Released under the [MIT License](LICENSE).
