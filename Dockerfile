FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BROKER_HOST=0.0.0.0 \
    BROKER_PORT=8080 \
    POLICY_PATH=/app/policies/acme_global_policy.yaml \
    AUDIT_LOG_PATH=/app/logs/audit.jsonl \
    UPSTREAM_MCP_URL=http://localhost:9000

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY broker/ ./broker/
COPY policies/ ./policies/
COPY scripts/ ./scripts/

RUN mkdir -p /app/logs && useradd -m brokeruser && chown -R brokeruser:brokeruser /app
USER brokeruser

EXPOSE 8080

CMD ["uvicorn", "broker.main:app", "--host", "0.0.0.0", "--port", "8080"]
