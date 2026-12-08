"""Tamper-evident append-only SHA-256 hash-chained JSON Lines audit trail + Verification CLI."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from typing import Any, Dict, Tuple

GENESIS_HASH = "0" * 64


def _canonical_json(record: Dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_hash(prev_hash: str, payload: Dict[str, Any]) -> str:
    material = f"{prev_hash}|{_canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class AuditLogger:
    def __init__(self, log_path: str):
        self.log_path = log_path
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
        self._seq, self._last_hash = self._recover_chain_state()

    def _recover_chain_state(self) -> Tuple[int, str]:
        if not os.path.exists(self.log_path) or os.path.getsize(self.log_path) == 0:
            return 0, GENESIS_HASH
        seq = 0
        last_hash = GENESIS_HASH
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                entry = json.loads(line)
                seq = entry.get("seq", seq + 1)
                last_hash = entry.get("record_hash", last_hash)
        return seq, last_hash

    def append(self, event: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._seq += 1
            payload = {
                "seq": self._seq,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                **event,
            }
            record_hash = _compute_hash(self._last_hash, payload)
            full_record = {
                **payload,
                "prev_hash": self._last_hash,
                "record_hash": record_hash,
            }
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(_canonical_json(full_record) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self._last_hash = record_hash
            return full_record


def verify_audit_log(log_path: str) -> Tuple[bool, str, int]:
    """Verify hash chain continuity, sequence monotonicity, and record integrity.

    Detects:
      - Field modifications (hash mismatch)
      - Record insertions (prev_hash/seq break)
      - Record deletions (seq gap / prev_hash break)
      - Record reordering (seq and prev_hash break)
    """
    if not os.path.exists(log_path):
        return False, f"Audit log not found: {log_path}", 0

    expected_prev = GENESIS_HASH
    expected_seq = 1
    count = 0

    with open(log_path, "r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                entry = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                return False, f"Line {line_no}: Malformed JSON ({exc})", count

            if entry.get("seq") != expected_seq:
                return False, f"Line {line_no}: Sequence tamper detected (expected seq={expected_seq}, got {entry.get('seq')})", count

            if entry.get("prev_hash") != expected_prev:
                return False, f"Line {line_no}: Hash chain broken (prev_hash mismatch -> possible deletion/insertion/reordering)", count

            recorded_hash = entry.get("record_hash")
            payload = {k: v for k, v in entry.items() if k not in ("prev_hash", "record_hash")}
            recomputed = _compute_hash(expected_prev, payload)
            if recorded_hash != recomputed:
                return False, f"Line {line_no}: Record integrity failure (record_hash mismatch -> field modification detected)", count

            expected_prev = recorded_hash
            expected_seq += 1
            count += 1

    return True, f"AUDIT INTEGRITY VERIFIED: {count} records intact.", count


def main() -> None:
    if len(sys.argv) < 3 or sys.argv[1] != "verify":
        print("Usage: python -m broker.audit verify <path_to_audit.jsonl>")
        sys.exit(2)
    ok, message, _ = verify_audit_log(sys.argv[2])
    print(message)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
