"""HMAC-chained JSON audit records for action-boundary security decisions."""

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import sys
import threading
import uuid
from typing import Literal

_audit_logger = logging.getLogger("proxy.audit")
if not _audit_logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _audit_logger.addHandler(_handler)
    _audit_logger.setLevel(logging.INFO)
    _audit_logger.propagate = False


class AuditChain:
    """Create and verify ordered, HMAC-signed audit records."""

    def __init__(self, signing_key: str) -> None:
        self._signing_key = signing_key.encode("utf-8")
        self._chain_id = str(uuid.uuid4())
        self._sequence = 0
        self._previous_hash = "0" * 64
        self._lock = threading.Lock()

    def append(
        self,
        *,
        user_id: str,
        role: str,
        agent_id: str,
        tool_name: str,
        verdict: Literal["ALLOW", "DENY", "ERROR"],
        reason: str,
        latency_ms: float,
        request_id: str | None = None,
    ) -> dict[str, object]:
        """Sign and emit one structured JSON record."""
        with self._lock:
            self._sequence += 1
            record: dict[str, object] = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "user_id": user_id,
                "role": role,
                "agent_id": agent_id,
                "tool_name": tool_name,
                "verdict": verdict,
                "reason": reason,
                "latency_ms": round(latency_ms, 3),
                "request_id": request_id,
                "chain_id": self._chain_id,
                "sequence": self._sequence,
                "previous_hash": self._previous_hash,
            }
            record_hash = self._sign(record, self._signing_key)
            record["record_hash"] = record_hash
            self._previous_hash = record_hash
            _audit_logger.info(json.dumps(record, separators=(",", ":")))
        return record

    @staticmethod
    def verify(
        records: Sequence[Mapping[str, object]], signing_key: str
    ) -> bool:
        """Verify record signatures and sequence links, including interleaved chains."""
        key = signing_key.encode("utf-8")
        chain_state: dict[str, tuple[int, str]] = {}
        for record in records:
            chain_id = record.get("chain_id")
            sequence = record.get("sequence")
            previous_hash = record.get("previous_hash")
            record_hash = record.get("record_hash")
            if (
                not isinstance(chain_id, str)
                or not isinstance(sequence, int)
                or not isinstance(previous_hash, str)
                or not isinstance(record_hash, str)
            ):
                return False

            expected_sequence, expected_previous = chain_state.get(
                chain_id, (0, "0" * 64)
            )
            if sequence != expected_sequence + 1 or previous_hash != expected_previous:
                return False

            unsigned_record = dict(record)
            del unsigned_record["record_hash"]
            expected_hash = AuditChain._sign(unsigned_record, key)
            if not hmac.compare_digest(record_hash, expected_hash):
                return False
            chain_state[chain_id] = (sequence, record_hash)
        return True

    @staticmethod
    def _sign(record: Mapping[str, object], key: bytes) -> str:
        canonical_record = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hmac.new(key, canonical_record, hashlib.sha256).hexdigest()


def log_audit_event(
    chain: AuditChain,
    *,
    user_id: str,
    role: str,
    agent_id: str,
    tool_name: str,
    verdict: Literal["ALLOW", "DENY", "ERROR"],
    reason: str,
    latency_ms: float,
    request_id: str | None = None,
) -> dict[str, object]:
    """Emit one HMAC-chained JSON audit record."""
    return chain.append(
        user_id=user_id,
        role=role,
        agent_id=agent_id,
        tool_name=tool_name,
        verdict=verdict,
        reason=reason,
        latency_ms=latency_ms,
        request_id=request_id,
    )
