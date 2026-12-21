"""HMAC-chained JSON audit records with optional SQLite durability."""

from collections.abc import Mapping, Sequence
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import sqlite3
import sys
import threading
import uuid
from pathlib import Path
from typing import Literal

_audit_logger = logging.getLogger("proxy.audit")
if not _audit_logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _audit_logger.addHandler(_handler)
    _audit_logger.setLevel(logging.INFO)
    _audit_logger.propagate = False


class AuditChain:
    """Create and verify ordered HMAC records, optionally persisted in SQLite.

    SQLite mode commits each record and its head checkpoint in one transaction.
    A corrupt or incomplete database fails closed during initialization.
    """

    def __init__(self, signing_key: str, database_path: str | Path | None = None) -> None:
        self._signing_key = signing_key.encode("utf-8")
        self._database_path = Path(database_path) if database_path is not None else None
        self._lock = threading.Lock()
        self._chain_id = str(uuid.uuid4())
        self._sequence = 0
        self._previous_hash = "0" * 64
        if self._database_path is not None:
            self._database_path.parent.mkdir(parents=True, exist_ok=True)
            self._initialize_database()

    def _connect(self) -> sqlite3.Connection:
        if self._database_path is None:
            raise RuntimeError("SQLite audit storage is not configured.")
        connection = sqlite3.connect(self._database_path, timeout=10.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize_database(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_metadata (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    chain_id TEXT NOT NULL,
                    head_sequence INTEGER NOT NULL,
                    head_hash TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_records (
                    sequence INTEGER PRIMARY KEY,
                    chain_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    record_hash TEXT NOT NULL UNIQUE
                )
                """
            )
            connection.execute(
                """
                INSERT OR IGNORE INTO audit_metadata
                    (singleton, chain_id, head_sequence, head_hash)
                VALUES (1, ?, 0, ?)
                """,
                (self._chain_id, "0" * 64),
            )
            metadata = connection.execute(
                "SELECT chain_id, head_sequence, head_hash FROM audit_metadata WHERE singleton = 1"
            ).fetchone()
            rows = connection.execute(
                "SELECT record_json FROM audit_records ORDER BY sequence"
            ).fetchall()
            connection.commit()

        records = [json.loads(row["record_json"]) for row in rows]
        if not self.verify(records, self._signing_key.decode("utf-8")):
            raise RuntimeError("Audit database integrity verification failed; refusing to append.")
        expected_sequence = len(records)
        expected_hash = str(records[-1]["record_hash"]) if records else "0" * 64
        if (
            metadata is None
            or metadata["head_sequence"] != expected_sequence
            or metadata["head_hash"] != expected_hash
            or (records and metadata["chain_id"] != records[0]["chain_id"])
        ):
            raise RuntimeError("Audit database head checkpoint mismatch; refusing to append.")
        self._chain_id = str(metadata["chain_id"])
        self._sequence = expected_sequence
        self._previous_hash = expected_hash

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
            if self._database_path is None:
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
            else:
                record = self._append_persisted(
                    user_id=user_id,
                    role=role,
                    agent_id=agent_id,
                    tool_name=tool_name,
                    verdict=verdict,
                    reason=reason,
                    latency_ms=latency_ms,
                    request_id=request_id,
                )
        _audit_logger.info(json.dumps(record, separators=(",", ":")))
        return record

    def _append_persisted(
        self,
        *,
        user_id: str,
        role: str,
        agent_id: str,
        tool_name: str,
        verdict: Literal["ALLOW", "DENY", "ERROR"],
        reason: str,
        latency_ms: float,
        request_id: str | None,
    ) -> dict[str, object]:
        """Append under a SQLite write lock and atomically advance the checkpoint."""
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            metadata = connection.execute(
                "SELECT chain_id, head_sequence, head_hash FROM audit_metadata WHERE singleton = 1"
            ).fetchone()
            if metadata is None:
                raise RuntimeError("Audit metadata is missing; refusing to append.")
            sequence = int(metadata["head_sequence"]) + 1
            previous_hash = str(metadata["head_hash"])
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
                "chain_id": str(metadata["chain_id"]),
                "sequence": sequence,
                "previous_hash": previous_hash,
            }
            record_hash = self._sign(record, self._signing_key)
            record["record_hash"] = record_hash
            encoded = json.dumps(record, separators=(",", ":"), ensure_ascii=False)
            connection.execute(
                "INSERT INTO audit_records (sequence, chain_id, record_json, record_hash) VALUES (?, ?, ?, ?)",
                (sequence, record["chain_id"], encoded, record_hash),
            )
            connection.execute(
                "UPDATE audit_metadata SET head_sequence = ?, head_hash = ? WHERE singleton = 1",
                (sequence, record_hash),
            )
            connection.commit()
        self._chain_id = str(record["chain_id"])
        self._sequence = sequence
        self._previous_hash = record_hash
        return record

    def read_records(self) -> list[dict[str, object]]:
        """Return persisted records in sequence order; unavailable in memory-only mode."""
        if self._database_path is None:
            raise RuntimeError("Persistent audit storage is not configured.")
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT record_json FROM audit_records ORDER BY sequence"
            ).fetchall()
        return [json.loads(row["record_json"]) for row in rows]

    def verify_persisted(self) -> bool:
        """Verify record signatures, links, and the durable head checkpoint."""
        if self._database_path is None:
            return False
        records = self.read_records()
        if not self.verify(records, self._signing_key.decode("utf-8")):
            return False
        with self._connect() as connection:
            metadata = connection.execute(
                "SELECT chain_id, head_sequence, head_hash FROM audit_metadata WHERE singleton = 1"
            ).fetchone()
        expected_hash = str(records[-1]["record_hash"]) if records else "0" * 64
        return bool(
            metadata is not None
            and metadata["head_sequence"] == len(records)
            and metadata["head_hash"] == expected_hash
            and (not records or metadata["chain_id"] == records[0]["chain_id"])
        )

    @staticmethod
    def verify(
        records: Sequence[Mapping[str, object]], signing_key: str
    ) -> bool:
        """Verify signatures and sequence links, including interleaved chains."""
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
                or isinstance(sequence, bool)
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
