"""Authoritative local SQLite WAL ledger, append-only JSONL journal, backups, and DB integrity gate.

Strictly local to the single execution node (outside Google Drive sync).
Never silently creates an empty production database.
"""
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json
import os
import sqlite3

from .clock import ControllableClock
from .crypto_ed25519 import canonical_json_bytes, sha256_bytes

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS work_orders (
  work_key                TEXT PRIMARY KEY,
  job_id                  TEXT NOT NULL,
  revision                INTEGER NOT NULL CHECK (revision >= 1),
  category                TEXT NOT NULL,
  protocol                TEXT NOT NULL,
  dispatch_filename       TEXT NOT NULL,
  dispatch_sha256         TEXT NOT NULL,
  deadline_utc            TEXT NOT NULL,
  state                   TEXT NOT NULL,
  reason_code             TEXT NOT NULL,
  claim_owner             TEXT,
  claimed_at_utc          TEXT,
  completed_at_utc        TEXT,
  worker_sha256           TEXT,
  actual_provider         TEXT,
  actual_model            TEXT,
  ack_published           INTEGER NOT NULL DEFAULT 0,
  local_result_sha256     TEXT,
  remote_drive_id         TEXT,
  remote_confirmed_utc    TEXT,
  coordinator_accepted_utc TEXT,
  is_historical           INTEGER NOT NULL DEFAULT 0,
  idle_covered            INTEGER NOT NULL DEFAULT 0,
  idle_proof_id           TEXT,
  UNIQUE (job_id, revision)
);

CREATE TABLE IF NOT EXISTS work_order_conflicts (
  conflict_id             TEXT PRIMARY KEY,
  job_id                  TEXT NOT NULL,
  revision                INTEGER NOT NULL,
  existing_work_key       TEXT,
  existing_state          TEXT,
  conflicting_filename    TEXT NOT NULL,
  conflicting_sha256      TEXT NOT NULL,
  reason_code             TEXT NOT NULL,
  detected_utc            TEXT NOT NULL,
  idle_covered            INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS review_threads (
  thread_id               TEXT NOT NULL,
  round                   INTEGER NOT NULL CHECK (round >= 0),
  sender                  TEXT NOT NULL CHECK (sender IN ('coordinator', 'mac_worker')),
  message_id              TEXT NOT NULL UNIQUE,
  in_reply_to             TEXT,
  parent_sha256           TEXT,
  payload_sha256          TEXT NOT NULL,
  auth_level              TEXT NOT NULL,
  disposition             TEXT NOT NULL,
  deadline_utc            TEXT NOT NULL,
  max_reviewer_rounds     INTEGER NOT NULL DEFAULT 2 CHECK (max_reviewer_rounds BETWEEN 1 AND 2),
  state                   TEXT NOT NULL,
  reason_code             TEXT NOT NULL,
  reviewer_role           TEXT,
  actual_provider         TEXT,
  actual_model            TEXT,
  is_gemini_review        INTEGER NOT NULL DEFAULT 0,
  prompt_tokens           INTEGER NOT NULL DEFAULT 0,
  completion_tokens       INTEGER NOT NULL DEFAULT 0,
  idle_covered            INTEGER NOT NULL DEFAULT 0,
  idle_proof_id           TEXT,
  PRIMARY KEY (thread_id, round, sender)
);

CREATE TABLE IF NOT EXISTS publication_outbox (
  outbox_id               TEXT PRIMARY KEY,
  entity_type             TEXT NOT NULL CHECK (entity_type IN ('work_order', 'work_conflict', 'review_turn', 'health', 'idle_proof', 'recovery')),
  entity_key              TEXT NOT NULL,
  artifact_type           TEXT NOT NULL,
  target_folder           TEXT NOT NULL,
  target_filename         TEXT NOT NULL,
  deadline_utc            TEXT,
  payload_sha256          TEXT NOT NULL,
  payload_json            TEXT NOT NULL,
  status                  TEXT NOT NULL CHECK (status IN (
                            'PENDING_LOCAL', 'LOCAL_WRITTEN', 'REMOTE_CONFIRMED',
                            'COORDINATOR_ACCEPTED', 'DOWNGRADED_LATE',
                            'CONFLICT_HELD', 'EXCEPTION_HELD'
                          )),
  attempts                INTEGER NOT NULL DEFAULT 0,
  last_error              TEXT,
  created_utc             TEXT NOT NULL,
  local_written_utc       TEXT,
  remote_drive_id         TEXT,
  remote_confirmed_utc    TEXT,
  coordinator_accepted_utc TEXT
);

CREATE TABLE IF NOT EXISTS idle_proofs (
  proof_id                TEXT PRIMARY KEY,
  target_filename         TEXT NOT NULL,
  covered_items_json      TEXT NOT NULL,
  payload_sha256          TEXT NOT NULL,
  status                  TEXT NOT NULL CHECK (status IN ('PENDING', 'PUBLISHED', 'FINALIZED')),
  created_utc             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS budget_ledger (
  day_utc                 TEXT NOT NULL,
  tier                    TEXT NOT NULL,
  scope_key               TEXT NOT NULL,
  calls_reserved          INTEGER NOT NULL DEFAULT 0,
  calls_completed         INTEGER NOT NULL DEFAULT 0,
  calls_ambiguous         INTEGER NOT NULL DEFAULT 0,
  tokens_reserved         INTEGER NOT NULL DEFAULT 0,
  tokens_actual_in        INTEGER NOT NULL DEFAULT 0,
  tokens_actual_out       INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day_utc, tier, scope_key)
);

CREATE TABLE IF NOT EXISTS meta_state (
  key                     TEXT PRIMARY KEY,
  value                   TEXT NOT NULL
);
"""

TERMINAL_WO_STATES = {
    "COMPLETED",
    "BLOCKED",
    "REJECTED",
    "EXPIRED",
    "EXPIRED_LATE_RESULT",
    "HELD_AMBIGUOUS",
    "HELD_CONFLICT",
    "HISTORICAL_COMPLETED",
    "HISTORICAL_FAILED_QC",
    "HISTORICAL_FAILED_LOGIC_QC",
    "HISTORICAL_BLOCKED_DISCREPANCY",
    "HISTORICAL_SUPERSEDED",
}

HISTORICAL_REQUIRED_JOBS = ["J001", "J002", "J003", "J004", "J005", "J006", "J007", "J008", "J009"]


class DBIntegrityError(RuntimeError):
    def __init__(self, reason_code: str, detail: str):
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code
        self.detail = detail


class LedgerDB:
    """Manages local SQLite WAL ledger, append-only event journal, sentinel, and rolling backups."""

    def __init__(self, state_dir: Path, clock: ControllableClock, require_historical_seed: bool = False):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        self.require_historical_seed = require_historical_seed

        self.db_path = self.state_dir / "queue.db"
        self.sentinel_path = self.state_dir / "db_initialized.json"
        self.journal_path = self.state_dir / "events.jsonl"
        self.backup_dir = self.state_dir / "backups"
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def initialize_explicit(self, seed_historical: bool = False) -> None:
        """Explicit administrative initialization (never called implicitly by production ticks)."""
        conn = self._connect()
        try:
            conn.executescript(SCHEMA_SQL)
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT OR IGNORE INTO meta_state(key, value) VALUES('high_water_event_seq', '0')")
            conn.execute("INSERT OR IGNORE INTO meta_state(key, value) VALUES('initialized_utc', ?)", (self.clock.now_iso(),))
            conn.execute("INSERT OR IGNORE INTO meta_state(key, value) VALUES('seed_applied', ?)", ("1" if seed_historical else "0",))
            conn.execute("COMMIT")
        finally:
            conn.close()

        if not self.journal_path.exists():
            self.journal_path.write_text("", encoding="utf-8")

        sentinel = {
            "schema": "kp_db_sentinel_v1",
            "initialized_utc": self.clock.now_iso(),
            "require_historical_seed": bool(seed_historical or self.require_historical_seed),
        }
        self.sentinel_path.write_text(json.dumps(sentinel, indent=2), encoding="utf-8")
        self.require_historical_seed = bool(seed_historical or self.require_historical_seed)

    def read_journal(self) -> List[dict]:
        if not self.journal_path.exists():
            return []
        out = []
        for idx, line in enumerate(self.journal_path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                out.append(json.loads(line))
            except Exception as exc:
                raise DBIntegrityError("JOURNAL_CORRUPT", f"line {idx}: {exc}")
        return out

    def append_event(self, event_type: str, entity_key: str, data: dict, conn: Optional[sqlite3.Connection] = None) -> int:
        """Append durable event to events.jsonl and update DB high-water sequence."""
        existing = self.read_journal()
        next_seq = (existing[-1]["seq"] + 1) if existing else 1
        prev_hash = existing[-1]["event_sha256"] if existing else ("0" * 64)
        body = {
            "seq": next_seq,
            "utc": self.clock.now_iso(),
            "event_type": event_type,
            "entity_key": entity_key,
            "prev_sha256": prev_hash,
            "data": data,
        }
        body["event_sha256"] = sha256_bytes(canonical_json_bytes(body))
        with self.journal_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(body, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())

        owns_conn = conn is None
        if owns_conn:
            conn = self._connect()
        try:
            conn.execute(
                "INSERT INTO meta_state(key, value) VALUES('high_water_event_seq', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(next_seq),),
            )
        finally:
            if owns_conn:
                conn.close()
        return next_seq

    def create_backup(self, tag: str = "auto") -> Tuple[Path, str]:
        """Event-driven online SQLite backup using sqlite3.backup() + SHA-256 verification."""
        ts_safe = self.clock.now_iso().replace(":", "").replace("-", "").replace(".", "")
        bak_path = self.backup_dir / f"queue-{ts_safe}-{tag}.sqlite"
        src = self._connect()
        dst = sqlite3.connect(str(bak_path))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        digest = sha256_bytes(bak_path.read_bytes())
        (bak_path.with_suffix(".sqlite.sha256")).write_text(digest + "\n", encoding="utf-8")
        # Keep rolling 14 backups
        baks = sorted(self.backup_dir.glob("queue-*.sqlite"))
        for old in baks[:-14]:
            old.unlink(missing_ok=True)
            old.with_suffix(".sqlite.sha256").unlink(missing_ok=True)
        return bak_path, digest

    def check_integrity(self, prod_mode: bool = True) -> dict:
        """Startup DB integrity gate (QC2-A). Raises DBIntegrityError on any defect."""
        sentinel_exists = self.sentinel_path.exists()
        db_exists = self.db_path.exists()
        journal_exists = self.journal_path.exists()
        backups = sorted(self.backup_dir.glob("queue-*.sqlite"))

        # Simultaneous DB + journal loss (even if sentinel deleted, backups or prod_mode catch it)
        if not db_exists and not journal_exists:
            if sentinel_exists or backups or prod_mode:
                raise DBIntegrityError("DB_AND_JOURNAL_MISSING", "Both queue.db and events.jsonl are missing; refusing silent initialization")

        if not db_exists:
            raise DBIntegrityError("DB_MISSING", "queue.db is missing in production/initialized state")

        if self.db_path.stat().st_size == 0:
            raise DBIntegrityError("DB_CORRUPT", "queue.db is 0 bytes")

        # SQLite integrity check
        try:
            conn = self._connect()
            try:
                qc = [r[0] for r in conn.execute("PRAGMA quick_check;").fetchall()]
                if qc != ["ok"]:
                    raise DBIntegrityError("DB_CORRUPT", f"PRAGMA quick_check failed: {qc}")
                ic = [r[0] for r in conn.execute("PRAGMA integrity_check;").fetchall()]
                if ic != ["ok"]:
                    raise DBIntegrityError("DB_CORRUPT", f"PRAGMA integrity_check failed: {ic}")
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                required_tables = {"work_orders", "work_order_conflicts", "review_threads", "publication_outbox", "idle_proofs", "budget_ledger", "meta_state"}
                if not required_tables.issubset(tables):
                    raise DBIntegrityError("DB_CORRUPT", f"missing required tables: {sorted(required_tables - tables)}")

                row = conn.execute("SELECT value FROM meta_state WHERE key='high_water_event_seq'").fetchone()
                db_seq = int(row["value"]) if row else 0
                wo_count = conn.execute("SELECT COUNT(*) FROM work_orders").fetchone()[0]
                seed_row = conn.execute("SELECT value FROM meta_state WHERE key='seed_applied'").fetchone()
                seed_applied = (seed_row and seed_row["value"] == "1")

                if not journal_exists:
                    if db_seq > 0 or wo_count > 0 or sentinel_exists:
                        raise DBIntegrityError("JOURNAL_MISSING", "events.jsonl missing while DB/sentinel indicates prior state")
                else:
                    events = self.read_journal()
                    # Verify hash chain in journal
                    prev = "0" * 64
                    for ev in events:
                        expected_prev = ev.get("prev_sha256")
                        if expected_prev != prev:
                            raise DBIntegrityError("JOURNAL_CORRUPT", f"hash chain broken at seq {ev.get('seq')}")
                        saved = ev.get("event_sha256")
                        check_body = {k: v for k, v in ev.items() if k != "event_sha256"}
                        if sha256_bytes(canonical_json_bytes(check_body)) != saved:
                            raise DBIntegrityError("JOURNAL_CORRUPT", f"event_sha256 mismatch at seq {ev.get('seq')}")
                        prev = saved
                    j_seq = events[-1]["seq"] if events else 0
                    if j_seq > db_seq:
                        raise DBIntegrityError("DB_RECONCILIATION_MISMATCH", f"DB high_water_event_seq={db_seq} lags events.jsonl seq={j_seq}")

                need_seed = self.require_historical_seed or seed_applied
                if sentinel_exists:
                    try:
                        s_obj = json.loads(self.sentinel_path.read_text(encoding="utf-8"))
                        if s_obj.get("require_historical_seed"):
                            need_seed = True
                    except Exception:
                        raise DBIntegrityError("SENTINEL_CORRUPT", "db_initialized.json unreadable")
                if need_seed:
                    present = {r[0] for r in conn.execute("SELECT job_id FROM work_orders WHERE is_historical=1").fetchall()}
                    missing_hist = [j for j in HISTORICAL_REQUIRED_JOBS if j not in present]
                    if missing_hist:
                        raise DBIntegrityError("HISTORICAL_SEED_MISSING", f"Missing historical seed records: {missing_hist}")
                return {"status": "OK", "db_seq": db_seq, "work_orders": wo_count}
            finally:
                conn.close()
        except DBIntegrityError:
            raise
        except sqlite3.DatabaseError as exc:
            raise DBIntegrityError("DB_CORRUPT", f"SQLite error: {exc}")

    def connect(self) -> sqlite3.Connection:
        return self._connect()
