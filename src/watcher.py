"""Plan 46 R2 Offline Prototype Watcher.

Implements all Stage 1-2 requirements and Coordinator QC R2 corrections:
- Single-host fcntl.flock + SQLite WAL BEGIN IMMEDIATE atomic claims (rowcount==1)
- Group all candidate files by execution identity (job_id, revision) BEFORE claiming
- Non-starvation, validated backlog persistence across ticks/restarts, prior terminal outcome preservation on conflicts
- 4-stage publication lifecycle: local creation -> local write (O_EXCL) -> remote confirmation -> coordinator acceptance
- 3 local + 1 remote deadline gates (strictly < deadline_utc; exact equality == EXPIRED/LATE)
- Sleep / wall-clock jump detection; LateAudit.json (accepted=false, retry=0)
- Crash-safe, idempotent LocalIdleProof + zero-churn Mac-Health-Snapshot.json
- Strict engineering_review_v1 JSON protocol (2 reviewer rounds max, terminal disposition at cap, reviewer identity enforcement, Ed25519 signing)
- Legacy fallback firewall, pre-call call+token budget reservation, cloud inference hard-disabled
"""
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
import fcntl
import json
import os
import re
import secrets

from .clock import ControllableClock, parse_utc
from .crypto_ed25519 import (
    canonical_json_bytes,
    sha256_bytes,
    sign_envelope,
    strict_json_loads,
    verify_envelope_signature,
)
from .fake_model import (
    JOB_ID_RE,
    FakeModelAdapter,
    ModelTimeoutError,
    ModelUnavailableError,
    SimulatedCrashError,
    compute_purchase_decision,
    evaluate_rfq,
    reconcile_purchase,
    validate_rfq_payload,
)
from .ledger_db import DBIntegrityError, LedgerDB, TERMINAL_WO_STATES
from .sim_drive import SimulatedDrive

MAX_ENVELOPE_BYTES = 32768
MAX_PROTOTYPE_REVIEWER_ROUNDS = 2
THREAD_ID_RE = re.compile(r"^\d{8}-\d{4}-\d{2}$")
DISPATCH_NAME_RE = re.compile(r"^([A-Za-z0-9_-]+)-r(\d+)-([A-Za-z0-9_-]+)-Dispatch(?: \(conflict-\d+\))?\.json$")
REVIEW_NAME_RE = re.compile(r"^Review-(\d{8}-\d{4}-\d{2})-r(\d+)-(coordinator|mac_worker)(?: \(conflict-\d+\))?\.json$")


class Plan46Watcher:
    """Isolated offline watcher implementing Plan 46 R2 + R2 QC corrections."""

    def __init__(
        self,
        state_dir: Path,
        drive: SimulatedDrive,
        clock: ControllableClock,
        model: FakeModelAdapter,
        mac_signing_seed: bytes,
        mac_key_id: str = "sim-mac-key-2026",
        coordinator_public_key: Optional[bytes] = None,
        coordinator_key_id: str = "sim-coord-key-2026",
        require_coordinator_sig: bool = False,
        authorized_threads: Optional[Dict[str, dict]] = None,
        daily_call_cap: int = 20,
        daily_token_cap: int = 100000,
        per_thread_call_cap: int = 2,
        per_thread_token_cap: int = 40000,
        safety_margin_sec: float = 0.0,
        require_historical_seed: bool = False,
        prod_mode: bool = True,
    ):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.drive = drive
        self.clock = clock
        self.model = model
        self.ledger = LedgerDB(self.state_dir, clock, require_historical_seed=require_historical_seed)
        self.prod_mode = prod_mode

        # Disposable synthetic auth fixtures (never production credentials)
        self.mac_signing_seed = mac_signing_seed
        self.mac_key_id = mac_key_id
        self.coordinator_public_key = coordinator_public_key
        self.coordinator_key_id = coordinator_key_id
        self.require_coordinator_sig = require_coordinator_sig
        self.authorized_threads: Dict[str, dict] = dict(authorized_threads or {})

        # Hard resource limits (cloud permanently disabled)
        self.cloud_inference_enabled: bool = False
        self.legacy_cloud_pickup_enabled: bool = False
        self.daily_call_cap = daily_call_cap
        self.daily_token_cap = daily_token_cap
        self.per_thread_call_cap = per_thread_call_cap
        self.per_thread_token_cap = per_thread_token_cap
        self.safety_margin_sec = safety_margin_sec

        # Counters & observability
        self.legacy_fallback_calls: int = 0
        self.tick_logs: List[dict] = []
        self.exception_logs: List[dict] = []

        # Fault-injection hooks for Stage 2 crash testing
        self.crash_point: Optional[str] = None
        self.crash_artifact_type: Optional[str] = None
        self.partial_write_bytes: Optional[int] = None
        self.partial_write_artifact_type: Optional[str] = None
        self.simulate_clock_jump_during_exec: Optional[float] = None
        self.skip_remote_confirm_in_tick: bool = False

    def _lock_path(self) -> Path:
        return self.state_dir / "runner.lock"

    def _trigger_crash(self, point: str, artifact_type: Optional[str] = None) -> None:
        if self.crash_point == point:
            if self.crash_artifact_type is not None and artifact_type != self.crash_artifact_type:
                return
            self.crash_point = None
            self.crash_artifact_type = None
            raise SimulatedCrashError(f"SIMULATED_CRASH_AT_{point}")

    def _is_expired(self, deadline_utc: str, margin_sec: float = 0.0) -> bool:
        """Exact deadline rule: timely iff (now + margin) < deadline_utc.
        At exact equality (now == deadline_utc), fail-closed as EXPIRED/LATE."""
        dl = parse_utc(deadline_utc)
        now = self.clock.now_utc()
        if margin_sec > 0:
            import datetime as dt
            return (now + dt.timedelta(seconds=margin_sec)) >= dl
        return now >= dl

    # --- Outbox & Publication Engine (Section 2B) ---

    def _enqueue_outbox(
        self,
        conn,
        entity_type: str,
        entity_key: str,
        artifact_type: str,
        target_folder: str,
        target_filename: str,
        payload_obj: dict,
        deadline_utc: Optional[str] = None,
        sign_with_mac_key: bool = False,
    ) -> Tuple[str, str]:
        if sign_with_mac_key:
            payload_obj = sign_envelope(payload_obj, self.mac_signing_seed, self.mac_key_id)
        payload_json = json.dumps(payload_obj, indent=2, sort_keys=True)
        payload_sha = sha256_bytes(payload_json.encode("utf-8"))
        outbox_id = f"obx-{entity_type}-{entity_key}-{artifact_type}-{payload_sha[:12]}"
        conn.execute(
            """
            INSERT OR IGNORE INTO publication_outbox(
              outbox_id, entity_type, entity_key, artifact_type, target_folder, target_filename,
              deadline_utc, payload_sha256, payload_json, status, attempts, created_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_LOCAL', 0, ?)
            """,
            (
                outbox_id,
                entity_type,
                entity_key,
                artifact_type,
                target_folder,
                target_filename,
                deadline_utc,
                payload_sha,
                payload_json,
                self.clock.now_iso(),
            ),
        )
        return outbox_id, payload_sha

    def _process_outbox(self, conn) -> dict:
        """Process all PENDING_LOCAL and LOCAL_WRITTEN outbox rows without repeating inference."""
        summary = {"local_written": 0, "remote_confirmed": 0, "downgraded_late": 0, "conflicts": 0, "exceptions": 0}
        rows = conn.execute(
            "SELECT * FROM publication_outbox WHERE status IN ('PENDING_LOCAL', 'LOCAL_WRITTEN') ORDER BY created_utc ASC, outbox_id ASC"
        ).fetchall()

        for row in rows:
            oid = row["outbox_id"]
            folder_key = row["target_folder"]
            filename = row["target_filename"]
            expected_sha = row["payload_sha256"]
            payload_bytes = row["payload_json"].encode("utf-8")
            artifact_type = row["artifact_type"]
            entity_type = row["entity_type"]
            entity_key = row["entity_key"]
            deadline_utc = row["deadline_utc"]

            # Gate 3 & Gate 4: Pre-publication and late-remote-delivery deadline enforcement
            if artifact_type in ("Result", "ReviewReply") and deadline_utc and self._is_expired(deadline_utc):
                late_reason = "DEADLINE_EXCEEDED_PRE_PUB"
                late_extra = {}
                if row["status"] == "LOCAL_WRITTEN":
                    r_status, r_rec, _ = self.drive.confirm_remote_delivery(folder_key, filename, expected_sha)
                    if r_status == "CONFIRMED" and r_rec is not None:
                        if not self._is_expired_at(r_rec.created_utc, deadline_utc):
                            conn.execute(
                                "UPDATE publication_outbox SET status='REMOTE_CONFIRMED', remote_drive_id=?, remote_confirmed_utc=? WHERE outbox_id=?",
                                (r_rec.drive_id, r_rec.created_utc, oid),
                            )
                            if entity_type == "work_order":
                                conn.execute(
                                    "UPDATE work_orders SET state='COMPLETED', reason_code='OK', remote_drive_id=?, remote_confirmed_utc=?, completed_at_utc=? WHERE work_key=?",
                                    (r_rec.drive_id, r_rec.created_utc, self.clock.now_iso(), entity_key),
                                )
                            summary["remote_confirmed"] += 1
                            continue
                        # Remote delivery DID arrive, but at or after deadline_utc (Gate 4 late delivery!)
                        late_reason = "DEADLINE_EXCEEDED_REMOTE_DELIVERY"
                        late_extra = {"remote_drive_id": r_rec.drive_id, "remote_created_utc": r_rec.created_utc}

                # Downgrade to LateAudit.json (accepted=false), zero repeat inference!
                late_obj = {
                    "schema": "late_audit_v1",
                    "entity_type": entity_type,
                    "entity_key": entity_key,
                    "accepted": False,
                    "reason_code": late_reason,
                    "deadline_utc": deadline_utc,
                    "observed_utc": self.clock.now_iso(),
                    "original_payload_sha256": expected_sha,
                    "original_target_filename": filename,
                    "original_payload": json.loads(row["payload_json"]),
                    **late_extra,
                }
                late_name = f"{entity_key}-LateAudit.json"
                conn.execute(
                    "UPDATE publication_outbox SET status='DOWNGRADED_LATE', remote_drive_id=?, remote_confirmed_utc=?, last_error=? WHERE outbox_id=?",
                    (late_extra.get("remote_drive_id"), late_extra.get("remote_created_utc"), late_reason, oid),
                )
                if entity_type == "work_order":
                    conn.execute(
                        "UPDATE work_orders SET state='EXPIRED_LATE_RESULT', reason_code=?, remote_drive_id=?, remote_confirmed_utc=?, completed_at_utc=? WHERE work_key=?",
                        (late_reason, late_extra.get("remote_drive_id"), late_extra.get("remote_created_utc"), self.clock.now_iso(), entity_key),
                    )
                elif entity_type == "review_turn":
                    t_id, rnd, snd = entity_key.split("|")
                    conn.execute(
                        "UPDATE review_threads SET state='EXPIRED_LATE_RESULT', reason_code=? WHERE thread_id=? AND round=? AND sender=?",
                        (late_reason, t_id, int(rnd), snd),
                    )
                self._enqueue_outbox(conn, entity_type, entity_key, "LateAudit", "outputs", late_name, late_obj, deadline_utc=None, sign_with_mac_key=True)
                self.ledger.append_event("OUTBOX_DOWNGRADED_LATE", entity_key, {"outbox_id": oid, "late_file": late_name, "reason_code": late_reason}, conn=conn)
                summary["downgraded_late"] += 1
                continue

            # Stage 1 -> Stage 2: Local filesystem non-clobbering write (O_EXCL)
            if row["status"] == "PENDING_LOCAL":
                target_path = self.drive.local_folder_path(folder_key) / filename
                overwrite_snap = artifact_type == "HealthSnapshot"

                if not overwrite_snap and target_path.exists():
                    existing_sha = sha256_bytes(target_path.read_bytes())
                    if existing_sha == expected_sha:
                        # Idempotent reconciliation: local file already matches our exact digest!
                        conn.execute(
                            "UPDATE publication_outbox SET status='LOCAL_WRITTEN', local_written_utc=?, attempts=attempts+1 WHERE outbox_id=?",
                            (self.clock.now_iso(), oid),
                        )
                        if artifact_type == "IdleProof":
                            self._finalize_idle_proof_after_local_write(conn, entity_key)
                        summary["local_written"] += 1
                    else:
                        # Conflicting or partial existing local bytes -> NEVER clobber!
                        reason = "LOCAL_PARTIAL_OR_CONFLICT_BYTES"
                        conn.execute(
                            "UPDATE publication_outbox SET status='CONFLICT_HELD', last_error=?, attempts=attempts+1 WHERE outbox_id=?",
                            (reason, oid),
                        )
                        if entity_type == "work_order":
                            conn.execute(
                                "UPDATE work_orders SET state='HELD_CONFLICT', reason_code='DRIVE_WRITE_CONFLICT' WHERE work_key=?",
                                (entity_key,),
                            )
                        self.exception_logs.append({"utc": self.clock.now_iso(), "event": "OUTBOX_CONFLICT", "outbox_id": oid, "reason": reason})
                        self.ledger.append_event("OUTBOX_CONFLICT_HELD", entity_key, {"outbox_id": oid, "existing_sha": existing_sha, "expected_sha": expected_sha}, conn=conn)
                        summary["conflicts"] += 1
                        continue
                else:
                    # Fault injection: crash before local write
                    self._trigger_crash("before_local_write", artifact_type=artifact_type)
                    if (
                        self.partial_write_bytes is not None
                        and not overwrite_snap
                        and (self.partial_write_artifact_type is None or self.partial_write_artifact_type == artifact_type)
                    ):
                        keep = self.partial_write_bytes
                        self.partial_write_bytes = None
                        self.partial_write_artifact_type = None
                        self.drive.local_write_partial_crash(folder_key, filename, payload_bytes, keep)
                        raise SimulatedCrashError("SIMULATED_CRASH_DURING_PARTIAL_LOCAL_WRITE")

                    self.drive.local_write_excl(folder_key, filename, payload_bytes, overwrite_snapshot=overwrite_snap)
                    # Fault injection: crash AFTER local write BEFORE local confirmation in SQLite!
                    if artifact_type == "IdleProof":
                        self._trigger_crash("during_idle_proof_pub", artifact_type=artifact_type)
                    self._trigger_crash("after_local_write_before_confirm", artifact_type=artifact_type)

                    conn.execute(
                        "UPDATE publication_outbox SET status='LOCAL_WRITTEN', local_written_utc=?, attempts=attempts+1 WHERE outbox_id=?",
                        (self.clock.now_iso(), oid),
                    )
                    if entity_type == "work_order" and artifact_type == "ACK":
                        conn.execute("UPDATE work_orders SET ack_published=1 WHERE work_key=?", (entity_key,))
                    if artifact_type == "IdleProof":
                        self._finalize_idle_proof_after_local_write(conn, entity_key)
                    summary["local_written"] += 1

            # Stage 2 -> Stage 3: Independent Remote Drive confirmation
            if not self.skip_remote_confirm_in_tick:
                cur_status = conn.execute("SELECT status FROM publication_outbox WHERE outbox_id=?", (oid,)).fetchone()["status"]
                if cur_status == "LOCAL_WRITTEN":
                    r_status, r_rec, r_detail = self.drive.confirm_remote_delivery(folder_key, filename, expected_sha)
                    if r_status == "CONFIRMED" and r_rec is not None:
                        # Check Gate 4 if this is a deadline-bound artifact whose remote delivery landed late!
                        if artifact_type in ("Result", "ReviewReply") and deadline_utc and self._is_expired_at(r_rec.created_utc, deadline_utc):
                            late_obj = {
                                "schema": "late_audit_v1",
                                "entity_type": entity_type,
                                "entity_key": entity_key,
                                "accepted": False,
                                "reason_code": "DEADLINE_EXCEEDED_REMOTE_DELIVERY",
                                "deadline_utc": deadline_utc,
                                "remote_created_utc": r_rec.created_utc,
                                "remote_drive_id": r_rec.drive_id,
                                "original_payload_sha256": expected_sha,
                            }
                            late_name = f"{entity_key}-LateAudit.json"
                            conn.execute(
                                "UPDATE publication_outbox SET status='DOWNGRADED_LATE', remote_drive_id=?, remote_confirmed_utc=?, last_error='DEADLINE_EXCEEDED_REMOTE_DELIVERY' WHERE outbox_id=?",
                                (r_rec.drive_id, r_rec.created_utc, oid),
                            )
                            if entity_type == "work_order":
                                conn.execute(
                                    "UPDATE work_orders SET state='EXPIRED_LATE_RESULT', reason_code='DEADLINE_EXCEEDED_REMOTE_DELIVERY', remote_drive_id=?, remote_confirmed_utc=?, completed_at_utc=? WHERE work_key=?",
                                    (r_rec.drive_id, r_rec.created_utc, self.clock.now_iso(), entity_key),
                                )
                            self._enqueue_outbox(conn, entity_type, entity_key, "LateAudit", "outputs", late_name, late_obj, deadline_utc=None, sign_with_mac_key=True)
                            summary["downgraded_late"] += 1
                            continue

                        conn.execute(
                            "UPDATE publication_outbox SET status='REMOTE_CONFIRMED', remote_drive_id=?, remote_confirmed_utc=? WHERE outbox_id=?",
                            (r_rec.drive_id, r_rec.created_utc, oid),
                        )
                        if entity_type == "work_order" and artifact_type in ("Result", "Blocked"):
                            final_state = "BLOCKED" if artifact_type == "Blocked" else "COMPLETED"
                            final_rc = "MODEL_DISCREPANCY" if artifact_type == "Blocked" else "OK"
                            conn.execute(
                                "UPDATE work_orders SET state=?, reason_code=?, remote_drive_id=?, remote_confirmed_utc=?, completed_at_utc=? WHERE work_key=?",
                                (final_state, final_rc, r_rec.drive_id, r_rec.created_utc, self.clock.now_iso(), entity_key),
                            )
                        elif entity_type == "review_turn" and artifact_type == "ReviewReply":
                            t_id, rnd, snd = entity_key.split("|")
                            conn.execute(
                                "UPDATE review_threads SET state='COMPLETED', reason_code='OK' WHERE thread_id=? AND round=? AND sender=?",
                                (t_id, int(rnd), snd),
                            )
                        summary["remote_confirmed"] += 1
                    elif r_status in ("CONFLICT_DUPLICATE_IDS", "CORRUPT_OR_PARTIAL"):
                        conn.execute(
                            "UPDATE publication_outbox SET status='EXCEPTION_HELD', last_error=? WHERE outbox_id=?",
                            (r_detail, oid),
                        )
                        if entity_type == "work_order":
                            conn.execute(
                                "UPDATE work_orders SET state='HELD_CONFLICT', reason_code=? WHERE work_key=?",
                                (r_status, entity_key),
                            )
                        self.exception_logs.append({"utc": self.clock.now_iso(), "event": "REMOTE_DELIVERY_EXCEPTION", "outbox_id": oid, "detail": r_detail})
                        self.ledger.append_event("REMOTE_DELIVERY_EXCEPTION", entity_key, {"outbox_id": oid, "detail": r_detail}, conn=conn)
                        summary["exceptions"] += 1
                    # else PENDING (not yet synced remotely) -> stays LOCAL_WRITTEN until sync completes

        # Flush any newly enqueued LateAudit rows created by Gate 3/4 downgrades in this pass
        if summary["downgraded_late"] > 0:
            sub = self._process_outbox(conn)
            for k in summary:
                summary[k] += sub[k]

        return summary

    def _is_expired_at(self, observed_utc: str, deadline_utc: str) -> bool:
        return parse_utc(observed_utc) >= parse_utc(deadline_utc)

    def _finalize_idle_proof_after_local_write(self, conn, proof_id: str) -> None:
        row = conn.execute("SELECT covered_items_json, status FROM idle_proofs WHERE proof_id=?", (proof_id,)).fetchone()
        if not row or row["status"] == "FINALIZED":
            return
        covered = json.loads(row["covered_items_json"])
        for item in covered:
            etype = item["entity_type"]
            ekey = item["entity_key"]
            if etype == "work_order":
                conn.execute("UPDATE work_orders SET idle_covered=1, idle_proof_id=? WHERE work_key=?", (proof_id, ekey))
            elif etype == "work_conflict":
                conn.execute("UPDATE work_order_conflicts SET idle_covered=1 WHERE conflict_id=?", (ekey,))
            elif etype == "review_turn":
                t_id, rnd, snd = ekey.split("|")
                conn.execute("UPDATE review_threads SET idle_covered=1, idle_proof_id=? WHERE thread_id=? AND round=? AND sender=?", (proof_id, t_id, int(rnd), snd))
        conn.execute("UPDATE idle_proofs SET status='FINALIZED' WHERE proof_id=?", (proof_id,))
        self.ledger.append_event("IDLE_PROOF_FINALIZED", proof_id, {"covered_count": len(covered)}, conn=conn)

    # --- Pre-Call Budget Controls (Section 2G) ---

    def _reserve_budget(self, conn, tier: str, scope_key: str, est_tokens: int) -> Tuple[bool, str]:
        day = self.clock.now_iso()[:10]
        # Global daily check
        g = conn.execute(
            "SELECT calls_reserved, tokens_reserved FROM budget_ledger WHERE day_utc=? AND tier=? AND scope_key='GLOBAL_DAY'",
            (day, tier),
        ).fetchone()
        g_calls = g["calls_reserved"] if g else 0
        g_tokens = g["tokens_reserved"] if g else 0
        if g_calls + 1 > self.daily_call_cap:
            return False, "DAILY_CALL_CAP_EXCEEDED"
        if g_tokens + est_tokens > self.daily_token_cap:
            return False, "DAILY_TOKEN_CAP_EXCEEDED"

        # Per-thread check (if applicable)
        if scope_key != "GLOBAL_DAY":
            s = conn.execute(
                "SELECT calls_reserved, tokens_reserved FROM budget_ledger WHERE day_utc=? AND tier=? AND scope_key=?",
                (day, tier, scope_key),
            ).fetchone()
            s_calls = s["calls_reserved"] if s else 0
            s_tokens = s["tokens_reserved"] if s else 0
            if s_calls + 1 > self.per_thread_call_cap:
                return False, "THREAD_CALL_CAP_EXCEEDED"
            if s_tokens + est_tokens > self.per_thread_token_cap:
                return False, "THREAD_TOKEN_CAP_EXCEEDED"

        conn.execute(
            """
            INSERT INTO budget_ledger(day_utc, tier, scope_key, calls_reserved, tokens_reserved)
            VALUES (?, ?, 'GLOBAL_DAY', 1, ?)
            ON CONFLICT(day_utc, tier, scope_key) DO UPDATE SET
              calls_reserved = calls_reserved + 1,
              tokens_reserved = tokens_reserved + excluded.tokens_reserved
            """,
            (day, tier, est_tokens),
        )
        if scope_key != "GLOBAL_DAY":
            conn.execute(
                """
                INSERT INTO budget_ledger(day_utc, tier, scope_key, calls_reserved, tokens_reserved)
                VALUES (?, ?, ?, 1, ?)
                ON CONFLICT(day_utc, tier, scope_key) DO UPDATE SET
                  calls_reserved = calls_reserved + 1,
                  tokens_reserved = tokens_reserved + excluded.tokens_reserved
                """,
                (day, tier, scope_key, est_tokens),
            )
        return True, "OK"

    def _record_budget_completion(self, conn, tier: str, scope_key: str, actual_in: int, actual_out: int, ambiguous: bool = False) -> None:
        day = self.clock.now_iso()[:10]
        col = "calls_ambiguous" if ambiguous else "calls_completed"
        for sk in (["GLOBAL_DAY"] if scope_key == "GLOBAL_DAY" else ["GLOBAL_DAY", scope_key]):
            conn.execute(
                f"""
                UPDATE budget_ledger
                SET {col} = {col} + 1,
                    tokens_actual_in = tokens_actual_in + ?,
                    tokens_actual_out = tokens_actual_out + ?
                WHERE day_utc=? AND tier=? AND scope_key=?
                """,
                (actual_in, actual_out, day, tier, sk),
            )

    # --- Crash Recovery on Startup ---

    def _recover_interrupted_work(self, conn) -> int:
        """Any CLAIMED or EXECUTING work found on startup (while holding flock) is ambiguous.
        Never auto-retry: mark HELD_AMBIGUOUS, consume budget, emit Held.json."""
        recovered = 0
        stuck = conn.execute("SELECT * FROM work_orders WHERE state IN ('CLAIMED', 'EXECUTING')").fetchall()
        for r in stuck:
            wk = r["work_key"]
            prior_state = r["state"]
            conn.execute(
                "UPDATE work_orders SET state='HELD_AMBIGUOUS', reason_code='AMBIGUOUS_CRASH_RECOVERY', completed_at_utc=? WHERE work_key=?",
                (self.clock.now_iso(), wk),
            )
            self._record_budget_completion(conn, "local_qwen", "GLOBAL_DAY", 0, 0, ambiguous=True)
            held_obj = {
                "schema": "held_ambiguous_v1",
                "work_key": wk,
                "job_id": r["job_id"],
                "revision": r["revision"],
                "prior_state": prior_state,
                "reason_code": "AMBIGUOUS_CRASH_RECOVERY",
                "retry_permitted": False,
                "observed_utc": self.clock.now_iso(),
            }
            self._enqueue_outbox(conn, "work_order", wk, "Held", "outputs", f"{wk}-Held.json", held_obj, sign_with_mac_key=True)
            self.ledger.append_event("CRASH_RECOVERED_AMBIGUOUS", wk, {"prior_state": prior_state}, conn=conn)
            recovered += 1

        stuck_rev = conn.execute("SELECT * FROM review_threads WHERE state IN ('CLAIMED', 'EXECUTING')").fetchall()
        for r in stuck_rev:
            ekey = f"{r['thread_id']}|{r['round']}|{r['sender']}"
            conn.execute(
                "UPDATE review_threads SET state='HELD_AMBIGUOUS', reason_code='AMBIGUOUS_CRASH_RECOVERY' WHERE thread_id=? AND round=? AND sender=?",
                (r["thread_id"], r["round"], r["sender"]),
            )
            self._record_budget_completion(conn, "review_local_qwen", r["thread_id"], 0, 0, ambiguous=True)
            self.ledger.append_event("REVIEW_CRASH_RECOVERED_AMBIGUOUS", ekey, {"prior_state": r["state"]}, conn=conn)
            recovered += 1
        return recovered

    # --- Candidate Discovery & Grouping (Section 2A) ---

    def _scan_and_group_work_orders(self, conn) -> dict:
        """Scan ALL candidate files in Pending (and check remote paginated view if available in offline sim),
        group by (job_id, revision) BEFORE claiming any single job, handle duplicates/conflicts/rejections
        without starving valid orders, and persist validated backlog in SQLite."""
        stats = {"discovered": 0, "validated": 0, "skipped_identical": 0, "conflicts": 0, "rejected": 0, "expired": 0}
        local_files = self.drive.local_list_files("pending")

        # Parse and group every file in Pending by execution identity (job_id, revision)
        grouped: Dict[Tuple[str, int], List[dict]] = defaultdict(list)

        for path in local_files:
            raw_bytes = path.read_bytes()
            digest = sha256_bytes(raw_bytes)
            fname = path.name

            # Size check
            if len(raw_bytes) == 0 or len(raw_bytes) > MAX_ENVELOPE_BYTES:
                self._reject_unparsed_file(conn, fname, digest, "PAYLOAD_TOO_LARGE" if len(raw_bytes) > MAX_ENVELOPE_BYTES else "EMPTY_FILE")
                stats["rejected"] += 1
                continue

            # Strict JSON parse with duplicate-key rejection (legacy fallback firewall!)
            try:
                text = raw_bytes.decode("utf-8")
                obj = strict_json_loads(text)
            except ValueError as exc:
                rc = "DUPLICATE_JSON_KEY" if "duplicate JSON key" in str(exc) else "SCHEMA_INVALID"
                self._reject_unparsed_file(conn, fname, digest, rc)
                stats["rejected"] += 1
                continue

            if not isinstance(obj, dict) or obj.get("schema") != "queue_envelope_v1":
                self._reject_unparsed_file(conn, fname, digest, "SCHEMA_INVALID")
                stats["rejected"] += 1
                continue

            job_id = obj.get("job_id")
            revision = obj.get("revision")
            work_key = obj.get("work_key")
            if not isinstance(job_id, str) or not JOB_ID_RE.fullmatch(job_id):
                self._reject_unparsed_file(conn, fname, digest, "SCHEMA_INVALID_JOB_ID")
                stats["rejected"] += 1
                continue
            if type(revision) is not int or revision < 1:
                self._reject_unparsed_file(conn, fname, digest, "SCHEMA_INVALID_REVISION")
                stats["rejected"] += 1
                continue
            if not isinstance(work_key, str) or not work_key.strip():
                self._reject_unparsed_file(conn, fname, digest, "SCHEMA_INVALID_WORK_KEY")
                stats["rejected"] += 1
                continue

            grouped[(job_id, revision)].append({
                "path": path,
                "filename": fname,
                "bytes": raw_bytes,
                "sha256": digest,
                "obj": obj,
                "work_key": work_key,
            })

        # Evaluate each identity group holistically BEFORE any job is claimed!
        for (job_id, revision), candidates in sorted(grouped.items()):
            unique_digests = {}
            for c in candidates:
                unique_digests.setdefault(c["sha256"], []).append(c)

            existing = conn.execute(
                "SELECT * FROM work_orders WHERE job_id=? AND revision=?",
                (job_id, revision),
            ).fetchone()

            # Case 1: Multiple conflicting copies in Pending for the same (job_id, revision)
            # Even if encountered for the first time, NONE of the conflicting copies may execute!
            if len(unique_digests) > 1:
                if existing is not None:
                    # Preserve prior terminal outcome in work_orders! Record conflicts separately.
                    for c_sha, c_list in unique_digests.items():
                        if c_sha == existing["dispatch_sha256"]:
                            continue
                        self._record_work_order_conflict(
                            conn, job_id, revision, existing["work_key"], existing["state"],
                            c_list[0]["filename"], c_sha, "CONFLICTING_DUPLICATE_AFTER_EXISTING",
                        )
                        stats["conflicts"] += 1
                else:
                    # No prior record: hold ALL conflicting copies without letting the first one execute!
                    first = candidates[0]
                    wk = first["work_key"]
                    conn.execute(
                        """
                        INSERT INTO work_orders(
                          work_key, job_id, revision, category, protocol, dispatch_filename,
                          dispatch_sha256, deadline_utc, state, reason_code, completed_at_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'HELD_CONFLICT', 'CONFLICTING_DUPLICATE_IN_INTAKE', ?)
                        """,
                        (
                            wk,
                            job_id,
                            revision,
                            str(first["obj"].get("category", "unknown")),
                            "queue_envelope_v1",
                            first["filename"],
                            first["sha256"],
                            str(first["obj"].get("deadline_utc", self.clock.now_iso())),
                            self.clock.now_iso(),
                        ),
                    )
                    conflict_obj = {
                        "schema": "conflict_v1",
                        "work_key": wk,
                        "job_id": job_id,
                        "revision": revision,
                        "reason_code": "CONFLICTING_DUPLICATE_IN_INTAKE",
                        "observed_utc": self.clock.now_iso(),
                        "conflicting_files": [{"filename": c["filename"], "sha256": c["sha256"]} for c in candidates],
                    }
                    self._enqueue_outbox(conn, "work_order", wk, "Conflict", "outputs", f"{wk}-Conflict.json", conflict_obj, sign_with_mac_key=True)
                    self.ledger.append_event("WO_CONFLICT_HELD", wk, {"job_id": job_id, "revision": revision, "digests": list(unique_digests.keys())}, conn=conn)
                    stats["conflicts"] += 1
                continue

            # All candidates in this group have the exact same bytes (len(unique_digests) == 1)
            cand = candidates[0]
            digest = cand["sha256"]
            obj = cand["obj"]
            wk = cand["work_key"]

            if existing is not None:
                if existing["dispatch_sha256"] != digest:
                    # Conflicting duplicate against an existing DB record!
                    # Preserve prior terminal outcome untouched; log separately in work_order_conflicts.
                    self._record_work_order_conflict(
                        conn, job_id, revision, existing["work_key"], existing["state"],
                        cand["filename"], digest, "DUPLICATE_JOB_DIFFERENT_BYTES",
                    )
                    stats["conflicts"] += 1
                else:
                    # Identical bytes! Distinguish previously completed/terminal vs validated unclaimed backlog!
                    if existing["state"] == "VALIDATED":
                        # Still eligible in backlog — do NOT skip or lose it!
                        stats["validated"] += 1
                    else:
                        stats["skipped_identical"] += 1
                continue

            # New unseen (job_id, revision) — validate completely before inserting
            stats["discovered"] += 1
            valid, fail_state, fail_rc = self._validate_work_order_envelope(obj, cand["bytes"])
            if not valid:
                conn.execute(
                    """
                    INSERT INTO work_orders(
                      work_key, job_id, revision, category, protocol, dispatch_filename,
                      dispatch_sha256, deadline_utc, state, reason_code, completed_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        wk,
                        job_id,
                        revision,
                        str(obj.get("category", "unknown")),
                        "queue_envelope_v1",
                        cand["filename"],
                        digest,
                        str(obj.get("deadline_utc", self.clock.now_iso())),
                        fail_state,
                        fail_rc,
                        self.clock.now_iso(),
                    ),
                )
                art_type = "Expired" if fail_state == "EXPIRED" else "Reject"
                out_obj = {
                    "schema": f"{art_type.lower()}_v1",
                    "work_key": wk,
                    "job_id": job_id,
                    "revision": revision,
                    "state": fail_state,
                    "reason_code": fail_rc,
                    "dispatch_sha256": digest,
                    "observed_utc": self.clock.now_iso(),
                }
                self._enqueue_outbox(conn, "work_order", wk, art_type, "outputs", f"{wk}-{art_type}.json", out_obj, sign_with_mac_key=True)
                self.ledger.append_event(f"WO_{fail_state}", wk, {"reason_code": fail_rc}, conn=conn)
                if fail_state == "EXPIRED":
                    stats["expired"] += 1
                else:
                    stats["rejected"] += 1
                continue

            # Validated! Persist into backlog (state='VALIDATED') so it survives subsequent ticks & restarts
            conn.execute(
                """
                INSERT INTO work_orders(
                  work_key, job_id, revision, category, protocol, dispatch_filename,
                  dispatch_sha256, deadline_utc, state, reason_code
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'VALIDATED', 'SCHEMA_OK')
                """,
                (
                    wk,
                    job_id,
                    revision,
                    obj["category"],
                    "queue_envelope_v1",
                    cand["filename"],
                    digest,
                    obj["deadline_utc"],
                ),
            )
            self.ledger.append_event("WO_VALIDATED", wk, {"job_id": job_id, "revision": revision, "sha256": digest}, conn=conn)
            stats["validated"] += 1

        return stats

    def _reject_unparsed_file(self, conn, filename: str, digest: str, reason_code: str) -> None:
        """Record terminal rejection of malformed/invalid file without hitting legacy fallback."""
        cid = f"rej-{digest[:16]}"
        exists = conn.execute("SELECT 1 FROM publication_outbox WHERE entity_key=? AND artifact_type='Reject'", (cid,)).fetchone()
        if exists:
            return
        rej_obj = {
            "schema": "reject_v1",
            "entity_key": cid,
            "filename": filename,
            "dispatch_sha256": digest,
            "state": "REJECTED",
            "reason_code": reason_code,
            "legacy_fallback_blocked": True,
            "observed_utc": self.clock.now_iso(),
        }
        self._enqueue_outbox(conn, "work_conflict", cid, "Reject", "outputs", f"{cid}-Reject.json", rej_obj, sign_with_mac_key=True)
        self.ledger.append_event("FILE_REJECTED_FIREWALL", cid, {"filename": filename, "reason_code": reason_code}, conn=conn)

    def _record_work_order_conflict(
        self, conn, job_id: str, revision: int, existing_wk: str, existing_state: str,
        conflicting_filename: str, conflicting_sha256: str, reason_code: str
    ) -> None:
        cid = f"conf-{job_id}-r{revision}-{conflicting_sha256[:12]}"
        exists = conn.execute("SELECT 1 FROM work_order_conflicts WHERE conflict_id=?", (cid,)).fetchone()
        if exists:
            return
        conn.execute(
            """
            INSERT INTO work_order_conflicts(
              conflict_id, job_id, revision, existing_work_key, existing_state,
              conflicting_filename, conflicting_sha256, reason_code, detected_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (cid, job_id, revision, existing_wk, existing_state, conflicting_filename, conflicting_sha256, reason_code, self.clock.now_iso()),
        )
        conf_obj = {
            "schema": "conflict_v1",
            "conflict_id": cid,
            "job_id": job_id,
            "revision": revision,
            "preserved_work_key": existing_wk,
            "preserved_terminal_state": existing_state,
            "conflicting_filename": conflicting_filename,
            "conflicting_sha256": conflicting_sha256,
            "reason_code": reason_code,
            "observed_utc": self.clock.now_iso(),
        }
        self._enqueue_outbox(conn, "work_conflict", cid, "Conflict", "outputs", f"{cid}-Conflict.json", conf_obj, sign_with_mac_key=True)
        self.ledger.append_event("WO_SUBSEQUENT_CONFLICT", cid, {"existing_state": existing_state, "reason_code": reason_code}, conn=conn)

    def _validate_work_order_envelope(self, obj: dict, raw_bytes: bytes) -> Tuple[bool, str, str]:
        if obj.get("synthetic_only") is not True:
            return False, "REJECTED", "NON_SYNTHETIC_REJECTED"
        cat = obj.get("category")
        if cat != "synthetic_rfq_purchase_v1":
            return False, "REJECTED", "CATEGORY_UNAPPROVED"
        # Optional cryptographic signature verification if configured
        if self.require_coordinator_sig:
            if not self.coordinator_public_key:
                return False, "REJECTED", "UNTRUSTED_ISSUER"
            ok, rc = verify_envelope_signature(obj, self.coordinator_public_key, self.coordinator_key_id, sig_field="coordinator_signature")
            if not ok:
                return False, "REJECTED", f"UNTRUSTED_ISSUER:{rc}"
        # Cloud-spending request hard-rejected
        if obj.get("execution_tier") == "cloud" or obj.get("cloud_review_opt_in") is True:
            return False, "REJECTED", "CLOUD_INFERENCE_DISABLED"
        dl = obj.get("deadline_utc")
        try:
            parse_utc(dl)
        except Exception:
            return False, "REJECTED", "INVALID_DEADLINE"
        if self._is_expired(dl, margin_sec=self.safety_margin_sec):
            return False, "EXPIRED", "DEADLINE_EXCEEDED_PRE_EXEC"
        payload = obj.get("payload")
        try:
            validate_rfq_payload(payload)
            facts = evaluate_rfq(payload)
            compute_purchase_decision(payload, facts)
        except Exception as exc:
            return False, "REJECTED", f"DETERMINISTIC_VALIDATION_FAILED:{exc}"
        return True, "VALIDATED", "SCHEMA_OK"

    # --- Atomic Claim & Execution of One Validated Work Order ---

    def _execute_one_validated_work_order(self, conn, run_id: str) -> Optional[dict]:
        """Select oldest VALIDATED order, verify Gate 1 deadline, atomically claim (rowcount==1)
        + reserve budget in BEGIN IMMEDIATE, execute deterministic + fake local model,
        check Gate 2 deadline + sleep/clock anomaly, commit Result + Outbox atomically."""
        candidates = conn.execute(
            "SELECT * FROM work_orders WHERE state='VALIDATED' ORDER BY work_key ASC"
        ).fetchall()
        if not candidates:
            return None

        for cand in candidates:
            wk = cand["work_key"]
            dl = cand["deadline_utc"]

            # Gate 1: Re-check deadline right before claiming (handles backlog that expired while queued!)
            if self._is_expired(dl, margin_sec=self.safety_margin_sec):
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    "UPDATE work_orders SET state='EXPIRED', reason_code='DEADLINE_EXCEEDED_PRE_EXEC', completed_at_utc=? WHERE work_key=? AND state='VALIDATED'",
                    (self.clock.now_iso(), wk),
                )
                if cur.rowcount == 1:
                    exp_obj = {
                        "schema": "expired_v1",
                        "work_key": wk,
                        "job_id": cand["job_id"],
                        "revision": cand["revision"],
                        "state": "EXPIRED",
                        "reason_code": "DEADLINE_EXCEEDED_PRE_EXEC",
                        "deadline_utc": dl,
                        "observed_utc": self.clock.now_iso(),
                    }
                    self._enqueue_outbox(conn, "work_order", wk, "Expired", "outputs", f"{wk}-Expired.json", exp_obj, sign_with_mac_key=True)
                    self.ledger.append_event("WO_EXPIRED_GATE1", wk, {"deadline_utc": dl}, conn=conn)
                conn.execute("COMMIT")
                continue

            # Check Ollama availability BEFORE claiming (no silent cloud fallback!)
            if not self.model.ollama_reachable:
                self.ledger.append_event("WO_DEFERRED_OLLAMA_DEGRADED", wk, {"reason": "OLLAMA_UNREACHABLE"}, conn=conn)
                return {"action": "DEFERRED_DEGRADED", "work_key": wk, "reason": "OLLAMA_UNREACHABLE"}

            # Re-read source file and verify dispatch_sha256 has not mutated
            src_path = self.drive.local_folder_path("pending") / cand["dispatch_filename"]
            if not src_path.exists():
                continue
            raw_bytes = src_path.read_bytes()
            if sha256_bytes(raw_bytes) != cand["dispatch_sha256"]:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "UPDATE work_orders SET state='REJECTED', reason_code='DISPATCH_MUTATED', completed_at_utc=? WHERE work_key=? AND state='VALIDATED'",
                    (self.clock.now_iso(), wk),
                )
                rej_obj = {"schema": "reject_v1", "work_key": wk, "state": "REJECTED", "reason_code": "DISPATCH_MUTATED", "observed_utc": self.clock.now_iso()}
                self._enqueue_outbox(conn, "work_order", wk, "Reject", "outputs", f"{wk}-Reject.json", rej_obj, sign_with_mac_key=True)
                conn.execute("COMMIT")
                continue

            env = strict_json_loads(raw_bytes.decode("utf-8"))
            payload = env["payload"]

            # Atomic Claim + Pre-Call Budget Reservation inside ONE BEGIN IMMEDIATE transaction!
            est_tokens = 2000
            conn.execute("BEGIN IMMEDIATE")
            ok_budget, budget_rc = self._reserve_budget(conn, "local_qwen", "GLOBAL_DAY", est_tokens)
            if not ok_budget:
                conn.execute(
                    "UPDATE work_orders SET state='REJECTED', reason_code=?, completed_at_utc=? WHERE work_key=? AND state='VALIDATED'",
                    (budget_rc, self.clock.now_iso(), wk),
                )
                rej_obj = {"schema": "reject_v1", "work_key": wk, "state": "REJECTED", "reason_code": budget_rc, "observed_utc": self.clock.now_iso()}
                self._enqueue_outbox(conn, "work_order", wk, "Reject", "outputs", f"{wk}-Reject.json", rej_obj, sign_with_mac_key=True)
                self.ledger.append_event("WO_BUDGET_REJECTED", wk, {"reason_code": budget_rc}, conn=conn)
                conn.execute("COMMIT")
                return {"action": "REJECTED", "work_key": wk, "reason": budget_rc}

            cur = conn.execute(
                """
                UPDATE work_orders
                SET state='CLAIMED', reason_code='CLAIM_ACQUIRED', claim_owner=?, claimed_at_utc=?
                WHERE work_key=? AND state='VALIDATED'
                """,
                (run_id, self.clock.now_iso(), wk),
            )
            if cur.rowcount != 1:
                conn.execute("ROLLBACK")
                continue
            ack_obj = {
                "schema": "ack_v1",
                "work_key": wk,
                "job_id": cand["job_id"],
                "revision": cand["revision"],
                "sourceId": payload["sourceId"],
                "claimed_at_utc": self.clock.now_iso(),
                "dispatch_sha256": cand["dispatch_sha256"],
            }
            self._enqueue_outbox(conn, "work_order", wk, "ACK", "outputs", f"{wk}-ACK.json", ack_obj, sign_with_mac_key=True)
            self.ledger.append_event("WO_CLAIMED", wk, {"claim_owner": run_id}, conn=conn)
            conn.execute("COMMIT")

            # Publish ACK immediately so ACK-without-completion is observable if worker later crashes
            self._process_outbox(conn)

            # Fault injection: crash after CLAIMED, before model call
            self._trigger_crash("after_claimed_before_model")

            # Transition to EXECUTING
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE work_orders SET state='EXECUTING', reason_code='WORKER_RUNNING' WHERE work_key=?", (wk,))
            self.ledger.append_event("WO_EXECUTING", wk, {"run_id": run_id}, conn=conn)
            conn.execute("COMMIT")

            # Deterministic calculations (independent of model!)
            facts = evaluate_rfq(payload)
            decision = compute_purchase_decision(payload, facts)

            start_wall = self.clock.now_utc()
            start_mono = self.clock.monotonic()

            if self.simulate_clock_jump_during_exec is not None:
                delta = self.simulate_clock_jump_during_exec
                self.simulate_clock_jump_during_exec = None
                self.clock.jump_wall(delta)

            # Invoke deterministic fake local model (0 cloud calls, 0 live Ollama calls)
            try:
                m_out = self.model.infer_rfq(wk, payload, facts, decision)
            except ModelTimeoutError:
                self._mark_ambiguous(conn, wk, "WORKER_TIMEOUT", "local_qwen", "GLOBAL_DAY")
                return {"action": "HELD_AMBIGUOUS", "work_key": wk, "reason": "WORKER_TIMEOUT"}
            except ModelUnavailableError:
                self._mark_ambiguous(conn, wk, "OLLAMA_UNAVAILABLE_MID_EXEC", "local_qwen", "GLOBAL_DAY")
                return {"action": "HELD_AMBIGUOUS", "work_key": wk, "reason": "OLLAMA_UNAVAILABLE_MID_EXEC"}

            end_wall = self.clock.now_utc()
            end_mono = self.clock.monotonic()
            wall_elapsed = (end_wall - start_wall).total_seconds()
            mono_elapsed = end_mono - start_mono
            clock_anomaly = (wall_elapsed < -1.0) or (abs(wall_elapsed - mono_elapsed) > 10.0)
            sleep_detected = (wall_elapsed - mono_elapsed) > 10.0

            # Validate terminal output, stderr tool-denial (even on exit 0), pinned model, and JSON parse
            stderr_lower = (m_out.get("stderr") or "").casefold()
            if m_out.get("exit_code") != 0 or "denied" in stderr_lower or "permission" in stderr_lower:
                self._mark_ambiguous(conn, wk, "TOOL_DENIAL_DETECTED", "local_qwen", "GLOBAL_DAY", m_out)
                return {"action": "HELD_AMBIGUOUS", "work_key": wk, "reason": "TOOL_DENIAL_DETECTED"}
            if m_out.get("model") != FakeModelAdapter.PINNED_MODEL:
                self._mark_ambiguous(conn, wk, "UNPINNED_MODEL_RETURNED", "local_qwen", "GLOBAL_DAY", m_out)
                return {"action": "HELD_AMBIGUOUS", "work_key": wk, "reason": "UNPINNED_MODEL_RETURNED"}
            if m_out.get("parsed") is None:
                self._mark_ambiguous(conn, wk, "OUTPUT_PARSE_FAILED", "local_qwen", "GLOBAL_DAY", m_out)
                return {"action": "HELD_AMBIGUOUS", "work_key": wk, "reason": "OUTPUT_PARSE_FAILED"}

            # Gate 2: Post-inference deadline enforcement (including sleep / clock-jump detection!)
            if self._is_expired(dl):
                conn.execute("BEGIN IMMEDIATE")
                self._record_budget_completion(conn, "local_qwen", "GLOBAL_DAY", m_out.get("prompt_tokens", 0), m_out.get("completion_tokens", 0), ambiguous=False)
                late_obj = {
                    "schema": "late_audit_v1",
                    "entity_type": "work_order",
                    "entity_key": wk,
                    "job_id": cand["job_id"],
                    "revision": cand["revision"],
                    "accepted": False,
                    "reason_code": "DEADLINE_EXCEEDED_POST_INFERENCE",
                    "deadline_utc": dl,
                    "observed_utc": self.clock.now_iso(),
                    "wall_elapsed_sec": wall_elapsed,
                    "mono_elapsed_sec": mono_elapsed,
                    "sleep_detected": sleep_detected,
                    "clock_anomaly": clock_anomaly,
                    "raw_model": m_out.get("parsed"),
                    "facts": facts,
                }
                _, late_sha = self._enqueue_outbox(conn, "work_order", wk, "LateAudit", "outputs", f"{wk}-LateAudit.json", late_obj, sign_with_mac_key=True)
                conn.execute(
                    """
                    UPDATE work_orders
                    SET state='EXPIRED_LATE_RESULT', reason_code='DEADLINE_EXCEEDED_POST_INFERENCE',
                        actual_provider=?, actual_model=?, local_result_sha256=?, completed_at_utc=?
                    WHERE work_key=?
                    """,
                    (m_out["provider"], m_out["model"], late_sha, self.clock.now_iso(), wk),
                )
                self.ledger.append_event("WO_LATE_POST_INFERENCE", wk, {"sleep_detected": sleep_detected, "clock_anomaly": clock_anomaly}, conn=conn)
                conn.execute("COMMIT")
                self._process_outbox(conn)
                self.ledger.create_backup(tag="wo-late")
                return {"action": "EXPIRED_LATE_RESULT", "work_key": wk, "sleep_detected": sleep_detected, "clock_anomaly": clock_anomaly}

            # Reconcile model answer with deterministic PurchaseGuard
            outcome = reconcile_purchase(m_out["parsed"], decision, facts)
            art_type = "Blocked" if outcome["blocked"] else "Result"
            out_filename = f"{wk}-Result.json"
            result_obj = {
                "schema": "work_order_result_v1",
                "work_key": wk,
                "job_id": cand["job_id"],
                "revision": cand["revision"],
                "sourceId": payload["sourceId"],
                "dispatch_sha256": cand["dispatch_sha256"],
                "source": payload["source"],
                "facts": facts,
                "analysis": outcome["analysis"],
                "rawModel": outcome["rawModel"],
                "review": outcome["review"],
                "execution_identity": {
                    "actual_provider": m_out["provider"],
                    "actual_model": m_out["model"],
                    "model_digest": m_out["digest"],
                    "is_gemini_review": False,
                    "wall_elapsed_sec": wall_elapsed,
                    "mono_elapsed_sec": mono_elapsed,
                    "clock_anomaly": clock_anomaly,
                    "prompt_tokens": m_out.get("prompt_tokens", 0),
                    "completion_tokens": m_out.get("completion_tokens", 0),
                },
                "completed_local_utc": self.clock.now_iso(),
            }

            # Atomic commit of Result + Outbox BEFORE any Drive publication!
            conn.execute("BEGIN IMMEDIATE")
            self._record_budget_completion(conn, "local_qwen", "GLOBAL_DAY", m_out.get("prompt_tokens", 0), m_out.get("completion_tokens", 0), ambiguous=False)
            _, res_sha = self._enqueue_outbox(conn, "work_order", wk, art_type, "outputs", out_filename, result_obj, deadline_utc=dl, sign_with_mac_key=True)
            conn.execute(
                """
                UPDATE work_orders
                SET state='EXECUTED_PENDING_PUB', reason_code='INFERENCE_COMMITTED_AWAITING_PUB',
                    actual_provider=?, actual_model=?, local_result_sha256=?
                WHERE work_key=?
                """,
                (m_out["provider"], m_out["model"], res_sha, wk),
            )
            self.ledger.append_event("WO_COMMITTED_PENDING_PUB", wk, {"artifact_type": art_type, "local_result_sha256": res_sha}, conn=conn)
            conn.execute("COMMIT")
            self.ledger.create_backup(tag="wo-commit")

            # Fault injection: crash after DB commit, before Drive write
            self._trigger_crash("after_db_commit_before_pub")

            # Publish via outbox
            self._process_outbox(conn)
            self.ledger.create_backup(tag="wo-pub")
            return {"action": art_type, "work_key": wk, "local_result_sha256": res_sha}

        return None

    def _mark_ambiguous(self, conn, wk: str, reason_code: str, tier: str, scope_key: str, m_out: Optional[dict] = None) -> None:
        conn.execute("BEGIN IMMEDIATE")
        self._record_budget_completion(
            conn,
            tier,
            scope_key,
            m_out.get("prompt_tokens", 0) if m_out else 0,
            m_out.get("completion_tokens", 0) if m_out else 0,
            ambiguous=True,
        )
        conn.execute(
            "UPDATE work_orders SET state='HELD_AMBIGUOUS', reason_code=?, completed_at_utc=? WHERE work_key=?",
            (reason_code, self.clock.now_iso(), wk),
        )
        held_obj = {
            "schema": "held_ambiguous_v1",
            "work_key": wk,
            "reason_code": reason_code,
            "retry_permitted": False,
            "observed_utc": self.clock.now_iso(),
        }
        self._enqueue_outbox(conn, "work_order", wk, "Held", "outputs", f"{wk}-Held.json", held_obj, sign_with_mac_key=True)
        self.ledger.append_event("WO_HELD_AMBIGUOUS", wk, {"reason_code": reason_code}, conn=conn)
        conn.execute("COMMIT")
        self._process_outbox(conn)

    # --- Engineering Review Protocol (Section 2F & 2G) ---

    def _process_engineering_reviews(self, conn, run_id: str) -> Optional[dict]:
        """Process strict engineering_review_v1 JSON turns in Queue/Engineering/Active.

        Enforces:
        - Strict JSON with duplicate-key rejection
        - thread_id, round, sender, unique message_id, in_reply_to, parent_sha256
        - 2 reviewer rounds maximum (hard cap locally enforced in SQLite)
        - Final coordinator disposition (AGREED / ESCALATE) permitted at round 2
        - Zero wake-ups after terminal disposition
        - Explicit reviewer identity enforcement (never spoof Gemini)
        - Trusted authorization independent of incoming file contents
        """
        files = self.drive.local_list_files("engineering")
        for path in files:
            fname = path.name
            # Ignore human-readable companion summaries (.summary.md)
            if fname.endswith(".summary.md"):
                continue

            raw_bytes = path.read_bytes()
            digest = sha256_bytes(raw_bytes)
            if len(raw_bytes) == 0 or len(raw_bytes) > MAX_ENVELOPE_BYTES:
                self._reject_unparsed_file(conn, fname, digest, "REVIEW_PAYLOAD_SIZE_INVALID")
                continue

            try:
                env = strict_json_loads(raw_bytes.decode("utf-8"))
            except ValueError as exc:
                rc = "DUPLICATE_JSON_KEY" if "duplicate JSON key" in str(exc) else "SCHEMA_INVALID"
                self._reject_unparsed_file(conn, fname, digest, rc)
                continue

            if not isinstance(env, dict) or env.get("schema") != "engineering_review_v1":
                self._reject_unparsed_file(conn, fname, digest, "SCHEMA_INVALID")
                continue

            sender = env.get("sender")
            if sender == "mac_worker":
                # Validate outbound reply identity if any spoofed mac_worker file was dropped in folder
                continue
            if sender != "coordinator":
                self._reject_review(conn, env, digest, "INVALID_SENDER")
                continue

            thread_id = env.get("thread_id")
            rnd = env.get("round")
            msg_id = env.get("message_id")
            disp = env.get("disposition")
            dl = env.get("deadline_utc")

            if not isinstance(thread_id, str) or not THREAD_ID_RE.fullmatch(thread_id):
                self._reject_review(conn, env, digest, "INVALID_THREAD_ID")
                continue
            if type(rnd) is not int or rnd < 0:
                self._reject_review(conn, env, digest, "INVALID_ROUND")
                continue
            if not isinstance(msg_id, str) or not msg_id.strip():
                self._reject_review(conn, env, digest, "INVALID_MESSAGE_ID")
                continue

            # Check if already processed (identical turn)
            existing = conn.execute(
                "SELECT * FROM review_threads WHERE thread_id=? AND round=? AND sender='coordinator'",
                (thread_id, rnd),
            ).fetchone()
            if existing is not None:
                if existing["payload_sha256"] != digest:
                    self._reject_review(conn, env, digest, "CONFLICTING_REVIEW_TURN")
                continue

            # Check unique message_id across all threads
            dup_msg = conn.execute("SELECT 1 FROM review_threads WHERE message_id=?", (msg_id,)).fetchone()
            if dup_msg:
                self._reject_review(conn, env, digest, "DUPLICATE_MESSAGE_ID")
                continue

            # Check if thread is ALREADY terminal (AGREED / ESCALATE) -> prevent additional wake-ups!
            term = conn.execute(
                "SELECT disposition FROM review_threads WHERE thread_id=? AND disposition IN ('AGREED', 'ESCALATE') AND state='COMPLETED'",
                (thread_id,),
            ).fetchone()
            if term is not None:
                self._record_rejected_review_turn(conn, env, digest, "THREAD_ALREADY_TERMINAL")
                return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": "THREAD_ALREADY_TERMINAL"}

            # Hard block cloud opt-in without trusted pre-auth (and cloud is disabled in prototype anyway)
            if env.get("cloud_review_opt_in") is True:
                self._record_rejected_review_turn(conn, env, digest, "UNTRUSTED_ISSUER_CLOUD_DISABLED")
                return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": "UNTRUSTED_ISSUER_CLOUD_DISABLED"}

            if env.get("synthetic_only") is not True:
                self._record_rejected_review_turn(conn, env, digest, "NON_SYNTHETIC_REJECTED")
                return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": "NON_SYNTHETIC_REJECTED"}

            # Independent authorization check (outside incoming file contents!)
            if self.require_coordinator_sig:
                if not self.coordinator_public_key:
                    self._record_rejected_review_turn(conn, env, digest, "UNTRUSTED_ISSUER")
                    return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": "UNTRUSTED_ISSUER"}
                ok_sig, sig_rc = verify_envelope_signature(env, self.coordinator_public_key, self.coordinator_key_id, sig_field="coordinator_signature")
                if not ok_sig:
                    self._record_rejected_review_turn(conn, env, digest, f"UNTRUSTED_ISSUER:{sig_rc}")
                    return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": f"UNTRUSTED_ISSUER:{sig_rc}"}
            elif self.authorized_threads:
                # Local pre-authorization allowlist check
                grant = self.authorized_threads.get(thread_id)
                if not grant:
                    self._record_rejected_review_turn(conn, env, digest, "UNTRUSTED_ISSUER_NOT_PREAUTHORIZED")
                    return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": "UNTRUSTED_ISSUER_NOT_PREAUTHORIZED"}

            # Deadline validation
            try:
                parse_utc(dl)
            except Exception:
                self._record_rejected_review_turn(conn, env, digest, "INVALID_DEADLINE")
                return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": "INVALID_DEADLINE"}
            if self._is_expired(dl, margin_sec=self.safety_margin_sec):
                self._record_rejected_review_turn(conn, env, digest, "DEADLINE_EXCEEDED_PRE_EXEC", state="EXPIRED")
                return {"action": "REVIEW_EXPIRED", "thread_id": thread_id, "round": rnd}

            # Parent chain validation for round >= 1
            if rnd == 0:
                if disp != "OPEN":
                    self._record_rejected_review_turn(conn, env, digest, "INVALID_R0_DISPOSITION")
                    return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": "INVALID_R0_DISPOSITION"}
            else:
                parent = conn.execute(
                    "SELECT * FROM review_threads WHERE thread_id=? AND round=? AND sender='mac_worker' AND state='COMPLETED'",
                    (thread_id, rnd),
                ).fetchone()
                if parent is None:
                    self._record_rejected_review_turn(conn, env, digest, "MISSING_OR_STALE_PARENT")
                    return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": "MISSING_OR_STALE_PARENT"}
                if env.get("in_reply_to") != parent["message_id"] or env.get("parent_sha256") != parent["payload_sha256"]:
                    self._record_rejected_review_turn(conn, env, digest, "PARENT_HASH_MISMATCH")
                    return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": "PARENT_HASH_MISMATCH"}
                if disp not in ("AGREED", "ESCALATE", "REBUT"):
                    self._record_rejected_review_turn(conn, env, digest, "INVALID_DISPOSITION")
                    return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": "INVALID_DISPOSITION"}

            # Terminal coordinator disposition (AGREED / ESCALATE) — permitted even at cap (rnd == 2)! Zero model calls!
            if disp in ("AGREED", "ESCALATE"):
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO review_threads(
                      thread_id, round, sender, message_id, in_reply_to, parent_sha256,
                      payload_sha256, auth_level, disposition, deadline_utc, max_reviewer_rounds,
                      state, reason_code
                    ) VALUES (?, ?, 'coordinator', ?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED', 'TERMINAL_DISPOSITION_ACCEPTED')
                    """,
                    (
                        thread_id, rnd, msg_id, env.get("in_reply_to"), env.get("parent_sha256"),
                        digest, "SIGNED_SYNTHETIC" if self.require_coordinator_sig else "PREAUTHORIZED_SYNTHETIC",
                        disp, dl, MAX_PROTOTYPE_REVIEWER_ROUNDS,
                    ),
                )
                self.ledger.append_event("REVIEW_TERMINAL_ACCEPTED", f"{thread_id}|{rnd}|coordinator", {"disposition": disp}, conn=conn)
                conn.execute("COMMIT")
                return {"action": "REVIEW_TERMINAL_ACCEPTED", "thread_id": thread_id, "round": rnd, "disposition": disp}

            # Continuing turn (r0 OPEN -> mac r1; r1 REBUT -> mac r2). Enforce hard 2-round reviewer cap!
            next_mac_round = rnd + 1
            if next_mac_round > MAX_PROTOTYPE_REVIEWER_ROUNDS:
                self._record_rejected_review_turn(conn, env, digest, "ROUND_CAP_EXCEEDED")
                return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": "ROUND_CAP_EXCEEDED"}

            # Record coordinator turn and claim mac_worker reply turn atomically with budget reservation
            reply_msg_id = f"mac-{thread_id}-r{next_mac_round}-{secrets.token_hex(4)}"
            reply_ekey = f"{thread_id}|{next_mac_round}|mac_worker"

            if not self.model.ollama_reachable:
                return {"action": "DEFERRED_DEGRADED", "thread_id": thread_id, "reason": "OLLAMA_UNREACHABLE"}

            conn.execute("BEGIN IMMEDIATE")
            ok_b, b_rc = self._reserve_budget(conn, "review_local_qwen", thread_id, 2500)
            if not ok_b:
                conn.execute("ROLLBACK")
                self._record_rejected_review_turn(conn, env, digest, b_rc)
                return {"action": "REVIEW_REJECTED", "thread_id": thread_id, "round": rnd, "reason": b_rc}

            conn.execute(
                """
                INSERT INTO review_threads(
                  thread_id, round, sender, message_id, in_reply_to, parent_sha256,
                  payload_sha256, auth_level, disposition, deadline_utc, max_reviewer_rounds,
                  state, reason_code
                ) VALUES (?, ?, 'coordinator', ?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED', 'ACCEPTED')
                """,
                (
                    thread_id, rnd, msg_id, env.get("in_reply_to"), env.get("parent_sha256"),
                    digest, "SIGNED_SYNTHETIC" if self.require_coordinator_sig else "PREAUTHORIZED_SYNTHETIC",
                    disp, dl, MAX_PROTOTYPE_REVIEWER_ROUNDS,
                ),
            )
            conn.execute(
                """
                INSERT INTO review_threads(
                  thread_id, round, sender, message_id, in_reply_to, parent_sha256,
                  payload_sha256, auth_level, disposition, deadline_utc, max_reviewer_rounds,
                  state, reason_code
                ) VALUES (?, ?, 'mac_worker', ?, ?, ?, 'PENDING', 'MAC_SIGNED_ED25519', 'PENDING', ?, ?, 'EXECUTING', 'WORKER_RUNNING')
                """,
                (thread_id, next_mac_round, reply_msg_id, msg_id, digest, dl, MAX_PROTOTYPE_REVIEWER_ROUNDS),
            )
            self.ledger.append_event("REVIEW_CLAIMED", reply_ekey, {"parent_msg": msg_id}, conn=conn)
            conn.execute("COMMIT")

            # Execute fake local review model
            try:
                m_out = self.model.infer_review(f"{thread_id}-r{next_mac_round}", env, next_mac_round)
            except ModelTimeoutError:
                self._mark_review_ambiguous(conn, thread_id, next_mac_round, "WORKER_TIMEOUT")
                return {"action": "REVIEW_HELD_AMBIGUOUS", "thread_id": thread_id, "round": next_mac_round, "reason": "WORKER_TIMEOUT"}

            # Validate stderr denial, pinned model, AND reviewer identity truthfulness!
            stderr_lower = (m_out.get("stderr") or "").casefold()
            if m_out.get("exit_code") != 0 or "denied" in stderr_lower or "permission" in stderr_lower:
                self._mark_review_ambiguous(conn, thread_id, next_mac_round, "TOOL_DENIAL_DETECTED", m_out)
                return {"action": "REVIEW_HELD_AMBIGUOUS", "thread_id": thread_id, "round": next_mac_round, "reason": "TOOL_DENIAL_DETECTED"}
            if m_out.get("model") != FakeModelAdapter.PINNED_MODEL:
                self._mark_review_ambiguous(conn, thread_id, next_mac_round, "UNPINNED_MODEL_RETURNED", m_out)
                return {"action": "REVIEW_HELD_AMBIGUOUS", "thread_id": thread_id, "round": next_mac_round, "reason": "UNPINNED_MODEL_RETURNED"}

            # CRITICAL R2 QC GUARD: Never present simulated/Qwen model as actual Gemini review!
            if m_out.get("is_gemini_review") is True or "gemini" in str(m_out.get("reviewer_role", "")).casefold():
                self._mark_review_ambiguous(conn, thread_id, next_mac_round, "INVALID_REVIEWER_IDENTITY", m_out)
                return {"action": "REVIEW_HELD_AMBIGUOUS", "thread_id": thread_id, "round": next_mac_round, "reason": "INVALID_REVIEWER_IDENTITY"}

            # Gate 2 deadline check on review
            if self._is_expired(dl):
                conn.execute("BEGIN IMMEDIATE")
                self._record_budget_completion(conn, "review_local_qwen", thread_id, m_out.get("prompt_tokens", 0), m_out.get("completion_tokens", 0))
                late_obj = {
                    "schema": "late_audit_v1",
                    "entity_type": "review_turn",
                    "entity_key": reply_ekey,
                    "accepted": False,
                    "reason_code": "DEADLINE_EXCEEDED_POST_INFERENCE",
                    "deadline_utc": dl,
                    "observed_utc": self.clock.now_iso(),
                }
                self._enqueue_outbox(conn, "review_turn", reply_ekey, "LateAudit", "outputs", f"Review-{thread_id}-r{next_mac_round}-LateAudit.json", late_obj, sign_with_mac_key=True)
                conn.execute(
                    "UPDATE review_threads SET state='EXPIRED_LATE_RESULT', reason_code='DEADLINE_EXCEEDED_POST_INFERENCE' WHERE thread_id=? AND round=? AND sender='mac_worker'",
                    (thread_id, next_mac_round),
                )
                conn.execute("COMMIT")
                self._process_outbox(conn)
                return {"action": "REVIEW_LATE", "thread_id": thread_id, "round": next_mac_round}

            reply_env = {
                "schema": "engineering_review_v1",
                "thread_id": thread_id,
                "round": next_mac_round,
                "sender": "mac_worker",
                "message_id": reply_msg_id,
                "in_reply_to": msg_id,
                "parent_filename": fname,
                "parent_sha256": digest,
                "created_utc": self.clock.now_iso(),
                "deadline_utc": dl,
                "work_id": env.get("work_id", "J010"),
                "synthetic_only": True,
                "max_reviewer_rounds": MAX_PROTOTYPE_REVIEWER_ROUNDS,
                "disposition": m_out["disposition"],
                "execution_identity": {
                    "reviewer_role": m_out["reviewer_role"],
                    "actual_provider": m_out["provider"],
                    "actual_model": m_out["model"],
                    "model_digest": m_out["digest"],
                    "is_gemini_review": False,
                    "prompt_tokens": m_out.get("prompt_tokens", 0),
                    "completion_tokens": m_out.get("completion_tokens", 0),
                },
                "findings": m_out["findings"],
            }
            reply_fname = f"Review-{thread_id}-r{next_mac_round}-mac_worker.json"

            conn.execute("BEGIN IMMEDIATE")
            self._record_budget_completion(conn, "review_local_qwen", thread_id, m_out.get("prompt_tokens", 0), m_out.get("completion_tokens", 0))
            _, reply_sha = self._enqueue_outbox(conn, "review_turn", reply_ekey, "ReviewReply", "engineering", reply_fname, reply_env, deadline_utc=dl, sign_with_mac_key=True)
            conn.execute(
                """
                UPDATE review_threads
                SET payload_sha256=?, disposition=?, state='EXECUTED_PENDING_PUB', reason_code='INFERENCE_COMMITTED_AWAITING_PUB',
                    reviewer_role=?, actual_provider=?, actual_model=?, is_gemini_review=0,
                    prompt_tokens=?, completion_tokens=?
                WHERE thread_id=? AND round=? AND sender='mac_worker'
                """,
                (
                    reply_sha, m_out["disposition"], m_out["reviewer_role"], m_out["provider"], m_out["model"],
                    m_out.get("prompt_tokens", 0), m_out.get("completion_tokens", 0),
                    thread_id, next_mac_round,
                ),
            )
            self.ledger.append_event("REVIEW_COMMITTED", reply_ekey, {"reply_sha256": reply_sha}, conn=conn)
            conn.execute("COMMIT")
            self._process_outbox(conn)
            self.ledger.create_backup(tag="rev-pub")
            return {"action": "REVIEW_REPLIED", "thread_id": thread_id, "round": next_mac_round, "reply_filename": reply_fname, "reply_sha256": reply_sha}

        return None

    def _reject_review(self, conn, env: dict, digest: str, reason_code: str) -> None:
        self._reject_unparsed_file(conn, f"review-{digest[:12]}.json", digest, reason_code)

    def _record_rejected_review_turn(self, conn, env: dict, digest: str, reason_code: str, state: str = "REJECTED") -> None:
        thread_id = str(env.get("thread_id", "unknown"))
        rnd = env.get("round", 0)
        msg_id = str(env.get("message_id", f"rej-{digest[:12]}"))
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            INSERT OR IGNORE INTO review_threads(
              thread_id, round, sender, message_id, in_reply_to, parent_sha256,
              payload_sha256, auth_level, disposition, deadline_utc, max_reviewer_rounds,
              state, reason_code
            ) VALUES (?, ?, 'coordinator', ?, ?, ?, ?, 'REJECTED', ?, ?, ?, ?, ?)
            """,
            (
                thread_id, rnd, msg_id, env.get("in_reply_to"), env.get("parent_sha256"),
                digest, str(env.get("disposition", "UNKNOWN")), str(env.get("deadline_utc", self.clock.now_iso())),
                MAX_PROTOTYPE_REVIEWER_ROUNDS, state, reason_code,
            ),
        )
        art_type = "Expired" if state == "EXPIRED" else "Reject"
        rej_obj = {
            "schema": f"review_{art_type.lower()}_v1",
            "thread_id": thread_id,
            "round": rnd,
            "message_id": msg_id,
            "state": state,
            "reason_code": reason_code,
            "legacy_fallback_blocked": True,
            "observed_utc": self.clock.now_iso(),
        }
        self._enqueue_outbox(conn, "review_turn", f"{thread_id}|{rnd}|coordinator", art_type, "outputs", f"Review-{thread_id}-r{rnd}-{art_type}.json", rej_obj, sign_with_mac_key=True)
        self.ledger.append_event(f"REVIEW_{state}", f"{thread_id}|{rnd}|coordinator", {"reason_code": reason_code}, conn=conn)
        conn.execute("COMMIT")
        self._process_outbox(conn)

    def _mark_review_ambiguous(self, conn, thread_id: str, rnd: int, reason_code: str, m_out: Optional[dict] = None) -> None:
        ekey = f"{thread_id}|{rnd}|mac_worker"
        conn.execute("BEGIN IMMEDIATE")
        self._record_budget_completion(
            conn, "review_local_qwen", thread_id,
            m_out.get("prompt_tokens", 0) if m_out else 0,
            m_out.get("completion_tokens", 0) if m_out else 0,
            ambiguous=True,
        )
        conn.execute(
            "UPDATE review_threads SET state='HELD_AMBIGUOUS', reason_code=? WHERE thread_id=? AND round=? AND sender='mac_worker'",
            (reason_code, thread_id, rnd),
        )
        held_obj = {
            "schema": "held_ambiguous_v1",
            "entity_type": "review_turn",
            "thread_id": thread_id,
            "round": rnd,
            "reason_code": reason_code,
            "retry_permitted": False,
            "observed_utc": self.clock.now_iso(),
        }
        self._enqueue_outbox(conn, "review_turn", ekey, "Held", "outputs", f"Review-{thread_id}-r{rnd}-Held.json", held_obj, sign_with_mac_key=True)
        self.ledger.append_event("REVIEW_HELD_AMBIGUOUS", ekey, {"reason_code": reason_code}, conn=conn)
        conn.execute("COMMIT")
        self._process_outbox(conn)

    # --- Crash-Safe Idempotent Idle Proof & Event-Driven Health Snapshot (Section 2E) ---

    def _maybe_emit_idle_proof(self, conn, run_id: str) -> Optional[str]:
        """Emit ONE stable, crash-safe LocalIdleProof covering all newly terminal items on the first
        truly idle tick (zero validated backlog, zero in-flight, zero pending local outbox).
        Subsequent idle ticks perform ZERO writes and ZERO model calls."""
        # Check if there is an existing unfinished idle proof (crash recovery!)
        pending_proof = conn.execute("SELECT * FROM idle_proofs WHERE status != 'FINALIZED' ORDER BY created_utc ASC LIMIT 1").fetchone()
        if pending_proof is not None:
            # Outbox processing will reconcile/publish this exact proof_id and finalize coverage
            return pending_proof["proof_id"]

        backlog = conn.execute("SELECT COUNT(*) FROM work_orders WHERE state IN ('VALIDATED', 'CLAIMED', 'EXECUTING', 'EXECUTED_PENDING_PUB')").fetchone()[0]
        pending_obx = conn.execute("SELECT COUNT(*) FROM publication_outbox WHERE status='PENDING_LOCAL'").fetchone()[0]
        if backlog > 0 or pending_obx > 0:
            return None

        # Gather all newly terminal uncovered items
        covered = []
        wo_rows = conn.execute(
            "SELECT work_key, state, reason_code, local_result_sha256 FROM work_orders WHERE is_historical=0 AND idle_covered=0 ORDER BY work_key ASC"
        ).fetchall()
        for r in wo_rows:
            if r["state"] in TERMINAL_WO_STATES:
                covered.append({
                    "entity_type": "work_order",
                    "entity_key": r["work_key"],
                    "terminal_state": r["state"],
                    "reason_code": r["reason_code"],
                    "artifact_sha256": r["local_result_sha256"],
                    "replayed": False,
                })
        conf_rows = conn.execute("SELECT conflict_id, reason_code, conflicting_sha256 FROM work_order_conflicts WHERE idle_covered=0 ORDER BY conflict_id ASC").fetchall()
        for r in conf_rows:
            covered.append({
                "entity_type": "work_conflict",
                "entity_key": r["conflict_id"],
                "terminal_state": "HELD_CONFLICT",
                "reason_code": r["reason_code"],
                "artifact_sha256": r["conflicting_sha256"],
                "replayed": False,
            })
        rev_rows = conn.execute(
            "SELECT thread_id, round, sender, state, reason_code, payload_sha256 FROM review_threads WHERE idle_covered=0 AND state IN ('COMPLETED','REJECTED','EXPIRED','EXPIRED_LATE_RESULT','HELD_AMBIGUOUS') ORDER BY thread_id, round, sender"
        ).fetchall()
        for r in rev_rows:
            covered.append({
                "entity_type": "review_turn",
                "entity_key": f"{r['thread_id']}|{r['round']}|{r['sender']}",
                "terminal_state": r["state"],
                "reason_code": r["reason_code"],
                "artifact_sha256": r["payload_sha256"],
                "replayed": False,
            })

        if not covered:
            return None

        # Stable deterministic proof identity derived from covered items!
        covered_json = canonical_json_bytes(covered).decode("utf-8")
        proof_hash = sha256_bytes(covered_json.encode("utf-8"))[:12]
        proof_id = f"idle-{proof_hash}"
        ts_safe = self.clock.now_iso().replace(":", "").replace("-", "").replace(".", "")
        target_filename = f"LocalIdleProof-{proof_id}-{ts_safe}.json"
        proof_obj = {
            "schema": "local_idle_proof_v1",
            "proof_id": proof_id,
            "run_id": run_id,
            "observed_utc": self.clock.now_iso(),
            "local_worker_idle": True,
            "local_queue_empty": True,
            "drive_sync_status": "LOCAL_MOUNT_ONLY_REMOTE_UNVERIFIED",
            "remote_queue_status": "UNKNOWN_FROM_LOCAL_HOST",
            "worker_health": "HEALTHY" if self.model.ollama_reachable else "DEGRADED",
            "model_calls_this_tick": 0,
            "covered_terminal_items": covered,
        }

        conn.execute("BEGIN IMMEDIATE")
        _, obx_sha = self._enqueue_outbox(conn, "idle_proof", proof_id, "IdleProof", "outputs", target_filename, proof_obj, sign_with_mac_key=True)
        conn.execute(
            "INSERT INTO idle_proofs(proof_id, target_filename, covered_items_json, payload_sha256, status, created_utc) VALUES (?, ?, ?, ?, 'PENDING', ?)",
            (proof_id, target_filename, covered_json, obx_sha, self.clock.now_iso()),
        )
        self.ledger.append_event("IDLE_PROOF_STAGED", proof_id, {"covered_count": len(covered)}, conn=conn)
        conn.execute("COMMIT")

        # Publish immediately (crash-safe: if crash happens mid-publish, restart reconciles same proof_id!)
        self._process_outbox(conn)
        return proof_id

    def _maybe_update_health_snapshot(self, conn, run_id: str, force_ping_id: Optional[str] = None) -> bool:
        """Write Mac-Health-Snapshot.json ONLY on state transitions or explicit zero-model HealthPing.
        Zero Drive writes on steady-state idle ticks."""
        backlog = conn.execute("SELECT COUNT(*) FROM work_orders WHERE state='VALIDATED'").fetchone()[0]
        in_flight = conn.execute("SELECT COUNT(*) FROM work_orders WHERE state IN ('CLAIMED','EXECUTING','EXECUTED_PENDING_PUB')").fetchone()[0]
        completed_cnt = conn.execute("SELECT COUNT(*) FROM work_orders WHERE is_historical=0 AND state='COMPLETED'").fetchone()[0]
        worker_health = "HEALTHY" if self.model.ollama_reachable else "DEGRADED"

        state_fingerprint_obj = {
            "local_worker_idle": (in_flight == 0),
            "local_queue_empty": (backlog == 0 and in_flight == 0),
            "validated_backlog_count": backlog,
            "in_flight_count": in_flight,
            "completed_count": completed_cnt,
            "worker_health": worker_health,
            "ollama_reachable": self.model.ollama_reachable,
            "drive_desktop_running": self.drive.drive_desktop_running,
            "ping_id": force_ping_id,
        }
        state_hash = sha256_bytes(canonical_json_bytes(state_fingerprint_obj))
        prev = conn.execute("SELECT value FROM meta_state WHERE key='last_health_state_hash'").fetchone()
        if prev and prev["value"] == state_hash and force_ping_id is None:
            return False

        snap = {
            "schema": "mac_health_snapshot_v1",
            "run_id": run_id,
            "observed_utc": self.clock.now_iso(),
            "snapshot_ttl_sec": 300,
            "local_worker_idle": (in_flight == 0),
            "local_queue_empty": (backlog == 0 and in_flight == 0),
            "validated_backlog_count": backlog,
            "in_flight_count": in_flight,
            "drive_sync_status": "LOCAL_MOUNT_ONLY_REMOTE_UNVERIFIED",
            "remote_queue_status": "UNKNOWN_FROM_LOCAL_HOST",
            "worker_health": worker_health,
            "last_ping_id": force_ping_id,
            "checks": {
                "db_integrity": "OK",
                "ollama_reachable": self.model.ollama_reachable,
                "pinned_models_present": [FakeModelAdapter.PINNED_MODEL] if self.model.ollama_reachable else [],
                "drive_mount_readable": self.drive.mount_readable,
                "drive_desktop_process_running": self.drive.drive_desktop_running,
            },
        }
        signed_snap = sign_envelope(snap, self.mac_signing_seed, self.mac_key_id)
        self.drive.local_write_excl("status", "Mac-Health-Snapshot.json", json.dumps(signed_snap, indent=2, sort_keys=True).encode("utf-8"), overwrite_snapshot=True)
        conn.execute(
            "INSERT INTO meta_state(key, value) VALUES('last_health_state_hash', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (state_hash,),
        )
        return True

    def _check_health_ping(self) -> Optional[str]:
        """Check Queue/Status for an on-demand zero-model HealthPing-*.json."""
        for p in self.drive.local_list_files("status"):
            if p.name.startswith("HealthPing-") and p.name.endswith(".json"):
                try:
                    obj = strict_json_loads(p.read_text(encoding="utf-8"))
                    return str(obj.get("ping_id", p.name))
                except Exception:
                    continue
        return None

    # --- Main Watcher Tick Entry Point ---

    def tick(self, run_id: Optional[str] = None) -> dict:
        """Execute one deterministic 60-second watcher tick under fcntl.flock."""
        run_id = run_id or f"run-{secrets.token_hex(4)}"
        calls_before = self.model.total_calls
        writes_before = self.drive.local_write_count

        lock_f = self._lock_path().open("a+")
        try:
            try:
                fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                res = {"run_id": run_id, "status": "LOCKED_CONTENTION", "model_calls": 0, "local_writes": 0}
                self.tick_logs.append(res)
                return res

            # Step 1: Startup DB Integrity Gate (QC2-A) — NEVER silently create empty prod DB!
            try:
                self.ledger.check_integrity(prod_mode=self.prod_mode)
            except DBIntegrityError as exc:
                ts_safe = self.clock.now_iso().replace(":", "").replace("-", "").replace(".", "")
                exc_obj = {
                    "schema": "mac_recovery_exception_v1",
                    "run_id": run_id,
                    "state": "HALTED_DB_INTEGRITY",
                    "reason_code": exc.reason_code,
                    "detail": exc.detail,
                    "observed_utc": self.clock.now_iso(),
                    "model_calls": 0,
                }
                signed_exc = sign_envelope(exc_obj, self.mac_signing_seed, self.mac_key_id)
                try:
                    self.drive.local_write_excl("status", f"Mac-Recovery-Exception-{ts_safe}-{run_id}.json", json.dumps(signed_exc, indent=2, sort_keys=True).encode("utf-8"))
                    # Also update health snapshot to HALTED_DB_INTEGRITY
                    halted_snap = sign_envelope({
                        "schema": "mac_health_snapshot_v1",
                        "run_id": run_id,
                        "observed_utc": self.clock.now_iso(),
                        "snapshot_ttl_sec": 300,
                        "local_worker_idle": True,
                        "local_queue_empty": False,
                        "validated_backlog_count": -1,
                        "in_flight_count": -1,
                        "drive_sync_status": "LOCAL_MOUNT_ONLY_REMOTE_UNVERIFIED",
                        "remote_queue_status": "UNKNOWN_FROM_LOCAL_HOST",
                        "worker_health": "HALTED_DB_INTEGRITY",
                        "checks": {"db_integrity": exc.reason_code, "ollama_reachable": self.model.ollama_reachable},
                    }, self.mac_signing_seed, self.mac_key_id)
                    self.drive.local_write_excl("status", "Mac-Health-Snapshot.json", json.dumps(halted_snap, indent=2, sort_keys=True).encode("utf-8"), overwrite_snapshot=True)
                except Exception:
                    pass
                self.exception_logs.append(exc_obj)
                res = {"run_id": run_id, "status": "HALTED_DB_INTEGRITY", "reason_code": exc.reason_code, "model_calls": 0}
                self.tick_logs.append(res)
                return res

            conn = self.ledger.connect()
            try:
                # Step 2: Recover interrupted CLAIMED/EXECUTING runs -> HELD_AMBIGUOUS (retry=0)
                recovered = self._recover_interrupted_work(conn)

                # Step 3: Replay persistent publication_outbox (0 repeat inference)
                obx_summary = self._process_outbox(conn)

                # Step 4: Scan & group all work orders by (job_id, revision) before claiming any
                scan_stats = self._scan_and_group_work_orders(conn)

                # Flush any Reject/Expired/Conflict artifacts created during scan
                self._process_outbox(conn)

                # Step 5: Execute at most ONE validated work order per tick
                wo_action = self._execute_one_validated_work_order(conn, run_id)

                # Step 6: If no work order ran this tick, process at most ONE engineering review turn
                rev_action = None
                if wo_action is None:
                    rev_action = self._process_engineering_reviews(conn, run_id)

                # Step 7: Emit crash-safe LocalIdleProof if truly idle with uncovered terminal items
                idle_proof_id = None
                if wo_action is None and rev_action is None:
                    idle_proof_id = self._maybe_emit_idle_proof(conn, run_id)

                # Step 8: Event-driven health snapshot (0 writes during steady-state idle)
                ping_id = self._check_health_ping()
                snap_written = self._maybe_update_health_snapshot(conn, run_id, force_ping_id=ping_id)

                res = {
                    "run_id": run_id,
                    "status": "ACTIVE" if (wo_action or rev_action or recovered > 0) else "IDLE",
                    "recovered_ambiguous": recovered,
                    "outbox": obx_summary,
                    "scan": scan_stats,
                    "wo_action": wo_action,
                    "rev_action": rev_action,
                    "idle_proof_id": idle_proof_id,
                    "health_snapshot_written": snap_written,
                    "model_calls": self.model.total_calls - calls_before,
                    "local_writes": self.drive.local_write_count - writes_before,
                }
                self.tick_logs.append(res)
                return res
            finally:
                conn.close()
        finally:
            try:
                fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
            finally:
                lock_f.close()
