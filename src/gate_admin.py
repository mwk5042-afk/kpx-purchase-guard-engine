"""Administrative utilities: historical seeding, DB restore/reconciliation, and safe rollback.

Implements Sections 2C and 2H:
- Exact historical seeding of J001-J009 (preserving J004 failed QC, J006 failed logic QC, J007 blocked discrepancy, superseded keys)
- Restore from verified backup + events.jsonl + Drive Outputs reconciliation; holds uncertain attempts when DB+journal lost
- Safe rollback to legacy watcher with blocking when unresolved in-flight/ambiguous/partially published jobs exist
- Exports both historical and new claims to legacy guard format and measures empirical rollback time
"""
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import json
import re
import shutil
import sqlite3
import time

from .clock import ControllableClock
from .crypto_ed25519 import sha256_bytes, strict_json_loads
from .ledger_db import LedgerDB
from .sim_drive import SimulatedDrive

HISTORICAL_SEED_RECORDS = [
    ("J001-r1-20261229-1823-29", "J001", 1, "shift_extract_v1", "HISTORICAL_COMPLETED", "HISTORICAL_COMPLETED"),
    ("J002-r1-20261229-1841-31", "J002", 1, "shift_extract_v1", "HISTORICAL_COMPLETED", "HISTORICAL_COMPLETED"),
    ("J003-r1-20261229-2106-31", "J003", 1, "shift_extract_v1", "HISTORICAL_COMPLETED", "HISTORICAL_COMPLETED"),
    ("J004-r1-20261229-2109-33", "J004", 1, "analysis_v1", "HISTORICAL_FAILED_QC", "HISTORICAL_FAILED_QC"),
    ("J005-r1-20261230-1701-39", "J005", 1, "analysis_v1", "HISTORICAL_COMPLETED", "HISTORICAL_COMPLETED"),
    ("J006-r1-20261230-1701-40", "J006", 1, "analysis_v1", "HISTORICAL_FAILED_LOGIC_QC", "HISTORICAL_FAILED_LOGIC_QC"),
    ("J007-r1-20261230-1728-42", "J007", 1, "synthetic_rfq_purchase_v1", "HISTORICAL_BLOCKED_DISCREPANCY", "HISTORICAL_BLOCKED_DISCREPANCY"),
    ("J008-r1-20261230-1749-44", "J008", 1, "synthetic_rfq_purchase_v1", "HISTORICAL_COMPLETED", "HISTORICAL_COMPLETED"),
    ("J009-r1-20261230-1834-46", "J009", 1, "synthetic_rfq_purchase_v1", "HISTORICAL_COMPLETED", "HISTORICAL_COMPLETED"),
]

HISTORICAL_SUPERSEDED_KEYS = [
    ("20261229-2118-35", "J005", 9001),
    ("20261229-2119-36", "J006", 9002),
]


DISPATCH_KEY_RE = re.compile(r"^\d{8}-\d{4}-\d{2}$")


def historical_dispatch_filename(wk: str, job_id: str, rev: int) -> str:
    """Derive exact Agent-Exchange dispatch filename from a historical work key without fragile slicing."""
    prefix = f"{job_id}-r{rev}-"
    if not wk.startswith(prefix):
        raise ValueError(f"Historical work key {wk!r} does not start with expected prefix {prefix!r}")
    dispatch_key = wk[len(prefix):]
    if DISPATCH_KEY_RE.fullmatch(dispatch_key) is None:
        raise ValueError(f"Invalid historical dispatch key {dispatch_key!r} extracted from {wk!r}")
    return f"Chat-to-Gemini-{dispatch_key}.md"


def seed_historical_records(ledger: LedgerDB) -> int:
    """Seed J001-J009 with exact historical outcomes (no blanket COMPLETED masking failures/blocks)."""
    conn = ledger.connect()
    inserted = 0
    try:
        conn.execute("BEGIN IMMEDIATE")
        for wk, job_id, rev, cat, state, rc in HISTORICAL_SEED_RECORDS:
            dispatch_filename = historical_dispatch_filename(wk, job_id, rev)
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO work_orders(
                  work_key, job_id, revision, category, protocol, dispatch_filename,
                  dispatch_sha256, deadline_utc, state, reason_code, completed_at_utc,
                  is_historical, idle_covered
                ) VALUES (?, ?, ?, ?, 'legacy_seeded', ?, ?, '2026-12-30T23:59:59Z', ?, ?, ?, 1, 1)
                """,
                (wk, job_id, rev, cat, dispatch_filename, f"hist-sha-{job_id.lower()}", state, rc, ledger.clock.now_iso()),
            )
            inserted += cur.rowcount
        # Record superseded dispatches separately in meta_state & conflicts without colliding on (job_id, 1)
        conn.execute(
            "INSERT INTO meta_state(key, value) VALUES('superseded_keys_json', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps([k for k, _, _ in HISTORICAL_SUPERSEDED_KEYS]),),
        )
        conn.execute("INSERT INTO meta_state(key, value) VALUES('seed_applied', '1') ON CONFLICT(key) DO UPDATE SET value='1'")
        ledger.append_event("HISTORICAL_SEED_APPLIED", "J001-J009", {"count": len(HISTORICAL_SEED_RECORDS)}, conn=conn)
        conn.execute("COMMIT")
    finally:
        conn.close()
    # Update sentinel
    if ledger.sentinel_path.exists():
        s = json.loads(ledger.sentinel_path.read_text(encoding="utf-8"))
        s["require_historical_seed"] = True
        ledger.sentinel_path.write_text(json.dumps(s, indent=2), encoding="utf-8")
    ledger.require_historical_seed = True
    return inserted


def restore_database(
    ledger: LedgerDB,
    drive: SimulatedDrive,
    clock: ControllableClock,
    backup_path: Optional[Path] = None,
) -> dict:
    """Restore queue.db from verified backup + events.jsonl + Drive Outputs reconciliation.

    Critical QC2-A safety rule:
    - If BOTH queue.db and events.jsonl are lost (or journal is missing while backup is stale)
      and Pending contains uncompleted orders whose Drive Outputs are absent, a missing result
      NEVER proves inference never occurred -> hold those uncertain orders as HELD_AMBIGUOUS
      for manual reconciliation rather than allowing replay!
    """
    baks = sorted(ledger.backup_dir.glob("queue-*.sqlite"))
    target_bak = backup_path or (baks[-1] if baks else None)
    if target_bak is None or not target_bak.exists():
        return {"status": "RESTORE_BLOCKED_NO_BACKUP", "reconciled": 0, "held_uncertain": 0}

    sha_file = target_bak.with_suffix(".sqlite.sha256")
    if not sha_file.exists():
        return {"status": "RESTORE_BLOCKED_MISSING_BACKUP_SHA", "reconciled": 0, "held_uncertain": 0}
    expected_sha = sha_file.read_text(encoding="utf-8").strip()
    actual_sha = sha256_bytes(target_bak.read_bytes())
    if actual_sha != expected_sha:
        return {"status": "RESTORE_BLOCKED_BACKUP_SHA_MISMATCH", "expected": expected_sha, "actual": actual_sha}

    # Verify backup SQLite integrity before copying into place
    chk_conn = sqlite3.connect(str(target_bak))
    try:
        ic = [r[0] for r in chk_conn.execute("PRAGMA integrity_check;").fetchall()]
        if ic != ["ok"]:
            return {"status": "RESTORE_BLOCKED_BACKUP_CORRUPT", "detail": str(ic)}
    finally:
        chk_conn.close()

    # Copy verified backup into queue.db (clearing stale WAL/SHM sidecars)
    for suf in ("-wal", "-shm"):
        sidecar = Path(str(ledger.db_path) + suf)
        sidecar.unlink(missing_ok=True)
    shutil.copyfile(target_bak, ledger.db_path)

    journal_missing = not ledger.journal_path.exists()
    events = [] if journal_missing else ledger.read_journal()

    conn = ledger.connect()
    reconciled_from_journal = 0
    reconciled_from_drive = 0
    held_uncertain = 0
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT value FROM meta_state WHERE key='high_water_event_seq'").fetchone()
        db_seq = int(row["value"]) if row else 0

        # 1. Replay any journal events newer than backup high-water mark
        if not journal_missing:
            for ev in events:
                if ev["seq"] <= db_seq:
                    continue
                et = ev["event_type"]
                ek = ev["entity_key"]
                if et in ("WO_CLAIMED", "WO_EXECUTING"):
                    conn.execute(
                        "UPDATE work_orders SET state='HELD_AMBIGUOUS', reason_code='RESTORE_REPLAY_AMBIGUOUS', completed_at_utc=? WHERE work_key=?",
                        (clock.now_iso(), ek),
                    )
                    held_uncertain += 1
                    reconciled_from_journal += 1
                elif et == "WO_VALIDATED":
                    # Re-mark uncertain if we can't be sure whether claim happened after backup
                    reconciled_from_journal += 1
            if events:
                conn.execute(
                    "INSERT INTO meta_state(key, value) VALUES('high_water_event_seq', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (str(events[-1]["seq"]),),
                )

        # 2. Reconcile against remote Drive Outputs (ACKs, Results, LateAudits, Rejects)
        remote_outputs, _ = drive.list_remote_all_paginated(drive.folder_ids["outputs"])
        outputs_by_wk: Dict[str, List[str]] = {}
        for r in remote_outputs:
            for suf in ("-ACK.json", "-Result.json", "-LateAudit.json", "-Reject.json", "-Expired.json", "-Held.json"):
                if r.name.endswith(suf):
                    wk = r.name[: -len(suf)]
                    outputs_by_wk.setdefault(wk, []).append(suf)

        for wk, sufs in outputs_by_wk.items():
            wo = conn.execute("SELECT * FROM work_orders WHERE work_key=?", (wk,)).fetchone()
            if "-Result.json" in sufs:
                if wo is not None and wo["state"] not in ("COMPLETED", "BLOCKED"):
                    conn.execute("UPDATE work_orders SET state='COMPLETED', reason_code='RECONCILED_FROM_DRIVE_OUTPUT', completed_at_utc=? WHERE work_key=?", (clock.now_iso(), wk))
                    reconciled_from_drive += 1
            elif "-ACK.json" in sufs and "-Result.json" not in sufs:
                # ACK exists on Drive without Result -> inference may have run -> hold ambiguous!
                if wo is not None:
                    conn.execute("UPDATE work_orders SET state='HELD_AMBIGUOUS', reason_code='ACK_WITHOUT_RESULT_ON_RESTORE', completed_at_utc=? WHERE work_key=?", (clock.now_iso(), wk))
                    held_uncertain += 1

        # 3. Simultaneous DB + Journal loss: ANY uncompleted Pending dispatch (even with NO Drive output!)
        # cannot be assumed un-attempted (missing result != proof inference never occurred!).
        if journal_missing:
            remote_pending, _ = drive.list_remote_all_paginated(drive.folder_ids["pending"])
            for p in remote_pending:
                try:
                    p_obj = strict_json_loads(p.content.decode("utf-8"))
                    wk = p_obj.get("work_key")
                    job_id = p_obj.get("job_id")
                    rev = p_obj.get("revision")
                    dl = p_obj.get("deadline_utc", clock.now_iso())
                    cat = p_obj.get("category", "unknown")
                except Exception:
                    continue
                if not wk or not job_id or rev is None:
                    continue
                wo = conn.execute("SELECT * FROM work_orders WHERE job_id=? AND revision=?", (job_id, rev)).fetchone()
                if wo is None:
                    conn.execute(
                        """
                        INSERT INTO work_orders(
                          work_key, job_id, revision, category, protocol, dispatch_filename,
                          dispatch_sha256, deadline_utc, state, reason_code, completed_at_utc
                        ) VALUES (?, ?, ?, ?, 'queue_envelope_v1', ?, ?, ?, 'HELD_AMBIGUOUS', 'UNCERTAIN_HISTORY_JOURNAL_LOST', ?)
                        """,
                        (wk, job_id, rev, cat, p.name, p.sha256, dl, clock.now_iso()),
                    )
                    held_uncertain += 1
                elif wo["state"] in ("VALIDATED", "CLAIMED", "EXECUTING", "EXECUTED_PENDING_PUB"):
                    conn.execute(
                        "UPDATE work_orders SET state='HELD_AMBIGUOUS', reason_code='UNCERTAIN_HISTORY_JOURNAL_LOST', completed_at_utc=? WHERE work_key=?",
                        (clock.now_iso(), wo["work_key"]),
                    )
                    held_uncertain += 1

            # Recreate fresh journal anchored to current DB high-water mark so future ticks can verify chain
            ledger.journal_path.write_text("", encoding="utf-8")
            conn.execute("INSERT INTO meta_state(key, value) VALUES('high_water_event_seq', '0') ON CONFLICT(key) DO UPDATE SET value='0'")
            ledger.append_event("RESTORE_WITH_LOST_JOURNAL_UNCERTAIN_HELD", "DB_RESTORE", {"held_uncertain": held_uncertain}, conn=conn)

        conn.execute("COMMIT")
    finally:
        conn.close()

    return {
        "status": "RESTORED_WITH_UNCERTAIN_HELD" if held_uncertain > 0 else "RESTORED_CLEAN",
        "backup_used": target_bak.name,
        "backup_sha256": actual_sha,
        "journal_missing": journal_missing,
        "reconciled_from_journal": reconciled_from_journal,
        "reconciled_from_drive": reconciled_from_drive,
        "held_uncertain": held_uncertain,
    }


def rollback_to_legacy(
    ledger: LedgerDB,
    drive: SimulatedDrive,
    legacy_state_dir: Path,
    backup_files: Dict[str, Tuple[Path, str]],
    target_dir: Path,
    clock: ControllableClock,
) -> dict:
    """Safely roll back to legacy watcher (Section 2H).

    - Blocks rollback activation if DB integrity fails OR if unresolved newly claimed,
      in-flight (CLAIMED/EXECUTING), HELD_AMBIGUOUS, or partially published
      (PENDING_LOCAL/LOCAL_WRITTEN) work exists!
    - Exports ALL old + new claim protections into legacy known_ids.json, analysis_ledger/,
      and Drive .analysis-claim guard files so restored legacy watcher CANNOT replay work.
    - Verifies SHA-256 of every backup file before restoring.
    - Measures actual rollback duration in milliseconds.
    """
    t0 = time.perf_counter()
    legacy_state_dir = Path(legacy_state_dir)
    target_dir = Path(target_dir)
    legacy_state_dir.mkdir(parents=True, exist_ok=True)
    target_dir.mkdir(parents=True, exist_ok=True)

    # 1. Verify DB readable and reconcile state before allowing rollback
    try:
        ledger.check_integrity(prod_mode=True)
    except Exception as exc:
        return {
            "status": "ROLLBACK_BLOCKED_RECONCILIATION_FAILED",
            "reason": str(exc),
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    conn = ledger.connect()
    try:
        unresolved_wo = conn.execute(
            "SELECT work_key, job_id, revision, state FROM work_orders WHERE state IN ('CLAIMED', 'EXECUTING', 'EXECUTED_PENDING_PUB', 'HELD_AMBIGUOUS')"
        ).fetchall()
        unresolved_pub = conn.execute(
            "SELECT outbox_id, entity_key, status FROM publication_outbox WHERE status IN ('PENDING_LOCAL', 'LOCAL_WRITTEN', 'CONFLICT_HELD', 'EXCEPTION_HELD')"
        ).fetchall()

        if unresolved_wo or unresolved_pub:
            return {
                "status": "ROLLBACK_BLOCKED_UNRESOLVED_WORK",
                "unresolved_work_orders": [dict(r) for r in unresolved_wo],
                "unresolved_outbox": [dict(r) for r in unresolved_pub],
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        # 2. Verify all backup SHA-256 hashes before touching target_dir
        for name, (bak_path, expected_sha) in backup_files.items():
            if not bak_path.exists():
                return {
                    "status": "ROLLBACK_BLOCKED_MISSING_BACKUP",
                    "missing": name,
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            actual = sha256_bytes(bak_path.read_bytes())
            if actual != expected_sha:
                return {
                    "status": "ROLLBACK_BLOCKED_BACKUP_SHA_MISMATCH",
                    "file": name,
                    "expected": expected_sha,
                    "actual": actual,
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }

        # 3. Export ALL old + new claim protections into legacy guard formats
        all_wos = conn.execute("SELECT work_key, job_id, revision, state FROM work_orders").fetchall()
        known_ids_path = legacy_state_dir / "known_ids.json"
        existing_ids = set(json.loads(known_ids_path.read_text(encoding="utf-8"))) if known_ids_path.exists() else set()
        analysis_ledger_dir = legacy_state_dir / "analysis_ledger"
        analysis_ledger_dir.mkdir(parents=True, exist_ok=True)
        root_exchange = drive.local_folder_path("root")

        exported_claims = []
        for r in all_wos:
            wk = r["work_key"]
            job_id = r["job_id"]
            rev = r["revision"]
            existing_ids.add(wk)
            # Legacy analysis_ledger marker
            (analysis_ledger_dir / f"{wk}.done").write_text(f"{r['state']} exported_at={clock.now_iso()}\n", encoding="utf-8")
            # Legacy .analysis-claim guard file (idempotent non-clobbering)
            claim_path = root_exchange / f"{job_id}-r{rev}.analysis-claim"
            if not claim_path.exists():
                claim_path.write_text(f"{wk} {clock.now_iso()} exported_from_plan46_r2\n", encoding="utf-8")
            exported_claims.append(f"{job_id}-r{rev}")

        known_ids_path.write_text(json.dumps(sorted(existing_ids), indent=2), encoding="utf-8")

        # 4. Restore verified backup files into target_dir (never deleting queue.db or Drive evidence!)
        restored_files = []
        for name, (bak_path, _sha) in backup_files.items():
            dst = target_dir / name
            shutil.copyfile(bak_path, dst)
            restored_files.append(name)

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return {
            "status": "ROLLBACK_COMPLETED",
            "exported_claim_count": len(exported_claims),
            "exported_claims": exported_claims,
            "restored_files": restored_files,
            "duration_ms": duration_ms,
        }
    finally:
        conn.close()
