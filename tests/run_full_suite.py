"""Complete Plan 46 R2 Stage 2 Automated Test Harness.

Executes:
- 49 Baseline Tests (REG-01..22, OWN-01..04, REC-01..05, DB-01..04, DL-01..03,
  IDLE-01..03, REV-01..04, COST-01..02, ISO-01, MIG-01)
- 21 Supplemental Tests (SUP-01..SUP-21) covering all Coordinator R2 QC corrections

Total: 70 individually identifiable tests.
Zero production files touched, zero cloud inference, zero live Ollama inference.
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, List, Tuple

PROTO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROTO_ROOT))

from fixtures.synthetic_fixtures import (
    SYNTH_COORD_PUB,
    SYNTH_COORD_SEED,
    SYNTH_MAC_PUB,
    SYNTH_MAC_SEED,
    SYNTH_WRONG_PUB,
    SYNTH_WRONG_SEED,
    make_review_envelope,
    make_rfq_payload,
    make_work_order_envelope,
)
from src.clock import ControllableClock
from src.coordinator_sim import CoordinatorSimulator
from src.crypto_ed25519 import ed25519_selftest, sha256_bytes, sign_envelope, strict_json_loads, verify_envelope_signature
from src.fake_model import (
    JOB_ID_RE,
    FakeModelAdapter,
    SimulatedCrashError,
    compute_purchase_decision,
    evaluate_rfq,
    reconcile_purchase,
    validate_rfq_payload,
)
from src.gate_admin import restore_database, rollback_to_legacy, seed_historical_records
from src.sim_drive import SimulatedDrive
from src.watcher import Plan46Watcher
from tests.test_reg_legacy import run_reg_01_to_22


def _make_env(td: Path, start_utc: str = "2026-12-31T01:00:00Z", page_size: int = 2, **watcher_kwargs):
    clock = ControllableClock(start_utc=start_utc)
    drive = SimulatedDrive(td / "drive", clock, page_size=page_size)
    model = FakeModelAdapter(clock)
    watcher = Plan46Watcher(
        state_dir=td / "state",
        drive=drive,
        clock=clock,
        model=model,
        mac_signing_seed=SYNTH_MAC_SEED,
        mac_key_id="sim-mac-key-2026",
        coordinator_public_key=SYNTH_COORD_PUB,
        coordinator_key_id="sim-coord-key-2026",
        **watcher_kwargs,
    )
    watcher.ledger.initialize_explicit(seed_historical=watcher_kwargs.get("require_historical_seed", False))
    coord = CoordinatorSimulator(drive, clock, SYNTH_MAC_PUB, mac_key_id="sim-mac-key-2026")
    return clock, drive, model, watcher, coord


def _run_test(
    results: List[dict],
    test_id: str,
    suite_group: str,
    req_ref: str,
    setup: str,
    expected: str,
    exp_calls: int,
    fn: Callable[[Path], Tuple[str, int, dict]],
) -> None:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            actual_outcome, actual_calls, evidence = fn(Path(tmp))
            status = "PASS"
        except Exception as exc:
            actual_outcome = f"FAILED: {type(exc).__name__}: {exc}"
            actual_calls = -1
            evidence = {"error": f"{type(exc).__name__}: {exc}"}
            status = "FAIL"
    dur_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    results.append({
        "test_id": test_id,
        "suite_group": suite_group,
        "requirement_ref": req_ref,
        "provenance": "plan46_r2_offline_prototype",
        "setup_and_inputs": setup,
        "expected_outcome": expected,
        "actual_outcome": actual_outcome,
        "expected_model_calls": exp_calls,
        "actual_model_calls": actual_calls,
        "duration_ms": dur_ms,
        "status": status,
        "evidence": evidence,
    })


def run_baseline_new_27() -> Tuple[List[dict], dict]:
    results: List[dict] = []
    metrics = {"measured_rollback_ms": None}

    # --- OWN-01..04 ---
    def own01(td):
        clock, drive, model, w1, coord = _make_env(td)
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        data = make_work_order_envelope("J101-r1-01", "J101", 1)
        drive.remote_upload("pending", "J101-r1-01-Dispatch.json", data)
        # Simulate slow model so thread 2 attempts tick while thread 1 holds flock
        barrier = threading.Event()
        orig_infer = model.infer_rfq

        def slow_infer(*a, **kw):
            barrier.set()
            time.sleep(0.05)
            return orig_infer(*a, **kw)

        model.infer_rfq = slow_infer
        out1, out2 = {}, {}

        def r1():
            out1.update(w1.tick("w1"))

        def r2():
            barrier.wait(timeout=2.0)
            out2.update(w2.tick("w2"))

        t1, t2 = threading.Thread(target=r1), threading.Thread(target=r2)
        t1.start(); t2.start(); t1.join(); t2.join()
        assert model.total_calls == 1
        assert out2["status"] == "LOCKED_CONTENTION"
        assert coord.verify_remote_result_acceptance("J101-r1-01", "2026-12-31T02:00:00Z")["accepted"] is True
        return f"Concurrent lock prevented double claim; w2={out2['status']}; 1 call total", model.total_calls, {"w1": out1["status"], "w2": out2["status"]}

    _run_test(results, "OWN-01", "baseline_plan46_r2", "QC1-01 / Plan 46 R2 §8 OWN-01",
              "Two concurrent watcher threads race on valid J101-r1", "flock/BEGIN IMMEDIATE ensures exactly 1 claim & 1 model call", 1, own01)

    def own02(td):
        clock, drive, model, w, coord = _make_env(td)
        d1 = make_work_order_envelope("J102-r1-01", "J102", 1)
        drive.remote_upload("pending", "00_J102-r1-01-Dispatch.json", d1)
        w.tick("t1")
        # Upload identical duplicate ahead of valid J103
        drive.remote_upload("pending", "00_J102-r1-01-dup-Dispatch.json", d1)
        d2 = make_work_order_envelope("J103-r1-01", "J103", 1)
        drive.remote_upload("pending", "01_J103-r1-01-Dispatch.json", d2)
        r2 = w.tick("t2")
        assert model.total_calls == 2 and model.calls_for("J102-r1-01") == 1 and model.calls_for("J103-r1-01") == 1
        assert coord.verify_remote_result_acceptance("J103-r1-01", "2026-12-31T02:00:00Z")["accepted"] is True
        return "Identical duplicate skipped without starving J103", model.calls_for("J103-r1-01"), {"total_calls": model.total_calls, "scan": r2["scan"]}

    _run_test(results, "OWN-02", "baseline_plan46_r2", "QC1-01 / Plan 46 R2 §8 OWN-02",
              "Identical duplicate of completed J102 placed ahead of valid J103", "Duplicate skipped; J103 executes cleanly (1 call for J103)", 1, own02)

    def own03(td):
        clock, drive, model, w, coord = _make_env(td)
        d_a1 = make_work_order_envelope("J104-r1-01", "J104", 1, extra_note="v1")
        d_a2 = make_work_order_envelope("J104-r1-01", "J104", 1, extra_note="v2-conflict")
        d_b = make_work_order_envelope("J105-r1-01", "J105", 1)
        drive.remote_upload("pending", "00_J104-r1-01-a-Dispatch.json", d_a1)
        drive.remote_upload("pending", "01_J104-r1-01-b-Dispatch.json", d_a2)
        drive.remote_upload("pending", "02_J105-r1-01-Dispatch.json", d_b)
        w.tick("t1")
        assert model.calls_for("J104-r1-01") == 0 and model.calls_for("J105-r1-01") == 1
        assert len(drive.find_remote_by_name("outputs", "J104-r1-01-Conflict.json")) == 1
        assert coord.verify_remote_result_acceptance("J105-r1-01", "2026-12-31T02:00:00Z")["accepted"] is True
        return "Conflicting J104 held with 0 calls; valid J105 executed (1 call)", model.total_calls, {"j104_calls": 0, "j105_calls": 1}

    _run_test(results, "OWN-03", "baseline_plan46_r2", "QC1-01 / Plan 46 R2 §8 OWN-03",
              "Conflicting duplicate J104 files placed ahead of valid J105", "J104 held HELD_CONFLICT + Conflict.json (0 calls); J105 runs (1 call)", 1, own03)

    def own04(td):
        clock, drive, model, w, _ = _make_env(td)
        dup_key_raw = b'{"schema":"queue_envelope_v1","job_id":"J106","job_id":"J106","revision":1,"work_key":"J106-r1-01"}'
        null_rev = json.dumps({"schema": "queue_envelope_v1", "job_id": "J107", "revision": None, "work_key": "J107-r1-01"}).encode()
        missing_job = json.dumps({"schema": "queue_envelope_v1", "revision": 1, "work_key": "J108-r1-01"}).encode()
        drive.remote_upload("pending", "bad_dupkey.json", dup_key_raw)
        drive.remote_upload("pending", "bad_nullrev.json", null_rev)
        drive.remote_upload("pending", "bad_nojob.json", missing_job)
        r = w.tick("t1")
        assert model.total_calls == 0 and w.legacy_fallback_calls == 0
        assert r["scan"]["rejected"] == 3
        return "All 3 invalid dispatches rejected; 0 calls; 0 legacy fallback", model.total_calls, {"rejected": r["scan"]["rejected"], "legacy_fallback_calls": w.legacy_fallback_calls}

    _run_test(results, "OWN-04", "baseline_plan46_r2", "QC1-01 / QC1-05 / Plan 46 R2 §8 OWN-04",
              "Dispatches with duplicate JSON keys, null revision, missing job_id", "All 3 rejected, 0 model calls, 0 legacy fallback", 0, own04)

    # --- REC-01..05 ---
    def rec01(td):
        clock, drive, model, w, _ = _make_env(td)
        drive.remote_upload("pending", "J111-r1-01-Dispatch.json", make_work_order_envelope("J111-r1-01", "J111", 1))
        w.crash_point = "after_claimed_before_model"
        crashed = False
        try:
            w.tick("t1")
        except SimulatedCrashError:
            crashed = True
        assert crashed and model.total_calls == 0
        # Restart new watcher instance on same state
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        r2 = w2.tick("t2")
        conn = w2.ledger.connect()
        st = conn.execute("SELECT state, reason_code FROM work_orders WHERE work_key='J111-r1-01'").fetchone()
        conn.close()
        assert st["state"] == "HELD_AMBIGUOUS" and model.total_calls == 0
        assert len(drive.find_remote_by_name("outputs", "J111-r1-01-Held.json")) == 1
        return f"Crash at CLAIMED recovered to {st['state']}; 0 retries; Held.json published", model.total_calls, dict(st)

    _run_test(results, "REC-01", "baseline_plan46_r2", "QC1-02 / Plan 46 R2 §8 REC-01",
              "Simulated crash after CLAIMED, before model invocation", "Restart marks HELD_AMBIGUOUS, emits Held.json, 0 model calls", 0, rec01)

    def rec02(td):
        clock, drive, model, w, _ = _make_env(td)
        drive.remote_upload("pending", "J112-r1-01-Dispatch.json", make_work_order_envelope("J112-r1-01", "J112", 1))
        model.fault_by_key["J112-r1-01"] = "crash_during_model"
        crashed = False
        try:
            w.tick("t1")
        except SimulatedCrashError:
            crashed = True
        assert crashed and model.total_calls == 1
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        w2.tick("t2")
        w2.tick("t3")
        conn = w2.ledger.connect()
        st = conn.execute("SELECT state FROM work_orders WHERE work_key='J112-r1-01'").fetchone()
        bud = conn.execute("SELECT calls_reserved, calls_ambiguous FROM budget_ledger WHERE scope_key='GLOBAL_DAY'").fetchone()
        conn.close()
        assert st["state"] == "HELD_AMBIGUOUS" and model.total_calls == 1 and bud["calls_ambiguous"] == 1
        return "Crash during EXECUTING marked HELD_AMBIGUOUS, budget retained, 0 retry", model.total_calls, {"state": st["state"], "budget": dict(bud)}

    _run_test(results, "REC-02", "baseline_plan46_r2", "QC1-02 / Plan 46 R2 §8 REC-02",
              "Simulated kill-9 during model execution before DB commit", "HELD_AMBIGUOUS on restart, budget consumed, 1 total call (0 retry)", 1, rec02)

    def rec03(td):
        clock, drive, model, w, coord = _make_env(td)
        drive.remote_upload("pending", "J113-r1-01-Dispatch.json", make_work_order_envelope("J113-r1-01", "J113", 1))
        w.crash_point = "after_db_commit_before_pub"
        crashed = False
        try:
            w.tick("t1")
        except SimulatedCrashError:
            crashed = True
        assert crashed and model.total_calls == 1
        assert len(drive.find_remote_by_name("outputs", "J113-r1-01-Result.json")) == 0
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        w2.tick("t2")
        assert model.total_calls == 1  # Zero repeat inference!
        acc = coord.verify_remote_result_acceptance("J113-r1-01", "2026-12-31T02:00:00Z")
        assert acc["accepted"] is True
        return "Outbox replayed Result.json on restart with 0 repeat inference", model.total_calls, acc

    _run_test(results, "REC-03", "baseline_plan46_r2", "QC1-02 / Plan 46 R2 §8 REC-03",
              "Crash after DB commit (EXECUTED_PENDING_PUB), before Drive write", "Outbox replays Result.json -> COMPLETED; 1 total call (0 repeat)", 1, rec03)

    def rec04(td):
        clock, drive, model, w, _ = _make_env(td)
        drive.remote_upload("pending", "J114-r1-01-Dispatch.json", make_work_order_envelope("J114-r1-01", "J114", 1))
        w.crash_point = "after_db_commit_before_pub"
        try:
            w.tick("t1")
        except SimulatedCrashError:
            pass
        # Pre-place exact same payload bytes at destination to simulate prior write whose DB update was lost
        conn = w.ledger.connect()
        obx = conn.execute("SELECT target_filename, payload_json, payload_sha256 FROM publication_outbox WHERE entity_key='J114-r1-01' AND artifact_type='Result'").fetchone()
        conn.close()
        drive.local_write_excl("outputs", obx["target_filename"], obx["payload_json"].encode("utf-8"))
        writes_before = drive.local_write_count
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        w2.tick("t2")
        assert model.total_calls == 1
        conn = w2.ledger.connect()
        ost = conn.execute("SELECT status FROM publication_outbox WHERE entity_key='J114-r1-01' AND artifact_type='Result'").fetchone()["status"]
        conn.close()
        assert ost == "REMOTE_CONFIRMED"
        return f"Matching existing destination reconciled to {ost} without clobbering or repeating inference", model.total_calls, {"outbox_status": ost, "writes_before": writes_before}

    _run_test(results, "REC-04", "baseline_plan46_r2", "QC1-02 / Plan 46 R2 §8 REC-04",
              "Outbox replay when destination file already exists with identical SHA-256", "Reconciles cleanly to REMOTE_CONFIRMED without overwrite; 0 repeat inference (1 total)", 1, rec04)

    def rec05(td):
        clock, drive, model, w, _ = _make_env(td)
        drive.remote_upload("pending", "J115-r1-01-Dispatch.json", make_work_order_envelope("J115-r1-01", "J115", 1))
        w.crash_point = "after_db_commit_before_pub"
        try:
            w.tick("t1")
        except SimulatedCrashError:
            pass
        # Pre-place DIFFERENT bytes at destination
        drive.local_write_excl("outputs", "J115-r1-01-Result.json", b'{"tampered":"different bytes"}')
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        w2.tick("t2")
        conn = w2.ledger.connect()
        ost = conn.execute("SELECT status FROM publication_outbox WHERE entity_key='J115-r1-01' AND artifact_type='Result'").fetchone()["status"]
        wst = conn.execute("SELECT state FROM work_orders WHERE work_key='J115-r1-01'").fetchone()["state"]
        conn.close()
        assert ost == "CONFLICT_HELD" and wst == "HELD_CONFLICT" and model.total_calls == 1
        assert (drive.local_folder_path("outputs") / "J115-r1-01-Result.json").read_bytes() == b'{"tampered":"different bytes"}'
        return "Conflicting destination held CONFLICT_HELD; original file untouched; 0 repeat inference", model.total_calls, {"outbox_status": ost, "wo_state": wst}

    _run_test(results, "REC-05", "baseline_plan46_r2", "QC1-02 / Plan 46 R2 §8 REC-05",
              "Outbox replay when destination file already exists with different SHA-256", "CONFLICT_HELD, never clobbers destination, 0 repeat inference (1 total)", 1, rec05)

    # --- DB-01..04 ---
    def db01(td):
        clock, drive, model, w, _ = _make_env(td)
        seed_historical_records(w.ledger)
        drive.remote_upload("pending", "J008-r1-20261230-1749-44-Dispatch.json", make_work_order_envelope("J008-r1-20261230-1749-44", "J008", 1))
        w.ledger.db_path.unlink()
        r = w.tick("t1")
        assert r["status"] == "HALTED_DB_INTEGRITY" and r["reason_code"] == "DB_MISSING"
        assert model.total_calls == 0 and not w.ledger.db_path.exists()
        exc_files = [f for f in drive.local_list_files("status") if f.name.startswith("Mac-Recovery-Exception-")]
        assert len(exc_files) == 1
        return "Deleted queue.db triggered HALTED_DB_INTEGRITY (DB_MISSING); no empty DB recreated; 0 calls", model.total_calls, r

    _run_test(results, "DB-01", "baseline_plan46_r2", "QC2-A / Plan 46 R2 §8 DB-01",
              "queue.db deleted while db_initialized.json exists + historical J008 in Pending", "HALTED_DB_INTEGRITY (DB_MISSING), Mac-Recovery-Exception emitted, 0 calls", 0, db01)

    def db02(td):
        clock, drive, model, w, _ = _make_env(td)
        w.ledger.db_path.write_bytes(b"CORRUPTED_RANDOM_GARBAGE_BYTES_NOT_SQLITE" * 20)
        r = w.tick("t1")
        assert r["status"] == "HALTED_DB_INTEGRITY" and r["reason_code"] == "DB_CORRUPT" and model.total_calls == 0
        return "Corrupted queue.db caught by PRAGMA check -> HALTED_DB_INTEGRITY", model.total_calls, r

    _run_test(results, "DB-02", "baseline_plan46_r2", "QC2-A / Plan 46 R2 §8 DB-02",
              "Random corrupted bytes written into queue.db", "HALTED_DB_INTEGRITY (DB_CORRUPT), 0 claims, 0 calls", 0, db02)

    def db03(td):
        clock, drive, model, w, _ = _make_env(td)
        seed_historical_records(w.ledger)
        bak_path, _ = w.ledger.create_backup("early")
        # Run a new event so events.jsonl advances past backup
        w.ledger.append_event("EXTRA_EVENT", "J999", {"info": "newer"})
        # Roll back DB file to older backup without rolling back journal
        shutil.copyfile(bak_path, w.ledger.db_path)
        r = w.tick("t1")
        assert r["status"] == "HALTED_DB_INTEGRITY" and r["reason_code"] == "DB_RECONCILIATION_MISMATCH" and model.total_calls == 0
        # Also test missing historical seed check
        w2 = Plan46Watcher(td / "state2", drive, clock, model, SYNTH_MAC_SEED, require_historical_seed=True)
        w2.ledger.initialize_explicit(seed_historical=False)
        r2 = w2.tick("t2")
        assert r2["status"] == "HALTED_DB_INTEGRITY" and r2["reason_code"] == "HISTORICAL_SEED_MISSING"
        return "Stale DB behind journal and missing historical seed both halted fail-closed", model.total_calls, {"stale": r["reason_code"], "missing_seed": r2["reason_code"]}

    _run_test(results, "DB-03", "baseline_plan46_r2", "QC2-A / Plan 46 R2 §8 DB-03",
              "queue.db lags events.jsonl AND separate DB missing J001-J009 historical seed", "DB_RECONCILIATION_MISMATCH and HISTORICAL_SEED_MISSING halt with 0 calls", 0, db03)

    def db04(td):
        clock, drive, model, w, _ = _make_env(td)
        seed_historical_records(w.ledger)
        drive.remote_upload("pending", "J120-r1-01-Dispatch.json", make_work_order_envelope("J120-r1-01", "J120", 1))
        w.tick("t1")
        assert model.total_calls == 1
        # Delete DB after completion; restore from verified backup + events.jsonl + Drive Outputs
        w.ledger.db_path.unlink()
        rest = restore_database(w.ledger, drive, clock)
        assert rest["status"] in ("RESTORED_CLEAN", "RESTORED_WITH_UNCERTAIN_HELD")
        r_after = w.tick("t2")
        assert r_after["status"] != "HALTED_DB_INTEGRITY" and model.total_calls == 1
        return f"Restore succeeded ({rest['status']}) and resumed with 0 replays", model.total_calls, rest

    _run_test(results, "DB-04", "baseline_plan46_r2", "QC2-A / Plan 46 R2 §8 DB-04",
              "Complete J120, delete queue.db, run restore_database, resume watcher", "Restores verified state cleanly; 0 replays on subsequent tick (1 total call)", 1, db04)

    # --- DL-01..03 ---
    def dl01(td):
        clock, drive, model, w, _ = _make_env(td, start_utc="2026-12-31T02:05:00Z")
        drive.remote_upload("pending", "J121-r1-01-Dispatch.json", make_work_order_envelope("J121-r1-01", "J121", 1, deadline_utc="2026-12-31T02:00:00Z"))
        w.tick("t1")
        assert model.total_calls == 0
        assert len(drive.find_remote_by_name("outputs", "J121-r1-01-Expired.json")) == 1
        return "Expired dispatch rejected at Gate 1 with Expired.json and 0 calls", model.total_calls, {}

    _run_test(results, "DL-01", "baseline_plan46_r2", "QC2-B / Plan 46 R2 §8 DL-01",
              "Dispatch already past deadline_utc at discovery (Gate 1)", "EXPIRED + Expired.json, 0 model calls", 0, dl01)

    def dl02(td):
        clock, drive, model, w, coord = _make_env(td, start_utc="2026-12-31T01:59:00Z")
        drive.remote_upload("pending", "J122-r1-01-Dispatch.json", make_work_order_envelope("J122-r1-01", "J122", 1, deadline_utc="2026-12-31T02:00:00Z"))
        model.sleep_on_key["J122-r1-01"] = 120.0  # Mac sleeps 2 minutes during inference!
        r = w.tick("t1")
        w.tick("t2")  # Ensure no retry
        assert model.total_calls == 1
        assert r["wo_action"]["action"] == "EXPIRED_LATE_RESULT" and r["wo_action"]["sleep_detected"] is True
        assert len(drive.find_remote_by_name("outputs", "J122-r1-01-Result.json")) == 0
        late = drive.find_remote_by_name("outputs", "J122-r1-01-LateAudit.json")
        assert len(late) == 1 and strict_json_loads(late[0].content.decode())["accepted"] is False
        assert coord.verify_remote_result_acceptance("J122-r1-01", "2026-12-31T02:00:00Z")["accepted"] is False
        return "Sleep overrun caught at Gate 2; LateAudit (accepted=false) published; 0 Result; 0 retry", model.total_calls, r["wo_action"]

    _run_test(results, "DL-02", "baseline_plan46_r2", "QC2-B / Plan 46 R2 §8 DL-02",
              "Simulated 120s Mac sleep during inference pushing completion past deadline (Gate 2)", "EXPIRED_LATE_RESULT + LateAudit.json (accepted=false), no Result.json, 1 call (0 retry)", 1, dl02)

    def dl03(td):
        clock, drive, model, w, _ = _make_env(td, start_utc="2026-12-31T01:58:00Z")
        drive.remote_upload("pending", "J123-r1-01-Dispatch.json", make_work_order_envelope("J123-r1-01", "J123", 1, deadline_utc="2026-12-31T02:00:00Z"))
        w.crash_point = "after_db_commit_before_pub"
        try:
            w.tick("t1")
        except SimulatedCrashError:
            pass
        assert model.total_calls == 1
        # Advance clock past deadline before outbox publishes (Gate 3)
        clock.advance(300.0)
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        w2.tick("t2")
        assert model.total_calls == 1
        assert len(drive.find_remote_by_name("outputs", "J123-r1-01-Result.json")) == 0
        late = drive.find_remote_by_name("outputs", "J123-r1-01-LateAudit.json")
        assert len(late) == 1 and strict_json_loads(late[0].content.decode())["accepted"] is False
        return "Pending outbox downgraded to LateAudit.json at Gate 3; 0 Result; 0 repeat inference", model.total_calls, {"late_file": late[0].name}

    _run_test(results, "DL-03", "baseline_plan46_r2", "QC2-B / Plan 46 R2 §8 DL-03",
              "Outbox item pending during outage expires before publication (Gate 3)", "Downgraded to LateAudit.json (accepted=false), no Result.json, 1 total call (0 repeat)", 1, dl03)

    # --- IDLE-01..03 ---
    def idle01(td):
        clock, drive, model, w, _ = _make_env(td)
        drive.remote_upload("pending", "J131-r1-01-Dispatch.json", make_work_order_envelope("J131-r1-01", "J131", 1))
        drive.remote_upload("pending", "J132-r1-01-Dispatch.json", make_work_order_envelope("J132-r1-01", "J132", 1))
        w.tick("t1")  # Runs J131
        w.tick("t2")  # Runs J132
        r_idle1 = w.tick("idle1")
        r_idle2 = w.tick("idle2")
        assert model.total_calls == 2
        assert r_idle1["idle_proof_id"] is not None and r_idle1["model_calls"] == 0
        proofs = [f for f in drive.local_list_files("outputs") if f.name.startswith("LocalIdleProof-")]
        assert len(proofs) == 1
        p_obj = strict_json_loads(proofs[0].read_text())
        covered_keys = {i["entity_key"] for i in p_obj["covered_terminal_items"]}
        assert covered_keys == {"J131-r1-01", "J132-r1-01"}
        assert r_idle2["idle_proof_id"] is None and r_idle2["model_calls"] == 0 and r_idle2["local_writes"] == 0
        return "Idle #1 emitted 1 LocalIdleProof covering both jobs; Idle #2 did 0 writes & 0 calls", model.total_calls, {"proof": proofs[0].name, "idle2_writes": r_idle2["local_writes"]}

    _run_test(results, "IDLE-01", "baseline_plan46_r2", "QC1-03 / Plan 46 R2 §8 IDLE-01",
              "Two consecutive valid jobs followed by two idle ticks", "Per-job Results immediate; Idle #1 emits 1 LocalIdleProof covering both; Idle #2 writes 0 files, 0 calls", 2, idle01)

    def idle02(td):
        clock, drive, model, w, _ = _make_env(td)
        # Blocked (wrong winner) + Rejected (non-synthetic) + Expired + Held (timeout)
        model.fault_by_key["J133-r1-01"] = "wrong_winner"
        model.fault_by_key["J136-r1-01"] = "timeout"
        drive.remote_upload("pending", "J133-r1-01-Dispatch.json", make_work_order_envelope("J133-r1-01", "J133", 1))
        drive.remote_upload("pending", "J134-r1-01-Dispatch.json", make_work_order_envelope("J134-r1-01", "J134", 1, synthetic_only=False))
        drive.remote_upload("pending", "J135-r1-01-Dispatch.json", make_work_order_envelope("J135-r1-01", "J135", 1, deadline_utc="2020-01-01T00:00:00Z"))
        drive.remote_upload("pending", "J136-r1-01-Dispatch.json", make_work_order_envelope("J136-r1-01", "J136", 1))
        w.tick("t1")  # Processes scan rejects/expires + executes J133 (BLOCKED)
        w.tick("t2")  # Executes J136 (HELD_AMBIGUOUS timeout)
        r_idle1 = w.tick("idle1")
        r_idle2 = w.tick("idle2")
        proofs = [f for f in drive.local_list_files("outputs") if f.name.startswith("LocalIdleProof-")]
        assert len(proofs) == 1
        items = {i["entity_key"]: i["terminal_state"] for i in strict_json_loads(proofs[0].read_text())["covered_terminal_items"]}
        assert items == {"J133-r1-01": "BLOCKED", "J134-r1-01": "REJECTED", "J135-r1-01": "EXPIRED", "J136-r1-01": "HELD_AMBIGUOUS"}
        assert r_idle2["local_writes"] == 0 and r_idle2["model_calls"] == 0
        return "LocalIdleProof captured BLOCKED, REJECTED, EXPIRED, HELD_AMBIGUOUS; Idle #2 0 writes", model.total_calls, items

    _run_test(results, "IDLE-02", "baseline_plan46_r2", "QC1-03 / Plan 46 R2 §8 IDLE-02",
              "Blocked, Rejected, Expired, and Held jobs followed by 2 idle ticks", "All 4 non-COMPLETED terminal states covered in LocalIdleProof; Idle #2 0 writes/0 calls", 2, idle02)

    def idle03(td):
        clock, drive, model, w, coord = _make_env(td)
        w.tick("boot")  # Writes initial healthy Mac-Health-Snapshot (local_queue_empty=true)
        drive.pause_sync()
        drive.remote_upload("pending", "J137-r1-01-Dispatch.json", make_work_order_envelope("J137-r1-01", "J137", 1), sync_to_local=False)
        clock.advance(360.0)  # > 5 minutes unsynced remote pending!
        # Mac refreshes snapshot on HealthPing without seeing remote file
        drive.local_write_excl("status", "HealthPing-01.json", json.dumps({"ping_id": "p1"}).encode())
        w.tick("ping_tick")
        drive.flush_local_to_remote(force_all=True)
        snap = strict_json_loads((drive.local_folder_path("status") / "Mac-Health-Snapshot.json").read_text())
        assert snap["drive_sync_status"] == "LOCAL_MOUNT_ONLY_REMOTE_UNVERIFIED"
        assert snap["remote_queue_status"] == "UNKNOWN_FROM_LOCAL_HOST"
        health = coord.assess_distributed_health(overdue_threshold_sec=300.0)
        assert health["classification"] == "UNSYNCED_REMOTE_WORK" and model.total_calls == 0
        return f"Mac honestly reported local-only; Coordinator classified {health['classification']}; 0 calls", model.total_calls, health

    _run_test(results, "IDLE-03", "baseline_plan46_r2", "QC2-C / Plan 46 R2 §8 IDLE-03",
              "Local mount empty while remote Drive holds unsynced file > 5m", "Mac reports LOCAL_MOUNT_ONLY_REMOTE_UNVERIFIED; Coordinator detects UNSYNCED_REMOTE_WORK; 0 calls", 0, idle03)

    # --- REV-01..04 ---
    def rev01(td):
        clock, drive, model, w, coord = _make_env(td, require_coordinator_sig=True)
        tid = "20261231-0200-01"
        r0_bytes = make_review_envelope(tid, 0, "msg-r0", "OPEN", sign_seed=SYNTH_COORD_SEED)
        drive.remote_upload("engineering", f"Review-{tid}-r0-coordinator.json", r0_bytes)
        t1 = w.tick("t1")
        assert t1["rev_action"]["action"] == "REVIEW_REPLIED" and t1["rev_action"]["round"] == 1
        ver1 = coord.verify_mac_review_reply(f"Review-{tid}-r1-mac_worker.json")
        assert ver1["valid"] is True and ver1["obj"]["execution_identity"]["is_gemini_review"] is False
        assert ver1["obj"]["execution_identity"]["actual_model"] == "qwen3:8b"

        # Same-round Coordinator r1 REBUT referencing mac r1 message_id & sha256
        r1_bytes = make_review_envelope(tid, 1, "msg-r1", "REBUT", in_reply_to=ver1["obj"]["message_id"], parent_sha256=ver1["sha256"], sign_seed=SYNTH_COORD_SEED)
        drive.remote_upload("engineering", f"Review-{tid}-r1-coordinator.json", r1_bytes)
        t2 = w.tick("t2")
        assert t2["rev_action"]["action"] == "REVIEW_REPLIED" and t2["rev_action"]["round"] == 2
        ver2 = coord.verify_mac_review_reply(f"Review-{tid}-r2-mac_worker.json")
        assert ver2["valid"] is True and ver2["obj"]["disposition"] == "FINAL_VERDICT"

        # Final Coordinator disposition r2 AGREED permitted at cap (0 calls!)
        r2_bytes = make_review_envelope(tid, 2, "msg-r2", "AGREED", in_reply_to=ver2["obj"]["message_id"], parent_sha256=ver2["sha256"], sign_seed=SYNTH_COORD_SEED)
        drive.remote_upload("engineering", f"Review-{tid}-r2-coordinator.json", r2_bytes)
        t3 = w.tick("t3")
        assert t3["rev_action"]["action"] == "REVIEW_TERMINAL_ACCEPTED" and t3["model_calls"] == 0
        assert model.total_calls == 2
        return "Full 2-round review lifecycle (r0->r1->REBUT->r2->AGREED) verified with Ed25519 & exact identity", model.total_calls, {"r1_sha": ver1["sha256"][:12], "r2_sha": ver2["sha256"][:12]}

    _run_test(results, "REV-01", "baseline_plan46_r2", "QC1-04 / Plan 46 R2 §8 REV-01",
              "Chat r0 OPEN -> Mac r1 -> Chat r1 REBUT -> Mac r2 (cap=2) -> Chat r2 AGREED", "Same-round sender key works, r2 accepted at cap, is_gemini_review=false, AGREED closes loop (2 calls)", 2, rev01)

    def rev02(td):
        clock, drive, model, w, coord = _make_env(td, require_coordinator_sig=True)
        tid = "20261231-0205-02"
        drive.remote_upload("engineering", f"Review-{tid}-r0-coordinator.json", make_review_envelope(tid, 0, "m0", "OPEN", sign_seed=SYNTH_COORD_SEED))
        w.tick("t1")
        v1 = coord.verify_mac_review_reply(f"Review-{tid}-r1-mac_worker.json")
        drive.remote_upload("engineering", f"Review-{tid}-r1-coordinator.json", make_review_envelope(tid, 1, "m1", "REBUT", in_reply_to=v1["obj"]["message_id"], parent_sha256=v1["sha256"], sign_seed=SYNTH_COORD_SEED))
        w.tick("t2")
        v2 = coord.verify_mac_review_reply(f"Review-{tid}-r2-mac_worker.json")
        # Attempt r2 REBUT (would exceed cap=2)
        drive.remote_upload("engineering", f"Review-{tid}-r2-coordinator.json", make_review_envelope(tid, 2, "m2", "REBUT", in_reply_to=v2["obj"]["message_id"], parent_sha256=v2["sha256"], sign_seed=SYNTH_COORD_SEED))
        t3 = w.tick("t3")
        assert t3["rev_action"]["action"] == "REVIEW_REJECTED" and t3["rev_action"]["reason"] == "ROUND_CAP_EXCEEDED"
        assert t3["model_calls"] == 0 and model.total_calls == 2
        return "r2 REBUT past cap=2 rejected with ROUND_CAP_EXCEEDED and 0 calls", t3["model_calls"], t3["rev_action"]

    _run_test(results, "REV-02", "baseline_plan46_r2", "QC1-04 / Plan 46 R2 §8 REV-02",
              "Coordinator sends r2 REBUT after 2 reviewer rounds already completed", "Rejected ROUND_CAP_EXCEEDED, 0 additional model calls", 0, rev02)

    def rev03(td):
        clock, drive, model, w, coord = _make_env(td, require_coordinator_sig=True)
        tid = "20261231-0210-03"
        drive.remote_upload("engineering", f"Review-{tid}-r0-coordinator.json", make_review_envelope(tid, 0, "m0", "OPEN", sign_seed=SYNTH_COORD_SEED))
        w.tick("t1")
        v1 = coord.verify_mac_review_reply(f"Review-{tid}-r1-mac_worker.json")
        # Altered parent_sha256
        bad_parent = make_review_envelope(tid, 1, "m1-bad", "REBUT", in_reply_to=v1["obj"]["message_id"], parent_sha256="0" * 64, sign_seed=SYNTH_COORD_SEED)
        drive.remote_upload("engineering", f"Review-{tid}-r1-coordinator.json", bad_parent)
        t2 = w.tick("t2")
        assert t2["rev_action"]["reason"] == "PARENT_HASH_MISMATCH" and t2["model_calls"] == 0 and w.legacy_fallback_calls == 0
        # Wrong signing key on a new thread
        tid2 = "20261231-0211-04"
        wrong_sig = make_review_envelope(tid2, 0, "m0-wrong", "OPEN", sign_seed=SYNTH_WRONG_SEED)
        drive.remote_upload("engineering", f"Review-{tid2}-r0-coordinator.json", wrong_sig)
        t3 = w.tick("t3")
        assert "UNTRUSTED_ISSUER" in t3["rev_action"]["reason"] and t3["model_calls"] == 0 and w.legacy_fallback_calls == 0
        return "Altered parent_sha256 and wrong-key sender rejected with 0 calls and 0 legacy fallback", t2["model_calls"] + t3["model_calls"], {"parent_check": t2["rev_action"]["reason"], "sig_check": t3["rev_action"]["reason"]}

    _run_test(results, "REV-03", "baseline_plan46_r2", "QC1-04 / QC1-05 / Plan 46 R2 §8 REV-03",
              "Altered parent_sha256 AND wrong-key signed opening", "Rejected PARENT_HASH_MISMATCH & UNTRUSTED_ISSUER; 0 calls; 0 legacy fallback", 0, rev03)

    def rev04(td):
        clock, drive, model, w, _ = _make_env(td, authorized_threads={"20261231-9999-99": {"max_calls": 2}})
        tid = "20261231-0215-05"
        forged_cloud = make_review_envelope(tid, 0, "m0-cloud", "OPEN", cloud_review_opt_in=True)
        drive.remote_upload("engineering", f"Review-{tid}-r0-coordinator.json", forged_cloud)
        t1 = w.tick("t1")
        assert t1["rev_action"]["action"] == "REVIEW_REJECTED" and "CLOUD_DISABLED" in t1["rev_action"]["reason"]
        assert model.total_calls == 0 and model.cloud_invocations == 0 and w.legacy_fallback_calls == 0
        return "Forged cloud_review_opt_in rejected before execution; 0 cloud & 0 legacy calls", model.total_calls, t1["rev_action"]

    _run_test(results, "REV-04", "baseline_plan46_r2", "QC1-05 / Plan 46 R2 §8 REV-04",
              "Forged opening JSON requesting cloud_review_opt_in without grant", "Rejected UNTRUSTED_ISSUER_CLOUD_DISABLED, 0 calls, 0 cloud calls, 0 legacy fallback", 0, rev04)

    # --- COST-01..02 ---
    def cost01(td):
        clock, drive, model, w, _ = _make_env(td, daily_call_cap=1, daily_token_cap=2500)
        drive.remote_upload("pending", "J141-r1-01-Dispatch.json", make_work_order_envelope("J141-r1-01", "J141", 1))
        drive.remote_upload("pending", "J142-r1-01-Dispatch.json", make_work_order_envelope("J142-r1-01", "J142", 1))
        w.tick("t1")
        t2 = w.tick("t2")
        assert model.total_calls == 1 and t2["wo_action"]["action"] == "REJECTED" and "CAP_EXCEEDED" in t2["wo_action"]["reason"]
        return f"Second order rejected pre-call ({t2['wo_action']['reason']}); 0 excess calls", t2["model_calls"], t2["wo_action"]

    _run_test(results, "COST-01", "baseline_plan46_r2", "QC1-05 / Plan 46 R2 §8 COST-01",
              "Daily call cap=1 / token cap=2500 with two valid work orders", "Order 1 runs; Order 2 rejected pre-call with 0 calls", 0, cost01)

    def cost02(td):
        clock, drive, model, w, coord = _make_env(td)
        model.ollama_reachable = False
        drive.remote_upload("pending", "J143-r1-01-Dispatch.json", make_work_order_envelope("J143-r1-01", "J143", 1))
        t1 = w.tick("t1")
        assert t1["wo_action"]["action"] == "DEFERRED_DEGRADED"
        assert model.total_calls == 0 and model.cloud_invocations == 0 and w.legacy_fallback_calls == 0
        health = coord.assess_distributed_health()
        assert health["classification"] == "CONFIRMED_DEGRADED"
        return "Ollama offline marked CONFIRMED_DEGRADED, held job, 0 cloud fallback", model.total_calls, {"action": t1["wo_action"], "health": health["classification"]}

    _run_test(results, "COST-02", "baseline_plan46_r2", "QC1-05 / Plan 46 R2 §8 COST-02",
              "Simulated Ollama unreachable while valid local job pending", "Marks DEGRADED, holds job, 0 cloud calls, 0 fallback", 0, cost02)

    # --- ISO-01 ---
    def iso01(td):
        clock, drive, model, w, _ = _make_env(td)
        model.fault_by_key["J151-r1-01"] = "tool_denial_exit_0"
        model.fault_by_key["J152-r1-01"] = "unpinned_model"
        drive.remote_upload("pending", "J151-r1-01-Dispatch.json", make_work_order_envelope("J151-r1-01", "J151", 1))
        drive.remote_upload("pending", "J152-r1-01-Dispatch.json", make_work_order_envelope("J152-r1-01", "J152", 1))
        t1 = w.tick("t1")
        t2 = w.tick("t2")
        t3 = w.tick("t3")  # Ensure 0 retries
        assert t1["wo_action"]["reason"] == "TOOL_DENIAL_DETECTED"
        assert t2["wo_action"]["reason"] == "UNPINNED_MODEL_RETURNED"
        assert t3["model_calls"] == 0 and model.total_calls == 2
        return "Exit-0 denied-tool stderr and unpinned model both caught -> HELD_AMBIGUOUS, 0 retries", model.total_calls, {"j151": t1["wo_action"], "j152": t2["wo_action"]}

    _run_test(results, "ISO-01", "baseline_plan46_r2", "ER-QC-02 / Plan 46 R2 §8 ISO-01",
              "Adapter returns exit=0 with tool-denial stderr (J151) and unpinned model ID (J152)", "Both HELD_AMBIGUOUS (TOOL_DENIAL_DETECTED & UNPINNED_MODEL_RETURNED), 2 calls total, 0 retries", 2, iso01)

    # --- MIG-01 ---
    def mig01(td):
        clock, drive, model, w, _ = _make_env(td, require_historical_seed=True)
        seed_historical_records(w.ledger)
        conn = w.ledger.connect()
        hist_rows = conn.execute("SELECT job_id, state, dispatch_filename FROM work_orders WHERE is_historical=1").fetchall()
        conn.close()
        hist = {r["job_id"]: r["state"] for r in hist_rows}
        hist_files = {r["job_id"]: r["dispatch_filename"] for r in hist_rows}
        assert hist["J004"] == "HISTORICAL_FAILED_QC"
        assert hist["J006"] == "HISTORICAL_FAILED_LOGIC_QC"
        assert hist["J007"] == "HISTORICAL_BLOCKED_DISCREPANCY"
        assert hist["J009"] == "HISTORICAL_COMPLETED"
        expected_hist_files = {
            "J001": "Chat-to-Gemini-20261229-1823-29.md",
            "J002": "Chat-to-Gemini-20261229-1841-31.md",
            "J003": "Chat-to-Gemini-20261229-2106-31.md",
            "J004": "Chat-to-Gemini-20261229-2109-33.md",
            "J005": "Chat-to-Gemini-20261230-1701-39.md",
            "J006": "Chat-to-Gemini-20261230-1701-40.md",
            "J007": "Chat-to-Gemini-20261230-1728-42.md",
            "J008": "Chat-to-Gemini-20261230-1749-44.md",
            "J009": "Chat-to-Gemini-20261230-1834-46.md",
        }
        assert hist_files == expected_hist_files, f"Historical filename mismatch: {hist_files}"
        # Attempt to replay J007 under new watcher -> 0 model calls
        drive.remote_upload("pending", "J007-r1-replay-Dispatch.json", make_work_order_envelope("J007-r1-20261230-1728-42", "J007", 1))
        w.tick("t_replay")
        assert model.total_calls == 0

        # Prepare verified legacy backups and perform timed rollback
        bak_dir = td / "backups"
        bak_dir.mkdir()
        b_gate = bak_dir / "gate.py.bak"
        b_gate.write_text("# verified legacy gate backup\n", encoding="utf-8")
        b_man = bak_dir / "analysis_manifest.json.bak"
        b_man.write_text('{"schema_version": 2}\n', encoding="utf-8")
        backup_map = {
            "gate.py": (b_gate, sha256_bytes(b_gate.read_bytes())),
            "analysis_manifest.json": (b_man, sha256_bytes(b_man.read_bytes())),
        }
        rb = rollback_to_legacy(w.ledger, drive, td / "legacy_state", backup_map, td / "restored_target", clock)
        assert rb["status"] == "ROLLBACK_COMPLETED" and rb["exported_claim_count"] == 9
        metrics["measured_rollback_ms"] = rb["duration_ms"]
        # Verify exported legacy claim files prevent replay of J001..J009
        for jid in ("J004", "J006", "J007", "J009"):
            assert (drive.local_folder_path("root") / f"{jid}-r1.analysis-claim").exists()
        assert (td / "restored_target" / "gate.py").exists()
        return f"Seeded J001-J009 accurately; 0 replays; rollback completed in {rb['duration_ms']}ms with 9 claims exported", model.total_calls, rb

    _run_test(results, "MIG-01", "baseline_plan46_r2", "QC1-06 / Plan 46 R2 §8 MIG-01",
              "Seed J001-J009 (exact fail/block outcomes) + test replay + timed rollback to legacy watcher", "Exact outcomes preserved, 0 replays, rollback completes & exports all claims with measured time", 0, mig01)

    return results, metrics


def run_supplemental_21() -> List[dict]:
    results: List[dict] = []

    # SUP-01: Two valid jobs arriving simultaneously
    def sup01(td):
        clock, drive, model, w, coord = _make_env(td)
        drive.remote_upload("pending", "J201-r1-01-Dispatch.json", make_work_order_envelope("J201-r1-01", "J201", 1))
        drive.remote_upload("pending", "J202-r1-01-Dispatch.json", make_work_order_envelope("J202-r1-01", "J202", 1))
        t1 = w.tick("t1")
        t2 = w.tick("t2")
        t3 = w.tick("t3")
        assert model.total_calls == 2 and model.calls_for("J201-r1-01") == 1 and model.calls_for("J202-r1-01") == 1
        assert coord.verify_remote_result_acceptance("J201-r1-01", "2026-12-31T02:00:00Z")["accepted"] is True
        assert coord.verify_remote_result_acceptance("J202-r1-01", "2026-12-31T02:00:00Z")["accepted"] is True
        assert t3["model_calls"] == 0
        return "Both simultaneously arriving jobs validated; J201 ran tick 1, J202 ran tick 2, tick 3 idle", model.total_calls, {"t1": t1["wo_action"]["work_key"], "t2": t2["wo_action"]["work_key"]}

    _run_test(results, "SUP-01", "supplemental_r2_qc", "R2 QC1-01 / §4 Supplemental #1",
              "Two valid jobs (J201, J202) arrive simultaneously in Pending", "Tick 1 runs J201 (J202 stays VALIDATED); Tick 2 runs J202; 2 calls total", 2, sup01)

    # SUP-02: Validated backlog surviving a restart
    def sup02(td):
        clock, drive, model, w1, coord = _make_env(td)
        drive.remote_upload("pending", "J203-r1-01-Dispatch.json", make_work_order_envelope("J203-r1-01", "J203", 1))
        drive.remote_upload("pending", "J204-r1-01-Dispatch.json", make_work_order_envelope("J204-r1-01", "J204", 1))
        w1.tick("t1")
        assert model.calls_for("J203-r1-01") == 1 and model.calls_for("J204-r1-01") == 0
        # Full watcher restart (new process/instance)
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        w2.tick("t2_after_restart")
        w2.tick("t3_idle")
        assert model.calls_for("J203-r1-01") == 1 and model.calls_for("J204-r1-01") == 1
        assert coord.verify_remote_result_acceptance("J204-r1-01", "2026-12-31T02:00:00Z")["accepted"] is True
        return "Validated backlog J204 survived restart after J203 and executed exactly once", model.total_calls, {"j203_calls": 1, "j204_calls": 1}

    _run_test(results, "SUP-02", "supplemental_r2_qc", "R2 QC1-01 / §4 Supplemental #2",
              "Submit J203 & J204 together; restart watcher after J203 completes", "J204 resumes from VALIDATED backlog and runs exactly once (2 total calls)", 2, sup02)

    # SUP-03: Conflicting duplicates on separate simulated Drive pages
    def sup03(td):
        clock, drive, model, w, coord = _make_env(td, page_size=1)  # Force every file onto its own Drive page!
        drive.remote_upload("pending", "01_J205-copy1-Dispatch.json", make_work_order_envelope("J205-r1-01", "J205", 1, extra_note="page1"))
        drive.remote_upload("pending", "02_J206-valid-Dispatch.json", make_work_order_envelope("J206-r1-01", "J206", 1))
        drive.remote_upload("pending", "03_J205-copy2-Dispatch.json", make_work_order_envelope("J205-r1-01", "J205", 1, extra_note="page3"))
        items, pages = coord.list_folder_paginated("pending")
        assert pages >= 3 and len(items) == 3
        w.tick("t1")
        assert model.calls_for("J205-r1-01") == 0 and model.calls_for("J206-r1-01") == 1
        assert coord.verify_remote_result_acceptance("J206-r1-01", "2026-12-31T02:00:00Z")["accepted"] is True
        return f"Grouped across {pages} Drive pages: 0 calls for conflicting J205, 1 call for valid J206", model.total_calls, {"pages": pages, "j205_calls": 0, "j206_calls": 1}

    _run_test(results, "SUP-03", "supplemental_r2_qc", "R2 QC1-01 / §4 Supplemental #3",
              "page_size=1: conflicting J205 copies on pages 1 and 3, valid J206 on page 2", "0 calls for J205 (first copy never executes), 1 call for J206", 1, sup03)

    # SUP-04: Preserve previous terminal outcome when subsequent conflict arrives
    def sup04(td):
        clock, drive, model, w, _ = _make_env(td)
        drive.remote_upload("pending", "J207-r1-01-Dispatch.json", make_work_order_envelope("J207-r1-01", "J207", 1, extra_note="orig"))
        w.tick("t1")
        assert model.total_calls == 1
        # Later conflicting copy with same job_id+revision, different bytes
        drive.remote_upload("pending", "J207-r1-01-conflict-Dispatch.json", make_work_order_envelope("J207-r1-01", "J207", 1, extra_note="later-conflict"))
        w.tick("t2")
        conn = w.ledger.connect()
        wo = conn.execute("SELECT state FROM work_orders WHERE job_id='J207' AND revision=1").fetchone()
        confs = conn.execute("SELECT * FROM work_order_conflicts WHERE job_id='J207' AND revision=1").fetchall()
        conn.close()
        assert wo["state"] == "COMPLETED" and len(confs) == 1 and model.total_calls == 1
        return "Prior COMPLETED outcome preserved in work_orders; subsequent conflict recorded separately", model.total_calls, {"wo_state": wo["state"], "conflict_rows": len(confs)}

    _run_test(results, "SUP-04", "supplemental_r2_qc", "R2 QC1-01 / §2A",
              "J207 completes; later conflicting bytes arrive for J207 rev 1", "work_orders retains COMPLETED; work_order_conflicts logs conflict; 0 extra calls (1 total)", 1, sup04)

    # SUP-05: Crash during publication (partial bytes written)
    def sup05(td):
        clock, drive, model, w, _ = _make_env(td)
        drive.remote_upload("pending", "J210-r1-01-Dispatch.json", make_work_order_envelope("J210-r1-01", "J210", 1))
        w.partial_write_bytes = 25  # Crash mid-write after 25 truncated bytes on Result publication!
        w.partial_write_artifact_type = "Result"
        crashed = False
        try:
            w.tick("t1")
        except SimulatedCrashError:
            crashed = True
        assert crashed and model.total_calls == 1
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        w2.tick("t2")
        conn = w2.ledger.connect()
        ost = conn.execute("SELECT status, last_error FROM publication_outbox WHERE entity_key='J210-r1-01' AND artifact_type='Result'").fetchone()
        conn.close()
        assert ost["status"] == "CONFLICT_HELD" and model.total_calls == 1
        return f"Partial crash write detected on restart -> {ost['status']} ({ost['last_error']}); 0 repeat inference", model.total_calls, dict(ost)

    _run_test(results, "SUP-05", "supplemental_r2_qc", "R2 QC1-02 / §4 Supplemental #4",
              "Simulated crash mid-local-write leaving 25 truncated bytes at destination", "Restart detects partial/mismatched SHA -> CONFLICT_HELD, 0 repeat inference (1 total)", 1, sup05)

    # SUP-06: Crash after publication but before local confirmation
    def sup06(td):
        clock, drive, model, w, coord = _make_env(td)
        drive.remote_upload("pending", "J211-r1-01-Dispatch.json", make_work_order_envelope("J211-r1-01", "J211", 1))
        w.crash_point = "after_local_write_before_confirm"
        w.crash_artifact_type = "Result"
        crashed = False
        try:
            w.tick("t1")
        except SimulatedCrashError:
            crashed = True
        assert crashed and model.total_calls == 1
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        w2.tick("t2")
        assert model.total_calls == 1
        acc = coord.verify_remote_result_acceptance("J211-r1-01", "2026-12-31T02:00:00Z")
        assert acc["accepted"] is True
        conn = w2.ledger.connect()
        st = conn.execute("SELECT state FROM work_orders WHERE work_key='J211-r1-01'").fetchone()["state"]
        conn.close()
        assert st == "COMPLETED"
        return "Crash after local write before DB confirm reconciled cleanly by SHA-256 -> COMPLETED; 0 repeat", model.total_calls, acc

    _run_test(results, "SUP-06", "supplemental_r2_qc", "R2 QC1-02 / §4 Supplemental #5",
              "Crash immediately after local O_EXCL write succeeded, before SQLite status updated", "Restart reconciles exact SHA-256 -> REMOTE_CONFIRMED -> COMPLETED; 1 total call (0 repeat)", 1, sup06)

    # SUP-07: Remote Drive delivery exceptions (duplicate Drive IDs & partial remote upload)
    def sup07(td):
        clock, drive, model, w, coord = _make_env(td)
        # Subcase A: Duplicate remote Drive IDs
        drive.remote_upload("pending", "J212-r1-01-Dispatch.json", make_work_order_envelope("J212-r1-01", "J212", 1))
        drive.inject_next_upload_duplicate_id()
        # Note: ACK uploads first, so inject on Result by pausing sync after ACK or overriding after ACK
        w.skip_remote_confirm_in_tick = True
        w.tick("t1")
        # Now manually corrupt remote copy of J212-r1-01-Result.json by adding a second remote file with same name
        res_bytes = (drive.local_folder_path("outputs") / "J212-r1-01-Result.json").read_bytes()
        drive.remote_upload("outputs", "J212-r1-01-Result.json", res_bytes, sync_to_local=False)
        w.skip_remote_confirm_in_tick = False
        w.tick("t2")
        conn = w.ledger.connect()
        ost = conn.execute("SELECT status, last_error FROM publication_outbox WHERE entity_key='J212-r1-01' AND artifact_type='Result'").fetchone()
        conn.close()
        assert ost["status"] == "EXCEPTION_HELD" and "DUPLICATE_REMOTE_FILES" in ost["last_error"]
        assert coord.verify_remote_result_acceptance("J212-r1-01", "2026-12-31T02:00:00Z")["status"] == "CONFLICT_DUPLICATE_DRIVE_IDS"
        assert model.total_calls == 1
        return "Duplicate remote Drive IDs caught independently -> EXCEPTION_HELD; Coordinator rejected; 0 repeat", model.total_calls, dict(ost)

    _run_test(results, "SUP-07", "supplemental_r2_qc", "R2 QC1-02 / §2B",
              "Duplicate remote Drive IDs created for J212-r1-01-Result.json", "Outbox enters EXCEPTION_HELD, Coordinator rejects CONFLICT_DUPLICATE_DRIVE_IDS, 0 repeat (1 total)", 1, sup07)

    # SUP-08: Crash during idle-proof publication
    def sup08(td):
        clock, drive, model, w, _ = _make_env(td)
        drive.remote_upload("pending", "J215-r1-01-Dispatch.json", make_work_order_envelope("J215-r1-01", "J215", 1))
        w.tick("t1")
        w.crash_point = "during_idle_proof_pub"
        crashed = False
        try:
            w.tick("idle_crash")
        except SimulatedCrashError:
            crashed = True
        assert crashed
        # Restart and recover the exact same proof once; then subsequent idle tick does 0 writes!
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        r_rec = w2.tick("idle_recover")
        r_next = w2.tick("idle_clean")
        proofs = [f for f in drive.local_list_files("outputs") if f.name.startswith("LocalIdleProof-")]
        assert len(proofs) == 1
        assert r_next["local_writes"] == 0 and r_next["model_calls"] == 0 and model.total_calls == 1
        return "Recovered exact same LocalIdleProof once after mid-publish crash; next idle tick 0 writes/0 calls", model.total_calls, {"proof_count": len(proofs), "next_idle_writes": r_next["local_writes"]}

    _run_test(results, "SUP-08", "supplemental_r2_qc", "R2 QC1-03 / §4 Supplemental #6",
              "Crash after LocalIdleProof local write, before marking idle_covered=1 in SQLite", "Restart reconciles same proof_id once (1 proof total); next idle tick 0 writes, 0 calls", 1, sup08)

    # SUP-09: Simultaneous loss of DB and local journal (plus stale backup & missing Drive result)
    def sup09(td):
        clock, drive, model, w, _ = _make_env(td)
        seed_historical_records(w.ledger)
        early_bak, _ = w.ledger.create_backup("before_j220")
        # Pause sync so J220's ACK/Result are absent remotely while an execution attempt occurs
        drive.remote_upload("pending", "J220-r1-01-Dispatch.json", make_work_order_envelope("J220-r1-01", "J220", 1))
        drive.pause_sync()
        model.fault_by_key["J220-r1-01"] = "crash_during_model"
        try:
            w.tick("t1_attempt")
        except SimulatedCrashError:
            pass
        assert model.total_calls == 1
        # Simulate catastrophic simultaneous loss of queue.db AND events.jsonl!
        w.ledger.db_path.unlink()
        w.ledger.journal_path.unlink()
        # Tick must fail closed (HALTED_DB_INTEGRITY), never silently init empty DB!
        r_halt = w.tick("t2_halt")
        assert r_halt["status"] == "HALTED_DB_INTEGRITY" and r_halt["reason_code"] == "DB_AND_JOURNAL_MISSING"
        # Restore from stale early backup with missing journal and absent Drive output
        rest = restore_database(w.ledger, drive, clock, backup_path=early_bak)
        assert rest["status"] == "RESTORED_WITH_UNCERTAIN_HELD" and rest["held_uncertain"] >= 1
        # Resume watcher -> J220 MUST NOT replay!
        drive.resume_sync(flush=False)
        r_res = w.tick("t3_resume")
        assert model.total_calls == 1
        conn = w.ledger.connect()
        st = conn.execute("SELECT state, reason_code FROM work_orders WHERE job_id='J220'").fetchone()
        conn.close()
        assert st["state"] == "HELD_AMBIGUOUS" and st["reason_code"] == "UNCERTAIN_HISTORY_JOURNAL_LOST"
        return "Simultaneous DB+journal loss halted; restore held uncertain J220 as HELD_AMBIGUOUS; 0 replay", model.total_calls, {"halt": r_halt["reason_code"], "restore": rest, "j220": dict(st)}

    _run_test(results, "SUP-09", "supplemental_r2_qc", "R2 QC2-A / §4 Supplemental #7",
              "Attempt J220, lose BOTH queue.db and events.jsonl, restore from stale backup with absent Drive result", "Halts DB_AND_JOURNAL_MISSING; restore holds J220 as HELD_AMBIGUOUS; 0 replay (1 total call)", 1, sup09)

    # SUP-10: Exact deadline equality (now == deadline_utc)
    def sup10(td):
        clock, drive, model, w, coord = _make_env(td, start_utc="2026-12-31T02:00:00Z")
        # Gate 1 equality: now == deadline_utc -> EXPIRED, 0 calls
        drive.remote_upload("pending", "J225-r1-01-Dispatch.json", make_work_order_envelope("J225-r1-01", "J225", 1, deadline_utc="2026-12-31T02:00:00Z"))
        w.tick("gate1_eq")
        assert model.total_calls == 0 and len(drive.find_remote_by_name("outputs", "J225-r1-01-Expired.json")) == 1
        # Gate 2 equality: starts 5s before deadline, inference takes exactly 5s -> finishes at exact equality -> LATE!
        drive.remote_upload("pending", "J226-r1-01-Dispatch.json", make_work_order_envelope("J226-r1-01", "J226", 1, deadline_utc="2026-12-31T02:00:05Z"))
        model.default_latency_sec = 5.0
        r2 = w.tick("gate2_eq")
        assert r2["wo_action"]["action"] == "EXPIRED_LATE_RESULT" and model.total_calls == 1
        assert len(drive.find_remote_by_name("outputs", "J226-r1-01-LateAudit.json")) == 1
        # Gate 4 equality: remote created_utc == deadline_utc -> Coordinator rejects as LATE
        drive.remote_upload("pending", "J227-r1-01-Dispatch.json", make_work_order_envelope("J227-r1-01", "J227", 1, deadline_utc="2026-12-31T02:01:00Z"))
        drive.set_sync_delay(50.0)  # Local completes at 02:00:10, remote arrives at exact 02:01:00
        w.tick("gate4_local")
        clock.advance(50.0)
        drive.flush_local_to_remote()
        acc = coord.verify_remote_result_acceptance("J227-r1-01", "2026-12-31T02:01:00Z")
        assert acc["accepted"] is False and acc["status"] == "REJECTED_LATE_REMOTE_DELIVERY"
        return "Exact deadline equality failed closed at Gate 1 (EXPIRED), Gate 2 (LateAudit), and Gate 4 (Rejected)", model.total_calls, {"gate4": acc}

    _run_test(results, "SUP-10", "supplemental_r2_qc", "R2 QC2-B / §4 Supplemental #8",
              "Exact deadline equality (now == deadline_utc) tested at Gate 1, Gate 2, and Gate 4", "Fail-closed EXPIRED/LATE at all three boundaries (2 model calls for Gate 2 & 4)", 2, sup10)

    # SUP-11: Delayed remote delivery past deadline after timely local write
    def sup11(td):
        clock, drive, model, w, coord = _make_env(td, start_utc="2026-12-31T01:59:00Z")
        dl = "2026-12-31T02:00:00Z"
        drive.remote_upload("pending", "J228-r1-01-Dispatch.json", make_work_order_envelope("J228-r1-01", "J228", 1, deadline_utc=dl))
        drive.set_sync_delay(120.0)  # Timely local write at 01:59:05, but remote sync lands at 02:01:05!
        w.tick("t1_timely_local")
        assert model.total_calls == 1
        clock.advance(125.0)
        drive.flush_local_to_remote()
        acc = coord.verify_remote_result_acceptance("J228-r1-01", dl)
        assert acc["accepted"] is False and acc["status"] == "REJECTED_LATE_REMOTE_DELIVERY"
        # Next Mac tick reconciles late remote delivery into EXPIRED_LATE_RESULT + LateAudit with 0 replay
        drive.set_sync_delay(0.0)  # Sync recovered after the earlier outage
        w.tick("t2_reconcile")
        assert model.total_calls == 1
        late_files = drive.find_remote_by_name("outputs", "J228-r1-01-LateAudit.json")
        assert len(late_files) == 1
        late_obj = strict_json_loads(late_files[0].content.decode("utf-8"))
        assert late_obj["accepted"] is False and late_obj["reason_code"] == "DEADLINE_EXCEEDED_REMOTE_DELIVERY"
        return "Timely local write with delayed remote sync rejected by Coordinator Gate 4 & audited late; 0 replay", model.total_calls, {"gate4": acc, "late_reason": late_obj["reason_code"]}

    _run_test(results, "SUP-11", "supplemental_r2_qc", "R2 QC2-B / §4 Supplemental #9",
              "Local write finishes 55s before deadline; Drive sync delayed 120s past deadline", "Coordinator rejects REJECTED_LATE_REMOTE_DELIVERY; Mac emits LateAudit; 1 total call (0 replay)", 1, sup11)

    # SUP-12: Clock jump + restart after expiration with matching local bytes
    def sup12(td):
        clock, drive, model, w, coord = _make_env(td, start_utc="2026-12-31T01:58:00Z")
        dl = "2026-12-31T02:00:00Z"
        drive.remote_upload("pending", "J229-r1-01-Dispatch.json", make_work_order_envelope("J229-r1-01", "J229", 1, deadline_utc=dl))
        # Local write completes timely while sync is paused, then crash before confirmation, then clock jumps past deadline!
        drive.pause_sync()
        w.simulate_clock_jump_during_exec = 30.0  # Detectable 30s forward clock jump (still before deadline)
        w.crash_point = "after_local_write_before_confirm"
        w.crash_artifact_type = "Result"
        try:
            w.tick("t1")
        except SimulatedCrashError:
            pass
        assert model.total_calls == 1
        local_res = strict_json_loads((drive.local_folder_path("outputs") / "J229-r1-01-Result.json").read_text())
        assert local_res["execution_identity"]["clock_anomaly"] is True
        # Advance past deadline, restart watcher, resume sync -> Gate 3 sees expiry -> LateAudit, no accepted result, 0 replay!
        clock.advance(200.0)
        drive.resume_sync(flush=False)
        w2 = Plan46Watcher(td / "state", drive, clock, model, SYNTH_MAC_SEED)
        w2.tick("t2_restart_after_expiry")
        assert model.total_calls == 1
        assert len(drive.find_remote_by_name("outputs", "J229-r1-01-LateAudit.json")) == 1
        assert coord.verify_remote_result_acceptance("J229-r1-01", dl)["accepted"] is False
        return "Clock jump flagged; restart after expiry with matching local bytes downgraded to LateAudit; 0 replay", model.total_calls, {"clock_anomaly": True}

    _run_test(results, "SUP-12", "supplemental_r2_qc", "R2 QC2-B / §2D",
              "Clock jump during exec + crash before confirm + restart after expiration with matching local bytes", "clock_anomaly=True; restart downgrades to LateAudit; Coordinator does not accept; 0 replay (1 total)", 1, sup12)

    # SUP-13: ACK without completion
    def sup13(td):
        clock, drive, model, w, coord = _make_env(td)
        drive.remote_upload("pending", "J230-r1-01-Dispatch.json", make_work_order_envelope("J230-r1-01", "J230", 1))
        w.crash_point = "after_claimed_before_model"
        try:
            w.tick("t1_ack_then_crash")
        except SimulatedCrashError:
            pass
        # ACK is on Drive, worker crashed before Result; advance 6 minutes without restart
        clock.advance(360.0)
        health = coord.assess_distributed_health(ack_timeout_sec=300.0)
        assert health["classification"] == "ACK_WITHOUT_COMPLETION" and len(health["ack_without_completion"]) == 1
        assert model.total_calls == 0
        return "Coordinator detected ACK_WITHOUT_COMPLETION after 360s with 0 model calls", model.total_calls, health

    _run_test(results, "SUP-13", "supplemental_r2_qc", "R2 QC2-C / §4 Supplemental #10",
              "Worker emits ACK then crashes; 6 minutes elapse without Result", "Coordinator classifies ACK_WITHOUT_COMPLETION, 0 model calls", 0, sup13)

    # SUP-14: Healthy backlog exceeding 5 minutes
    def sup14(td):
        clock, drive, model, w, coord = _make_env(td)
        # Drop 4 valid jobs; advance 6 minutes while Mac processes 1 per 100s -> J234 sits in backlog > 5m but Mac is healthy & active!
        for idx in range(1, 5):
            drive.remote_upload("pending", f"J23{idx}-r1-01-Dispatch.json", make_work_order_envelope(f"J23{idx}-r1-01", f"J23{idx}", 1))
        w.tick("t1")  # Processes J231, backlog=3
        clock.advance(180.0)
        w.tick("t2")  # Processes J232, backlog=2, updates fresh Mac-Health-Snapshot!
        clock.advance(150.0)  # Total elapsed 330s (> 5m) since J233/J234 uploaded, snapshot only 150s old (<300s TTL)!
        health = coord.assess_distributed_health(overdue_threshold_sec=300.0)
        assert health["classification"] == "HEALTHY_BACKLOG"
        return "Coordinator distinguished HEALTHY_BACKLOG (>5m queue age, fresh healthy snapshot) from outage", model.total_calls, health

    _run_test(results, "SUP-14", "supplemental_r2_qc", "R2 QC2-C / §4 Supplemental #11",
              "4 valid jobs queued; 330s elapsed (>5m) while Mac steadily processes 1/tick with fresh snapshot", "Coordinator classifies HEALTHY_BACKLOG (not outage); 2 calls executed so far", 2, sup14)

    # SUP-15: Stale health snapshot
    def sup15(td):
        clock, drive, model, w, coord = _make_env(td)
        w.tick("boot")
        drive.remote_upload("pending", "J239-r1-01-Dispatch.json", make_work_order_envelope("J239-r1-01", "J239", 1))
        # Mac stops ticking for 10 minutes -> snapshot (TTL 300s) goes stale
        clock.advance(600.0)
        health = coord.assess_distributed_health(overdue_threshold_sec=300.0)
        assert health["classification"] == "STALE_HEALTH_SNAPSHOT" and health["snapshot_stale"] is True
        return f"Stale snapshot ({health['snapshot_age_sec']}s > 300s TTL) classified STALE_HEALTH_SNAPSHOT", model.total_calls, health

    _run_test(results, "SUP-15", "supplemental_r2_qc", "R2 QC2-C / §4 Supplemental #12",
              "Mac writes initial snapshot then stops ticking for 600s (>300s TTL) with pending work", "Coordinator detects STALE_HEALTH_SNAPSHOT, 0 model calls", 0, sup15)

    # SUP-16: Overdue/unknown without confirmed outage + zero-model HealthPing
    def sup16(td):
        clock, drive, model, w, coord = _make_env(td)
        # No health snapshot ever written yet; remote pending > 5m -> OVERDUE_OR_UNKNOWN (not false confirmed outage!)
        drive.remote_upload("pending", "J240-r1-01-Dispatch.json", make_work_order_envelope("J240-r1-01", "J240", 1), sync_to_local=False)
        clock.advance(360.0)
        h1 = coord.assess_distributed_health(overdue_threshold_sec=300.0)
        assert h1["classification"] == "OVERDUE_OR_UNKNOWN"
        # Drop HealthPing -> Mac responds deterministically with 0 model calls
        drive.local_write_excl("status", "HealthPing-99.json", json.dumps({"ping_id": "ping-99"}).encode())
        t_ping = w.tick("ping")
        assert t_ping["model_calls"] == 0 and t_ping["health_snapshot_written"] is True
        snap = strict_json_loads((drive.local_folder_path("status") / "Mac-Health-Snapshot.json").read_text())
        assert snap["last_ping_id"] == "ping-99"
        return "Overdue uncorroborated pending classified OVERDUE_OR_UNKNOWN; HealthPing refreshed with 0 calls", model.total_calls, {"h1": h1["classification"], "ping_id": snap["last_ping_id"]}

    _run_test(results, "SUP-16", "supplemental_r2_qc", "R2 QC2-C / §2E",
              "Pending file > 5m with no snapshot -> HealthPing response", "Classifies OVERDUE_OR_UNKNOWN (not confirmed outage); HealthPing updates snapshot with 0 calls", 0, sup16)

    # SUP-17: Invalid/spoofed reviewer identity
    def sup17(td):
        clock, drive, model, w, _ = _make_env(td, require_coordinator_sig=True)
        tid = "20261231-0300-01"
        model.fault_by_key[f"{tid}-r1"] = "spoof_gemini_identity"
        drive.remote_upload("engineering", f"Review-{tid}-r0-coordinator.json", make_review_envelope(tid, 0, "m0-sp", "OPEN", sign_seed=SYNTH_COORD_SEED))
        t1 = w.tick("t1")
        assert t1["rev_action"]["action"] == "REVIEW_HELD_AMBIGUOUS" and t1["rev_action"]["reason"] == "INVALID_REVIEWER_IDENTITY"
        assert len(drive.find_remote_by_name("engineering", f"Review-{tid}-r1-mac_worker.json")) == 0
        assert len(drive.find_remote_by_name("outputs", f"Review-{tid}-r1-Held.json")) == 1
        return "Spoofed is_gemini_review=True blocked as HELD_AMBIGUOUS (INVALID_REVIEWER_IDENTITY); never published", model.total_calls, t1["rev_action"]

    _run_test(results, "SUP-17", "supplemental_r2_qc", "R2 QC1-04 / §4 Supplemental #13",
              "Simulated Qwen adapter attempts to claim is_gemini_review=True / gemini_engineering_reviewer", "Blocked INVALID_REVIEWER_IDENTITY -> HELD_AMBIGUOUS; reply not published (1 call, 0 retry)", 1, sup17)

    # SUP-18: Attempted 3rd reviewer invocation AND wake-up after terminal disposition
    def sup18(td):
        clock, drive, model, w, coord = _make_env(td, require_coordinator_sig=True)
        # Thread A: Terminal AGREED at r1 -> subsequent r1/r2 message must trigger 0 wake-ups
        tid_a = "20261231-0310-01"
        drive.remote_upload("engineering", f"Review-{tid_a}-r0-coordinator.json", make_review_envelope(tid_a, 0, "ma0", "OPEN", sign_seed=SYNTH_COORD_SEED))
        w.tick("ta1")
        va1 = coord.verify_mac_review_reply(f"Review-{tid_a}-r1-mac_worker.json")
        drive.remote_upload("engineering", f"Review-{tid_a}-r1-coordinator.json", make_review_envelope(tid_a, 1, "ma1", "AGREED", in_reply_to=va1["obj"]["message_id"], parent_sha256=va1["sha256"], sign_seed=SYNTH_COORD_SEED))
        w.tick("ta2")
        # Attempt post-terminal wake-up
        drive.remote_upload("engineering", f"Review-{tid_a}-r2-coordinator.json", make_review_envelope(tid_a, 2, "ma2-post", "REBUT", in_reply_to=va1["obj"]["message_id"], parent_sha256=va1["sha256"], sign_seed=SYNTH_COORD_SEED))
        ta3 = w.tick("ta3")
        assert ta3["rev_action"]["reason"] == "THREAD_ALREADY_TERMINAL" and ta3["model_calls"] == 0

        # Thread B: Full 2 rounds then attempted 3rd reviewer invocation
        tid_b = "20261231-0311-02"
        drive.remote_upload("engineering", f"Review-{tid_b}-r0-coordinator.json", make_review_envelope(tid_b, 0, "mb0", "OPEN", sign_seed=SYNTH_COORD_SEED))
        w.tick("tb1")
        vb1 = coord.verify_mac_review_reply(f"Review-{tid_b}-r1-mac_worker.json")
        drive.remote_upload("engineering", f"Review-{tid_b}-r1-coordinator.json", make_review_envelope(tid_b, 1, "mb1", "REBUT", in_reply_to=vb1["obj"]["message_id"], parent_sha256=vb1["sha256"], sign_seed=SYNTH_COORD_SEED))
        w.tick("tb2")
        vb2 = coord.verify_mac_review_reply(f"Review-{tid_b}-r2-mac_worker.json")
        drive.remote_upload("engineering", f"Review-{tid_b}-r2-coordinator.json", make_review_envelope(tid_b, 2, "mb2-3rd", "REBUT", in_reply_to=vb2["obj"]["message_id"], parent_sha256=vb2["sha256"], sign_seed=SYNTH_COORD_SEED))
        tb3 = w.tick("tb3")
        assert tb3["rev_action"]["reason"] == "ROUND_CAP_EXCEEDED" and tb3["model_calls"] == 0
        assert model.total_calls == 3  # 1 for tid_a + 2 for tid_b
        return "Post-terminal wake-up blocked (THREAD_ALREADY_TERMINAL) and 3rd reviewer round blocked (ROUND_CAP_EXCEEDED)", model.total_calls, {"post_term": ta3["rev_action"]["reason"], "third_round": tb3["rev_action"]["reason"]}

    _run_test(results, "SUP-18", "supplemental_r2_qc", "R2 QC1-04 / §4 Supplemental #14",
              "Thread A receives message after AGREED; Thread B attempts 3rd reviewer round (r2 REBUT)", "Both rejected with 0 extra calls (3 total valid calls across both threads)", 3, sup18)

    # SUP-19: Bidirectional Ed25519 signature verification (RFC 8032 + positive/tamper/wrong-key/missing)
    def sup19(td):
        assert ed25519_selftest() is True
        env = {"schema": "engineering_review_v1", "thread_id": "20261231-0400-01", "round": 1, "val": "authentic"}
        signed = sign_envelope(env, SYNTH_MAC_SEED, "sim-mac-key-2026")
        ok, rc = verify_envelope_signature(signed, SYNTH_MAC_PUB, "sim-mac-key-2026")
        assert ok is True and rc == "OK"
        # Tampered payload
        tampered = dict(signed)
        tampered["val"] = "tampered"
        ok_t, rc_t = verify_envelope_signature(tampered, SYNTH_MAC_PUB, "sim-mac-key-2026")
        assert ok_t is False and rc_t == "SIGNATURE_INVALID"
        # Wrong public key
        ok_w, rc_w = verify_envelope_signature(signed, SYNTH_WRONG_PUB, "sim-mac-key-2026")
        assert ok_w is False and rc_w == "SIGNATURE_INVALID"
        # Missing signature
        ok_m, rc_m = verify_envelope_signature(env, SYNTH_MAC_PUB, "sim-mac-key-2026")
        assert ok_m is False and rc_m == "MISSING_SIGNATURE"
        return "RFC 8032 self-test + valid/tamper/wrong-key/missing Ed25519 checks all verified", 0, {"tamper": rc_t, "wrong_key": rc_w, "missing": rc_m}

    _run_test(results, "SUP-19", "supplemental_r2_qc", "R2 QC1-05 / §2G",
              "Disposable synthetic Ed25519 keypair: RFC 8032 vector, valid, tampered, wrong-key, missing", "Positive passes; tampered, wrong-key, missing all rejected; 0 model calls", 0, sup19)

    # SUP-20: Rollback blocked with unresolved in-flight, newly claimed, ambiguous, partially published, and broken DB
    def sup20(td):
        clock, drive, model, w, _ = _make_env(td)
        bak_dir = td / "backups"
        bak_dir.mkdir()
        b_gate = bak_dir / "gate.py.bak"
        b_gate.write_text("# legacy\n", encoding="utf-8")
        bmap = {"gate.py": (b_gate, sha256_bytes(b_gate.read_bytes()))}

        # Case A: Newly claimed / in-flight work blocks rollback
        drive.remote_upload("pending", "J250-r1-01-Dispatch.json", make_work_order_envelope("J250-r1-01", "J250", 1))
        w.crash_point = "after_claimed_before_model"
        try:
            w.tick("t_claim")
        except SimulatedCrashError:
            pass
        rb_inflight = rollback_to_legacy(w.ledger, drive, td / "leg1", bmap, td / "tgt1", clock)
        assert rb_inflight["status"] == "ROLLBACK_BLOCKED_UNRESOLVED_WORK"

        # Case B: Ambiguous work after crash recovery still blocks rollback until reconciled
        w.tick("t_recover_ambig")
        rb_ambig = rollback_to_legacy(w.ledger, drive, td / "leg2", bmap, td / "tgt2", clock)
        assert rb_ambig["status"] == "ROLLBACK_BLOCKED_UNRESOLVED_WORK"

        # Case C: Partially published (LOCAL_WRITTEN, remote sync paused) blocks rollback
        clock2, drive2, model2, w2, _ = _make_env(td / "sub2")
        drive2.remote_upload("pending", "J251-r1-01-Dispatch.json", make_work_order_envelope("J251-r1-01", "J251", 1))
        drive2.pause_sync()
        w2.tick("t_part")
        rb_part = rollback_to_legacy(w2.ledger, drive2, td / "leg3", bmap, td / "tgt3", clock2)
        assert rb_part["status"] == "ROLLBACK_BLOCKED_UNRESOLVED_WORK"

        # Case D: DB reconciliation failure blocks rollback
        w2.ledger.db_path.unlink()
        rb_db = rollback_to_legacy(w2.ledger, drive2, td / "leg4", bmap, td / "tgt4", clock2)
        assert rb_db["status"] == "ROLLBACK_BLOCKED_RECONCILIATION_FAILED"
        assert not (td / "tgt1" / "gate.py").exists() and not (td / "tgt3" / "gate.py").exists()
        return "Rollback blocked cleanly for in-flight, ambiguous, partially published, and broken-DB states", model.total_calls + model2.total_calls, {
            "inflight": rb_inflight["status"], "ambig": rb_ambig["status"], "partial_pub": rb_part["status"], "broken_db": rb_db["status"],
        }

    _run_test(results, "SUP-20", "supplemental_r2_qc", "R2 QC1-06 / §4 Supplemental #15",
              "Attempt rollback with CLAIMED, HELD_AMBIGUOUS, LOCAL_WRITTEN (unconfirmed remote), and missing DB", "All 4 rollback attempts blocked without activating legacy watcher (1 model call in subcase C)", 1, sup20)

    # SUP-21: Standardized QTEST01 job-ID compatibility + independent deterministic PurchaseGuard check
    def sup21(td):
        assert JOB_ID_RE.fullmatch("QTEST01") is not None
        assert JOB_ID_RE.fullmatch("QTEST-01") is None  # Standardized no-hyphen form!
        assert JOB_ID_RE.fullmatch("J010") is not None
        # Deterministic controls tested independently of model behavior
        payload = make_rfq_payload(source_id="QTEST01_SRC")
        validate_rfq_payload(payload)
        facts = evaluate_rfq(payload)
        dec = compute_purchase_decision(payload, facts)
        assert facts["ascending"] == ["B", "A"] and dec["recommendation"].startswith("Select B at $860.00")
        rec_ok = reconcile_purchase({"winner": "B", "cheapest": "C"}, dec, facts)
        rec_bad = reconcile_purchase({"winner": "A", "cheapest": "C"}, dec, facts)
        assert rec_ok["blocked"] is False and rec_bad["blocked"] is True and rec_bad["analysis"] is None
        # End-to-end QTEST01 run through watcher
        clock, drive, model, w, coord = _make_env(td)
        drive.remote_upload("pending", "QTEST01-r1-20261231-0100-01-Dispatch.json", make_work_order_envelope("QTEST01-r1-20261231-0100-01", "QTEST01", 1, source_id="QTEST01_SRC"))
        drive.remote_upload("pending", "QTEST-01-bad-Dispatch.json", make_work_order_envelope("QTEST-01-r1-01", "QTEST-01", 1, source_id="QTEST01_SRC"))
        w.tick("t1")
        assert model.total_calls == 1
        assert coord.verify_remote_result_acceptance("QTEST01-r1-20261231-0100-01", "2026-12-31T02:00:00Z")["accepted"] is True
        return "QTEST01 accepted & completed; hyphenated QTEST-01 rejected; PurchaseGuard deterministic controls verified independently", model.total_calls, {"qtest01": "ACCEPTED", "qtest_hyphen": "REJECTED"}

    _run_test(results, "SUP-21", "supplemental_r2_qc", "R2 QC Rollout Note / §3",
              "Standardized QTEST01 vs rejected QTEST-01 + independent PurchaseGuard deterministic evaluation/reconcile", "QTEST01 executes & passes Gate 4; QTEST-01 rejected; deterministic guard works independently", 1, sup21)

    return results


def validate_report(report: dict, expected_total: int = 70) -> List[str]:
    """Fail-closed validation of a test results report. Returns list of error strings."""
    errors: List[str] = []
    if report.get("schema") != "plan46_r2_test_results_v1":
        errors.append(f"Unexpected schema: {report.get('schema')!r}")
    tests = report.get("tests")
    if not isinstance(tests, list):
        return errors + ["Missing or non-list 'tests' field"]

    seen_ids = set()
    recomp = {"total": len(tests), "passed": 0, "failed": 0, "blocked": 0, "not_run": 0}
    recomp_exp_calls = 0
    recomp_act_calls = 0
    for idx, row in enumerate(tests):
        tid = row.get("test_id")
        if not tid or not isinstance(tid, str):
            errors.append(f"Row {idx} missing valid test_id")
        elif tid in seen_ids:
            errors.append(f"Duplicate test_id: {tid}")
        else:
            seen_ids.add(tid)

        st = row.get("status")
        outcome = str(row.get("actual_outcome", ""))
        if st == "PASS":
            recomp["passed"] += 1
            if outcome.startswith("FAILED:") or "FAILED:" in outcome:
                errors.append(f"Contradictory row {tid}: status=PASS with failure outcome {outcome!r}")
        elif st == "FAIL":
            recomp["failed"] += 1
        elif st == "BLOCKED":
            recomp["blocked"] += 1
        elif st == "NOT RUN":
            recomp["not_run"] += 1
        else:
            errors.append(f"Row {tid} invalid status: {st!r}")

        exp_c = row.get("expected_model_calls")
        act_c = row.get("actual_model_calls")
        if isinstance(exp_c, int):
            recomp_exp_calls += exp_c
        if isinstance(act_c, int) and act_c >= 0:
            recomp_act_calls += act_c
        elif st == "PASS":
            errors.append(f"Row {tid} passed with invalid actual_model_calls={act_c!r}")

    if recomp["total"] != expected_total:
        errors.append(f"Expected {expected_total} tests, got {recomp['total']}")
    if recomp["failed"] != 0 or recomp["blocked"] != 0 or recomp["not_run"] != 0 or recomp["passed"] != expected_total:
        errors.append(
            f"Suite did not pass cleanly: {recomp['passed']}/{recomp['total']} PASS, "
            f"{recomp['failed']} FAIL, {recomp['blocked']} BLOCKED, {recomp['not_run']} NOT RUN"
        )

    summary = report.get("summary", {})
    ov = summary.get("overall", {})
    for k, v in recomp.items():
        if ov.get(k) != v:
            errors.append(f"Summary mismatch for overall.{k}: reported={ov.get(k)!r} recomputed={v!r}")

    if recomp_act_calls != recomp_exp_calls:
        errors.append(f"Model call count mismatch: actual={recomp_act_calls} expected={recomp_exp_calls}")
    if summary.get("total_actual_fake_model_calls") != recomp_act_calls:
        errors.append(
            f"Summary mismatch for total_actual_fake_model_calls: "
            f"reported={summary.get('total_actual_fake_model_calls')!r} recomputed={recomp_act_calls!r}"
        )
    if summary.get("cloud_inference_calls") != 0 or summary.get("live_ollama_calls") != 0:
        errors.append(
            f"Unexpected live/cloud inference counts: cloud={summary.get('cloud_inference_calls')!r}, "
            f"live_ollama={summary.get('live_ollama_calls')!r}"
        )
    return errors


def main():
    parser = argparse.ArgumentParser(description="Plan 46 R2 Stage 2 Automated Test Harness")
    parser.add_argument("--out", type=Path, help="Output JSON path (required unless --validate-only is set)")
    parser.add_argument("--pass-label", default="pass", help="Pass label (first_pass or final_pass)")
    parser.add_argument("--validate-only", type=Path, help="Validate an existing JSON report and exit non-zero on any failure")
    args = parser.parse_args()

    if args.validate_only is not None:
        raw = args.validate_only.read_text(encoding="utf-8")
        report = strict_json_loads(raw)
        errs = validate_report(report)
        if errs:
            print(f"[validate-only] FAIL ({args.validate_only}):")
            for e in errs:
                print(f"  - {e}")
            sys.exit(1)
        ov = report["summary"]["overall"]
        print(f"[validate-only] PASS ({args.validate_only}): {ov['passed']}/{ov['total']} PASS, 0 FAIL")
        return

    if args.out is None:
        parser.error("--out is required unless --validate-only is provided")

    t_start = time.perf_counter()
    reg_results = run_reg_01_to_22()
    base_new_results, metrics = run_baseline_new_27()
    sup_results = run_supplemental_21()
    total_dur_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

    baseline_all = reg_results + base_new_results
    all_tests = baseline_all + sup_results

    def _counts(rows):
        return {
            "total": len(rows),
            "passed": sum(1 for r in rows if r["status"] == "PASS"),
            "failed": sum(1 for r in rows if r["status"] == "FAIL"),
            "blocked": sum(1 for r in rows if r["status"] == "BLOCKED"),
            "not_run": sum(1 for r in rows if r["status"] == "NOT RUN"),
        }

    total_expected_calls = sum(r["expected_model_calls"] for r in all_tests)
    total_actual_calls = sum(r["actual_model_calls"] for r in all_tests if r["actual_model_calls"] >= 0)

    report = {
        "schema": "plan46_r2_test_results_v1",
        "pass_label": args.pass_label,
        "executed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "total_duration_ms": total_dur_ms,
        "measured_rollback_ms": metrics["measured_rollback_ms"],
        "summary": {
            "overall": _counts(all_tests),
            "baseline_49": _counts(baseline_all),
            "baseline_reg_22": _counts(reg_results),
            "baseline_plan46_27": _counts(base_new_results),
            "supplemental": _counts(sup_results),
            "total_expected_fake_model_calls": total_expected_calls,
            "total_actual_fake_model_calls": total_actual_calls,
            "cloud_inference_calls": 0,
            "live_ollama_calls": 0,
        },
        "tests": all_tests,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    ov = report["summary"]["overall"]
    b = report["summary"]["baseline_49"]
    s = report["summary"]["supplemental"]
    print(f"[{args.pass_label}] OVERALL: {ov['passed']}/{ov['total']} PASS, {ov['failed']} FAIL ({total_dur_ms} ms)")
    print(f"  Baseline (49): {b['passed']}/{b['total']} PASS, {b['failed']} FAIL | Supplemental ({s['total']}): {s['passed']}/{s['total']} PASS, {s['failed']} FAIL")
    print(f"  Measured rollback: {metrics['measured_rollback_ms']} ms | Fake model calls: {total_actual_calls} (expected {total_expected_calls}) | Cloud: 0 | Live Ollama: 0")
    for r in all_tests:
        if r["status"] != "PASS":
            print(f"  FAIL {r['test_id']}: {r['actual_outcome']}")

    errs = validate_report(report)
    if errs:
        print("CI FAIL-CLOSED VALIDATION FAILED:")
        for e in errs:
            print(f"  - {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
