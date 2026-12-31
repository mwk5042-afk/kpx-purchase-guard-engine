"""Simulated Coordinator for independent remote Drive verification, acceptance, and health checks.

Models Coordinator-side responsibilities required by Plan 46 R2 & R2 QC:
- Mandatory paginated listing of pinned Drive subfolders
- Independent remote delivery & Gate 4 deadline acceptance verification
- Ed25519 signature verification of Mac replies against pinned public key
- Honest distributed health classification distinguishing:
  HEALTHY_IDLE, HEALTHY_BACKLOG, OVERDUE_OR_UNKNOWN, STALE_HEALTH_SNAPSHOT,
  UNSYNCED_REMOTE_WORK, ACK_WITHOUT_COMPLETION, CONFIRMED_DEGRADED, CONFIRMED_HALTED
"""
from typing import Dict, List, Optional, Tuple
import json

from .clock import ControllableClock, parse_utc
from .crypto_ed25519 import sha256_bytes, strict_json_loads, verify_envelope_signature
from .sim_drive import RemoteFileRecord, SimulatedDrive


class CoordinatorSimulator:
    def __init__(self, drive: SimulatedDrive, clock: ControllableClock, mac_public_key: bytes, mac_key_id: str = "sim-mac-key-2026"):
        self.drive = drive
        self.clock = clock
        self.mac_public_key = mac_public_key
        self.mac_key_id = mac_key_id

    def list_folder_paginated(self, folder_key: str) -> Tuple[List[RemoteFileRecord], int]:
        fid = self.drive.folder_ids[folder_key]
        return self.drive.list_remote_all_paginated(fid)

    def verify_remote_result_acceptance(self, work_key: str, deadline_utc: str, expected_sha256: Optional[str] = None) -> dict:
        """Gate 4: Coordinator-side remote acceptance check.

        Requires:
        - Exactly one remote Drive ID for <work_key>-Result.json
        - Valid strict JSON & valid Mac Ed25519 signature
        - Remote Drive created_utc strictly < deadline_utc (exact equality rejected as LATE!)
        - Exact SHA-256 match (if expected_sha256 supplied)
        """
        fname = f"{work_key}-Result.json"
        matches = self.drive.find_remote_by_name("outputs", fname)
        if len(matches) == 0:
            # Check if a LateAudit exists
            late_matches = self.drive.find_remote_by_name("outputs", f"{work_key}-LateAudit.json")
            if late_matches:
                return {"accepted": False, "status": "AUDIT_ONLY_LATE", "drive_id": late_matches[0].drive_id, "reason": "LATE_AUDIT_RECORDED"}
            return {"accepted": False, "status": "MISSING_REMOTE_RESULT", "reason": "NOT_DELIVERED"}
        if len(matches) > 1:
            return {"accepted": False, "status": "CONFLICT_DUPLICATE_DRIVE_IDS", "drive_ids": [m.drive_id for m in matches]}

        rec = matches[0]
        if expected_sha256 and rec.sha256 != expected_sha256:
            return {"accepted": False, "status": "CORRUPT_OR_PARTIAL_BYTES", "drive_id": rec.drive_id, "actual_sha256": rec.sha256}

        try:
            obj = strict_json_loads(rec.content.decode("utf-8"))
        except Exception as exc:
            return {"accepted": False, "status": "CORRUPT_JSON", "drive_id": rec.drive_id, "detail": str(exc)}

        sig_ok, sig_rc = verify_envelope_signature(obj, self.mac_public_key, self.mac_key_id)
        if not sig_ok:
            return {"accepted": False, "status": "INVALID_MAC_SIGNATURE", "reason": sig_rc, "drive_id": rec.drive_id}

        # Gate 4 remote acceptance boundary: strict < deadline_utc
        if parse_utc(rec.created_utc) >= parse_utc(deadline_utc):
            return {
                "accepted": False,
                "status": "REJECTED_LATE_REMOTE_DELIVERY",
                "drive_id": rec.drive_id,
                "remote_created_utc": rec.created_utc,
                "deadline_utc": deadline_utc,
            }

        return {
            "accepted": True,
            "status": "COORDINATOR_ACCEPTED",
            "drive_id": rec.drive_id,
            "sha256": rec.sha256,
            "remote_created_utc": rec.created_utc,
        }

    def verify_mac_review_reply(self, filename: str) -> dict:
        matches = self.drive.find_remote_by_name("engineering", filename)
        if len(matches) != 1:
            return {"valid": False, "reason": f"EXPECTED_1_FOUND_{len(matches)}"}
        rec = matches[0]
        try:
            obj = strict_json_loads(rec.content.decode("utf-8"))
        except Exception as exc:
            return {"valid": False, "reason": f"INVALID_JSON:{exc}"}
        sig_ok, sig_rc = verify_envelope_signature(obj, self.mac_public_key, self.mac_key_id)
        if not sig_ok:
            return {"valid": False, "reason": sig_rc}
        exec_id = obj.get("execution_identity", {})
        if exec_id.get("is_gemini_review") is True and "gemini" not in str(exec_id.get("actual_model", "")).casefold():
            return {"valid": False, "reason": "INVALID_REVIEWER_IDENTITY"}
        return {"valid": True, "drive_id": rec.drive_id, "sha256": rec.sha256, "obj": obj}

    def assess_distributed_health(self, overdue_threshold_sec: float = 300.0, ack_timeout_sec: float = 300.0) -> dict:
        """Independently classify distributed queue & Mac health using remote Drive truth.

        Distinguishes:
        - CONFIRMED_HALTED_DB_INTEGRITY / CONFIRMED_DEGRADED (from signed Mac snapshot)
        - STALE_HEALTH_SNAPSHOT (snapshot age > snapshot_ttl_sec while work pending)
        - ACK_WITHOUT_COMPLETION (ACK present > ack_timeout_sec with no terminal output)
        - HEALTHY_BACKLOG (pending age > 5 min BUT Mac snapshot is fresh & healthy with active progress/backlog)
        - OVERDUE_OR_UNKNOWN (pending age > 5 min without corroborated outage — never falsely calls confirmed outage)
        - HEALTHY_IDLE (no pending work, no stale ACKs, healthy snapshot)
        """
        now = self.clock.now_utc()
        pending, pending_pages = self.list_folder_paginated("pending")
        outputs, output_pages = self.list_folder_paginated("outputs")
        statuses, status_pages = self.list_folder_paginated("status")

        # Parse Mac-Health-Snapshot.json if present
        snap_obj = None
        snap_age_sec = None
        snap_stale = False
        snap_matches = [s for s in statuses if s.name == "Mac-Health-Snapshot.json"]
        if snap_matches:
            try:
                snap_obj = strict_json_loads(snap_matches[-1].content.decode("utf-8"))
                snap_ts = parse_utc(snap_obj["observed_utc"])
                snap_age_sec = (now - snap_ts).total_seconds()
                ttl = float(snap_obj.get("snapshot_ttl_sec", 300))
                snap_stale = snap_age_sec > ttl
            except Exception:
                snap_obj = None

        # Index outputs by work_key
        acks: Dict[str, RemoteFileRecord] = {}
        terminals: Dict[str, RemoteFileRecord] = {}
        for o in outputs:
            if o.name.endswith("-ACK.json"):
                acks[o.name[: -len("-ACK.json")]] = o
            for suf in ("-Result.json", "-Reject.json", "-Expired.json", "-LateAudit.json", "-Held.json", "-Conflict.json"):
                if o.name.endswith(suf):
                    terminals[o.name[: -len(suf)]] = o

        # Check ACK without completion
        ack_without_completion = []
        for wk, ack_rec in acks.items():
            if wk not in terminals:
                age = (now - parse_utc(ack_rec.created_utc)).total_seconds()
                if age >= ack_timeout_sec:
                    ack_without_completion.append({"work_key": wk, "ack_age_sec": age})

        # Check remote pending work without terminal output
        uncompleted_pending = []
        overdue_pending = []
        for p in pending:
            try:
                p_obj = strict_json_loads(p.content.decode("utf-8"))
                wk = p_obj.get("work_key", p.name)
            except Exception:
                wk = p.name
            if wk not in terminals:
                age = (now - parse_utc(p.created_utc)).total_seconds()
                item = {"work_key": wk, "filename": p.name, "pending_age_sec": age, "has_ack": wk in acks}
                uncompleted_pending.append(item)
                if age >= overdue_threshold_sec:
                    overdue_pending.append(item)

        # Classification priority
        findings = []
        if snap_obj and snap_obj.get("worker_health") == "HALTED_DB_INTEGRITY":
            classification = "CONFIRMED_HALTED_DB_INTEGRITY"
        elif snap_obj and snap_obj.get("worker_health") == "DEGRADED":
            classification = "CONFIRMED_DEGRADED"
        elif ack_without_completion:
            classification = "ACK_WITHOUT_COMPLETION"
            findings.append("ACK_WITHOUT_COMPLETION")
        elif overdue_pending:
            # Distinguish healthy backlog vs stale snapshot vs overdue/unknown (never falsely declare confirmed outage!)
            if snap_obj is not None and not snap_stale and snap_obj.get("worker_health") == "HEALTHY":
                if snap_obj.get("validated_backlog_count", 0) > 0 or snap_obj.get("in_flight_count", 0) > 0:
                    classification = "HEALTHY_BACKLOG"
                elif snap_obj.get("local_queue_empty") is True:
                    # Remote has overdue work while Mac freshly reports local_queue_empty -> unsynced remote work!
                    classification = "UNSYNCED_REMOTE_WORK"
                else:
                    classification = "OVERDUE_OR_UNKNOWN"
            elif snap_stale:
                classification = "STALE_HEALTH_SNAPSHOT"
                findings.append("STALE_HEALTH_SNAPSHOT")
            else:
                classification = "OVERDUE_OR_UNKNOWN"
        elif snap_stale and snap_obj is not None:
            classification = "STALE_HEALTH_SNAPSHOT"
            findings.append("STALE_HEALTH_SNAPSHOT")
        elif uncompleted_pending:
            classification = "ACTIVE_PROCESSING"
        else:
            classification = "HEALTHY_IDLE"

        return {
            "classification": classification,
            "observed_utc": self.clock.now_iso(),
            "pages_fetched": {"pending": pending_pages, "outputs": output_pages, "status": status_pages},
            "snapshot_age_sec": snap_age_sec,
            "snapshot_stale": snap_stale,
            "uncompleted_pending": uncompleted_pending,
            "overdue_pending": overdue_pending,
            "ack_without_completion": ack_without_completion,
            "findings": findings,
        }
