"""Synthetic fixtures and envelope builders for Plan 46 R2 offline testing.

Zero production data, zero credentials, zero personal information.
"""
import json
from typing import Optional

from src.crypto_ed25519 import ed25519_generate_keypair, sign_envelope

# Disposable synthetic test seeds (NEVER production keys)
SYNTH_MAC_SEED = bytes.fromhex("11" * 32)
SYNTH_COORD_SEED = bytes.fromhex("22" * 32)
SYNTH_WRONG_SEED = bytes.fromhex("33" * 32)

_, SYNTH_MAC_PUB = ed25519_generate_keypair(SYNTH_MAC_SEED)
_, SYNTH_COORD_PUB = ed25519_generate_keypair(SYNTH_COORD_SEED)
_, SYNTH_WRONG_PUB = ed25519_generate_keypair(SYNTH_WRONG_SEED)


def make_rfq_payload(
    source_id: str = "RFQ_SYNTH_01",
    synthetic: bool = True,
    tie: bool = False,
    bad_price: bool = False,
) -> dict:
    prefix = "Synthetic quote" if synthetic else "Vendor"
    if tie:
        source = (
            f"{prefix} X: 100 units at $5.00 each, $50 freight, 4 business days. Required within 5 business days.\n"
            f"{prefix} Y: 100 units at $5.50 each, $0 freight, 5 business days. Required within 5 business days."
        )
        records = [
            {"id": "X", "price": "5.00", "freight": 50, "days": 4, "quantity": 100, "limit": 5, "evidence": source.splitlines()[0]},
            {"id": "Y", "price": "5.50", "freight": 0, "days": 5, "quantity": 100, "limit": 5, "evidence": source.splitlines()[1]},
        ]
    else:
        source = (
            f"{prefix} A: 200 units at $3.95 each, $105 freight, 5 business days. Required within 5 business days.\n"
            f"{prefix} B: 200 units at $4.30 each, $0 freight, 4 business days. Required within 5 business days.\n"
            f"{prefix} C: 200 units at $3.25 each, $60 freight, 8 business days. Required within 5 business days."
        )
        records = [
            {"id": "A", "price": ("3.9" if bad_price else "3.95"), "freight": 105, "days": 5, "quantity": 200, "limit": 5, "evidence": source.splitlines()[0]},
            {"id": "B", "price": "4.30", "freight": 0, "days": 4, "quantity": 200, "limit": 5, "evidence": source.splitlines()[1]},
            {"id": "C", "price": "3.25", "freight": 60, "days": 8, "quantity": 200, "limit": 5, "evidence": source.splitlines()[2]},
        ]
    task = (
        "Select the least expensive on-time vendor for a fictional order. Explain the tradeoff against cheapest overall."
        if synthetic
        else "Buy from cheapest on-time vendor."
    )
    return {
        "owner": "Antigravity analysis",
        "route": "local Qwen only",
        "protocol": "analysis-v1",
        "sourceId": source_id,
        "source": source,
        "task": task,
        "records": records,
        "checks": [
            {"op": "multiply", "name": "subtotal", "a": "price", "b": "quantity"},
            {"op": "add", "name": "landed", "fields": ["subtotal", "freight"]},
            {"op": "at_most", "name": "onTime", "a": "days", "b": "limit"},
        ],
        "rank": {"eligible": "onTime", "by": "landed"},
    }


def make_work_order_envelope(
    work_key: str,
    job_id: str,
    revision: int = 1,
    deadline_utc: str = "2026-12-31T02:00:00Z",
    created_utc: str = "2026-12-31T01:00:00Z",
    category: str = "synthetic_rfq_purchase_v1",
    synthetic_only: bool = True,
    source_id: str = "RFQ01",
    sign_seed: Optional[bytes] = None,
    sign_key_id: str = "sim-coord-key-2026",
    extra_note: Optional[str] = None,
    payload: Optional[dict] = None,
) -> bytes:
    env = {
        "schema": "queue_envelope_v1",
        "work_key": work_key,
        "job_id": job_id,
        "revision": revision,
        "category": category,
        "synthetic_only": synthetic_only,
        "created_utc": created_utc,
        "deadline_utc": deadline_utc,
        "issuer": "operations_coordinator",
        "issuer_auth": {"mode": "synthetic_test_fixture", "signature": None},
        "payload": payload if payload is not None else make_rfq_payload(source_id=source_id, synthetic=synthetic_only),
    }
    if extra_note is not None:
        env["note"] = extra_note
    if sign_seed is not None:
        env = sign_envelope(env, sign_seed, sign_key_id, sig_field="coordinator_signature")
    return json.dumps(env, indent=2, sort_keys=True).encode("utf-8")


def make_review_envelope(
    thread_id: str,
    round_num: int,
    message_id: str,
    disposition: str,
    deadline_utc: str = "2026-12-31T06:00:00Z",
    created_utc: str = "2026-12-31T01:00:00Z",
    in_reply_to: Optional[str] = None,
    parent_sha256: Optional[str] = None,
    synthetic_only: bool = True,
    cloud_review_opt_in: bool = False,
    sign_seed: Optional[bytes] = None,
    sign_key_id: str = "sim-coord-key-2026",
    summary: str = "Synthetic engineering defect review fixture.",
) -> bytes:
    env = {
        "schema": "engineering_review_v1",
        "thread_id": thread_id,
        "round": round_num,
        "sender": "coordinator",
        "message_id": message_id,
        "in_reply_to": in_reply_to,
        "parent_sha256": parent_sha256,
        "created_utc": created_utc,
        "deadline_utc": deadline_utc,
        "work_id": "J010",
        "synthetic_only": synthetic_only,
        "max_reviewer_rounds": 2,
        "disposition": disposition,
        "cloud_review_opt_in": cloud_review_opt_in,
        "summary": summary,
        "evidence": "Synthetic defect line 42: boundary check uses > instead of >=.",
    }
    if sign_seed is not None:
        env = sign_envelope(env, sign_seed, sign_key_id, sig_field="coordinator_signature")
    return json.dumps(env, indent=2, sort_keys=True).encode("utf-8")
