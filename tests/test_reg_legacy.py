"""Preserved 22 original regression tests (REG-01..REG-12 from legacy_gate.py, REG-13..REG-22 from test_standing_rfq_suite.py).

Every test runs against the verbatim preserved legacy_gate.py (SHA 78c5fd2f...) and
legacy_purchase_guard.py (SHA cd1148c7...) inside disposable temporary directories,
with zero production state touched and zero cloud/live Ollama inference.
"""
import datetime as dt
import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Callable, List

PROTO_ROOT = Path(__file__).resolve().parent.parent
LEGACY_GATE_PATH = PROTO_ROOT / "legacy" / "legacy_gate.py"
LEGACY_PG_PATH = PROTO_ROOT / "legacy" / "legacy_purchase_guard.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _record(
    results: List[dict],
    test_id: str,
    req_ref: str,
    provenance: str,
    setup: str,
    expected: str,
    exp_calls: int,
    fn: Callable[[], tuple],
) -> None:
    t0 = time.perf_counter()
    try:
        actual_outcome, actual_calls, evidence = fn()
        status = "PASS"
    except Exception as exc:
        actual_outcome = f"FAILED: {type(exc).__name__}: {exc}"
        actual_calls = -1
        evidence = {"error": str(exc)}
        status = "FAIL"
    dur_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    results.append({
        "test_id": test_id,
        "suite_group": "baseline_regression",
        "requirement_ref": req_ref,
        "provenance": provenance,
        "setup_and_inputs": setup,
        "expected_outcome": expected,
        "actual_outcome": actual_outcome,
        "expected_model_calls": exp_calls,
        "actual_model_calls": actual_calls,
        "duration_ms": dur_ms,
        "status": status,
        "evidence": evidence,
    })


def run_reg_01_to_22() -> List[dict]:
    results: List[dict] = []
    gate = _load_mod("legacy_gate_verbatim", LEGACY_GATE_PATH)
    gate_sha = hashlib.sha256(LEGACY_GATE_PATH.read_bytes()).hexdigest()
    pg_sha = hashlib.sha256(LEGACY_PG_PATH.read_bytes()).hexdigest()

    # Verify verbatim legacy_gate.run_offline_tests() passes unmodified first
    gate.run_offline_tests()

    # --- REG-01 through REG-12: Exact individual tests preserved from legacy_gate.py::run_offline_tests() ---
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        folder = root / "Agent-Exchange"
        state_prod = root / "state-prod"
        state_trial = root / "state-trial"
        folder.mkdir()

        def write_msg(name: str, text: str, age_sec: float = 120.0) -> Path:
            p = folder / name
            p.write_text(text, encoding="utf-8")
            ts = time.time() - age_sec
            os.utime(p, (ts, ts))
            return p

        calls: List[str] = []
        wake = lambda k, p: calls.append(k) or (True, "")

        # REG-01
        def t01():
            c0 = len(calls)
            res = gate.poll(folder, state_prod, wake, mode="prod")
            assert res is None and len(calls) - c0 == 0
            return "Idle poll returned None with 0 calls", len(calls) - c0, {"gate_sha256": gate_sha}

        _record(results, "REG-01", "Plan 46 R2 §8 / Core Gate Test 1", "original_preserved(legacy_gate.py)",
                "Empty Agent-Exchange folder, prod mode", "Returns None, 0 model calls", 0, t01)

        # REG-02
        def t02():
            c0 = len(calls)
            for k in gate.DEFAULT_KNOWN_IDS:
                write_msg(f"Chat-to-Gemini-{k}.md", f"# Old {k}\n")
            write_msg("Chat-to-Gemini-bad.md", "# Bad name\n")
            res = gate.poll(folder, state_prod, wake, mode="prod")
            assert res is None and len(calls) - c0 == 0
            return "All baseline IDs and invalid filenames skipped", len(calls) - c0, {"baseline_ids": len(gate.DEFAULT_KNOWN_IDS)}

        _record(results, "REG-02", "Plan 46 R2 §8 / Core Gate Test 2", "original_preserved(legacy_gate.py)",
                "All DEFAULT_KNOWN_IDS + invalid filename in prod folder", "Returns None, 0 replays, 0 calls", 0, t02)

        # REG-03
        def t03():
            c0 = len(calls)
            write_msg("Chat-to-Gemini-20261227-1710-01.md", "", age_sec=120.0)
            write_msg("Chat-to-Gemini-20261227-1711-01.md", "# Too fresh\n", age_sec=5.0)
            res = gate.poll(folder, state_prod, wake, mode="prod")
            assert res is None and len(calls) - c0 == 0
            return "Empty 0-byte and unsettled (<30s) files skipped", len(calls) - c0, {}

        _record(results, "REG-03", "Plan 46 R2 §8 / Core Gate Test 3", "original_preserved(legacy_gate.py)",
                "0-byte file (120s old) + fresh file (5s old)", "Skipped, 0 model calls", 0, t03)

        # REG-04
        def t04():
            c0 = len(calls)
            write_msg("Chat-to-Gemini-20261227-1712-01.md", "# Self-report test\nMarker: CEDAR-9012\n")
            caught = False
            try:
                gate.poll(folder, state_prod, lambda k, p: calls.append(k) or (True, f"READ {k}\nLooked fine"), mode="prod")
            except RuntimeError as e:
                caught = "Pickup unverified" in str(e)
            assert caught and (state_prod / "20261227-1712-01.review").exists()
            assert not (state_prod / "20261227-1712-01.done").exists()
            res2 = gate.poll(folder, state_prod, wake, mode="prod")
            assert res2 is None and len(calls) - c0 == 1
            return "Self-report rejected into .review; no automatic retry", len(calls) - c0, {"review_file": True}

        _record(results, "REG-04", "Plan 46 R2 §8 / Core Gate Test 4", "original_preserved(legacy_gate.py)",
                "Wake returns self-report 'READ <key>' without independent proof", "Rejected into .review, 1 wake call, 0 retries on next tick", 1, t04)

        # REG-05
        def t05():
            c0 = len(calls)
            write_msg("Chat-to-Gemini-20261227-1713-01.md", "# Wrong marker test\nMarker: BIRCH-7731\n")
            bad_env = json.dumps({"status": "SUCCESS", "response": "ID: 20261227-1713-01\nFIRST_LINE: # Wrong marker test\nMARKER: WRONG-0000\nSUMMARY: Test\n"})
            caught = False
            try:
                gate.poll(folder, state_prod, lambda k, p: calls.append(k) or (True, bad_env), mode="prod")
            except RuntimeError as e:
                caught = "Withheld marker mismatch" in str(e)
            assert caught and (state_prod / "20261227-1713-01.review").exists()
            return "Wrong withheld marker rejected into .review", len(calls) - c0, {"review_file": True}

        _record(results, "REG-05", "Plan 46 R2 §8 / Core Gate Test 5", "original_preserved(legacy_gate.py)",
                "Wake returns matching FIRST_LINE but wrong MARKER", "Rejected with marker mismatch into .review", 1, t05)

        # REG-06
        def t06():
            c0 = len(calls)
            write_msg("Chat-to-Gemini-20261227-1714-01.md", "# Real read test\nMarker: SPRUCE-4419\n")
            good_env = json.dumps({
                "conversation_id": "sample-conv-id", "status": "SUCCESS", "duration_seconds": 4.05,
                "num_turns": 1, "usage": {"total_tokens": 17394},
                "response": "ID: 20261227-1714-01\nFIRST_LINE: # Real read test\nLAST_LINE: Marker: SPRUCE-4419\nMARKER: SPRUCE-4419\nSUMMARY: Confirmed.\n",
            })
            rec = gate.poll(folder, state_prod, lambda k, p: calls.append(k) or (True, good_env), mode="prod", run_id="t6")
            assert rec is not None and rec["marker"] == "SPRUCE-4419"
            assert (state_prod / "20261227-1714-01.done").exists()
            assert (folder / "Gemini-to-Chat-GateReceipt-20261227-1714-01.md").exists()
            rec2 = gate.poll(folder, state_prod, lambda k, p: calls.append(k) or (True, good_env), mode="prod", run_id="t6b")
            assert rec2 is None and len(calls) - c0 == 1
            return "Valid proof accepted, receipt written, 0 repeat on next tick", len(calls) - c0, {"marker": rec["marker"]}

        _record(results, "REG-06", "Plan 46 R2 §8 / Core Gate Test 6", "original_preserved(legacy_gate.py)",
                "Valid JSON proof + marker followed by second poll", "Accepted once with receipt, 0 repeat on second poll", 1, t06)

        # REG-07
        trial_calls: List[str] = []

        def t07():
            assert gate.poll(folder, state_trial, lambda k, p: trial_calls.append(k) or (True, ""), mode="trial") is None
            assert len(trial_calls) == 0
            write_msg("GateTrial-Chat-to-Gemini-20261227-1715-01.md", "# Trial ping\nMarker: OAK-8821\n")
            trial_env = json.dumps({"status": "SUCCESS", "response": "ID: 20261227-1715-01\nFIRST_LINE: # Trial ping\nMARKER: OAK-8821\nSUMMARY: Trial.\n"})
            trec = gate.poll(folder, state_trial, lambda k, p: trial_calls.append(k) or (True, trial_env), mode="trial", run_id="tr1")
            assert trec is not None and trec["marker"] == "OAK-8821" and len(trial_calls) == 1
            assert (folder / "GateTrial-Receipt-20261227-1715-01.md").exists()
            assert gate.poll(folder, state_trial, lambda k, p: trial_calls.append(k) or (True, trial_env), mode="trial") is None
            return "Trial mode ignored prod files and processed GateTrial-* once", len(trial_calls), {"marker": "OAK-8821"}

        _record(results, "REG-07", "Plan 46 R2 §8 / Core Gate Test 7", "original_preserved(legacy_gate.py)",
                "Trial mode polling folder with prod files + 1 GateTrial-* file", "Prod ignored, GateTrial processed once", 1, t07)

        # REG-08
        def t08():
            c0 = len(trial_calls)
            write_msg("GateTrial-Chat-to-Gemini-20261227-1716-01.md", "# Dup A\n")
            write_msg("GateTrial-Chat-to-Gemini-20261227-1716-01.md.gdoc", '{"doc_id":"abc123"}')
            dup_caught = False
            try:
                gate.poll(folder, state_trial, lambda k, p: trial_calls.append(k) or (True, ""), mode="trial")
            except RuntimeError as e:
                dup_caught = "Duplicate ID 20261227-1716-01" in str(e)
            assert dup_caught and len(trial_calls) - c0 == 0
            return "Duplicate ID collision (.md + .md.gdoc) trapped with 0 calls", len(trial_calls) - c0, {}

        _record(results, "REG-08", "Plan 46 R2 §8 / Core Gate Test 8", "original_preserved(legacy_gate.py)",
                "Same key as .md and .md.gdoc in trial folder", "Raises Duplicate ID RuntimeError, 0 calls", 0, t08)

        # REG-09
        future_deadline = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=15)).isoformat().replace("+00:00", "Z")
        qwen_calls: List[str] = []

        def mock_qwen(job_obj):
            qwen_calls.append(job_obj["sourceId"])
            return {
                "endpoint": "http://127.0.0.1:11434", "model": "qwen3:4b-instruct", "digest": "mock-digest",
                "started_utc": "2026-12-29T23:10:00Z", "finished_utc": "2026-12-29T23:10:05Z",
                "duration_seconds": 5.0, "prompt_eval_count": 150, "eval_count": 120,
                "raw_content": json.dumps({
                    "job": "J001", "revision": 2, "sourceId": "S02", "source": job_obj["source"],
                    "line": 4, "stop": "23:52", "restart": "00:05", "dayOffset": 1, "cause": "unknown",
                    "evidence": ["Line 4 stopped at 23:52.", "Restarted at 00:05 next day.", "Cause under investigation."],
                }),
            }

        def t09():
            cb = len(calls)
            qb = len(qwen_calls)
            j001_body = (
                "# RELEASE J001 rev 2 | synthetic S02 | 20261229-1810-01\nMarker: KP-TEST-LOCAL-01\n"
                "Acknowledge in J001-r2-ACK.json and return result in J001-r2-Result.json.\n"
                + json.dumps({
                    "job": "J001", "revision": 2, "sourceId": "S02", "owner": "Mac", "route": "local Qwen only",
                    "source": "Line 4 stopped at 23:52. Restarted at 00:05 next day. Cause under investigation.",
                    "deadline": future_deadline, "task": "Extract fields.",
                }) + "\n"
            )
            write_msg("Chat-to-Gemini-20261229-1810-01.md", j001_body)
            qrec = gate.poll(folder, state_prod, wake, mode="prod", run_id="t9", ollama_runner=mock_qwen)
            assert qrec is not None and qrec["route"] == "local-qwen" and qrec["cloud_calls"] == 0
            assert len(calls) == cb and len(qwen_calls) - qb == 1
            assert gate.poll(folder, state_prod, wake, mode="prod", run_id="t9b", ollama_runner=mock_qwen) is None
            assert len(qwen_calls) - qb == 1
            return "Local-Qwen shift job succeeded with 0 cloud calls and 0 repeats", len(qwen_calls) - qb, {"cloud_calls": 0}

        _record(results, "REG-09", "Plan 46 R2 §8 / Core Gate Test 9", "original_preserved(legacy_gate.py)",
                "J001 rev 2 local-Qwen-only shift dispatch + second poll", "1 local fake call, 0 cloud calls, ACK+Result written, 0 repeats", 1, t09)

        # REG-10
        def t10():
            cb = len(calls)
            qb = len(qwen_calls)
            expired_body = (
                "# RELEASE J001 rev 9 | synthetic S99 | 20261229-1811-01\nMarker: KP-TEST-EXPIRED\n"
                "Acknowledge in J001-r9-ACK.json and return result in J001-r9-Result.json.\n"
                + json.dumps({
                    "job": "J001", "revision": 9, "sourceId": "S99", "owner": "Mac", "route": "local Qwen only",
                    "source": "Line 1 stopped at 01:00. Restarted at 01:10.", "deadline": "2020-01-01T00:00:00Z", "task": "Extract.",
                }) + "\n"
            )
            write_msg("Chat-to-Gemini-20261229-1811-01.md", expired_body)
            exp_caught = False
            try:
                gate.poll(folder, state_prod, wake, mode="prod", run_id="t10", ollama_runner=mock_qwen)
            except RuntimeError as e:
                exp_caught = "deadline_expired" in str(e)
            assert exp_caught and len(qwen_calls) == qb and len(calls) == cb
            assert not (folder / "J001-r9-ACK.json").exists()
            return "Expired local-Qwen job failed closed with 0 calls and no ACK", 0, {"cloud_calls": 0}

        _record(results, "REG-10", "Plan 46 R2 §8 / Core Gate Test 10", "original_preserved(legacy_gate.py)",
                "J001 rev 9 with expired deadline 2020-01-01T00:00:00Z", "Fail-closed deadline_expired, 0 model calls, no ACK/Result", 0, t10)

        # REG-11 & REG-12: Bounded analysis-v1 adapter
        state_an = root / "state-analysis"
        an_folder = root / "Exchange-Analysis"
        an_folder.mkdir()
        an_state_calls: List[str] = []
        sup_key = "20261229-2118-35"
        act_key = "20261230-1700-01"
        exp_key = "20261230-1700-02"

        def mk_an_payload(job_name, dl):
            return (
                f"# {job_name} | Analysis\nMarker: KP-{job_name}\n"
                + json.dumps({
                    "job": job_name, "revision": 1, "sourceId": "S1", "owner": "Antigravity analysis",
                    "route": "local Qwen only", "protocol": "analysis-v1", "deadline": dl, "task": "Review.",
                    "source": "Item A required.\nItem B preferred.",
                    "records": [{"id": "R1", "evidence": "Item A required."}, {"id": "R2", "evidence": "Item B preferred."}],
                    "checks": [{"op": "classify", "name": "cat", "rules": {"required": ["required"], "preferred": ["preferred"]}, "default": "other"}],
                }) + "\n"
            )

        p_sup = an_folder / f"Chat-to-Gemini-{sup_key}.md"
        p_sup.write_text(mk_an_payload("J005", "2020-01-01T00:00:00Z"), encoding="utf-8")
        p_act = an_folder / f"Chat-to-Gemini-{act_key}.md"
        p_act.write_text(mk_an_payload("J005", future_deadline), encoding="utf-8")
        p_exp = an_folder / f"Chat-to-Gemini-{exp_key}.md"
        p_exp.write_text(mk_an_payload("J006", "2020-01-01T00:00:00Z"), encoding="utf-8")
        old_ts = time.time() - 120.0
        for fp in (p_sup, p_act, p_exp):
            os.utime(fp, (old_ts, old_ts))

        state_an.mkdir()
        manifest_obj = {
            "worker_sha256": "mock-worker-sha",
            "superseded_keys": [sup_key],
            "approved_jobs": {
                act_key: {"job": "J005", "revision": 1, "sourceId": "S1", "sha256": hashlib.sha256(p_act.read_bytes()).hexdigest()},
                exp_key: {"job": "J006", "revision": 1, "sourceId": "S1", "sha256": hashlib.sha256(p_exp.read_bytes()).hexdigest()},
            },
        }
        (state_an / "analysis_manifest.json").write_text(json.dumps(manifest_obj), encoding="utf-8")

        class FakeAnalysisWorker:
            executed = []
            @staticmethod
            def load(path):
                txt = path.read_text(encoding="utf-8")
                return json.JSONDecoder().raw_decode(txt[txt.index("{"):])[0]
            @staticmethod
            def evaluate(j):
                return {"rows": [{"id": "R1", "cat": "required"}]}
            @classmethod
            def execute(cls, path, j, key):
                cls.executed.append((j["job"], key))
                base = f"{j['job']}-r1-{key[9:]}"
                (path.parent / f"{j['job']}-r1.analysis-claim").write_text(key, encoding="utf-8")
                (path.parent / f"{base}-ACK.json").write_text(json.dumps({"job": j["job"], "revision": 1, "sourceId": j["sourceId"]}), encoding="utf-8")
                (path.parent / f"{base}-Result.json").write_text(json.dumps({"job": j["job"], "revision": 1, "sourceId": j["sourceId"], "source": j["source"]}), encoding="utf-8")
                (path.parent / f"Gemini-to-Chat-{key}.md").write_text(f"# Local analysis {key}\n", encoding="utf-8")

        def t11():
            an_rec = gate.poll(an_folder, state_an, lambda k, p: an_state_calls.append(k) or (True, ""), mode="prod", run_id="t11", analysis_module=FakeAnalysisWorker)
            assert an_rec is not None and an_rec["route"] == "analysis-v1" and an_rec["key"] == act_key
            assert FakeAnalysisWorker.executed == [("J005", act_key)] and len(an_state_calls) == 0
            return "Superseded J005 skipped, active J005 executed once, 0 cloud calls", len(FakeAnalysisWorker.executed), {"executed": FakeAnalysisWorker.executed}

        _record(results, "REG-11", "Plan 46 R2 §8 / Core Gate Test 11", "original_preserved(legacy_gate.py)",
                "Superseded J005 + active approved J005 in Exchange-Analysis", "Superseded skipped, active J005 executed once, 0 cloud calls", 1, t11)

        def t12():
            ex_before = len(FakeAnalysisWorker.executed)
            exp_an_caught = False
            try:
                gate.poll(an_folder, state_an, lambda k, p: an_state_calls.append(k) or (True, ""), mode="prod", run_id="t12", analysis_module=FakeAnalysisWorker)
            except RuntimeError as e:
                exp_an_caught = "expired before claim" in str(e)
            assert exp_an_caught and not (an_folder / "J006-r1.analysis-claim").exists() and len(an_state_calls) == 0
            assert gate.poll(an_folder, state_an, lambda k, p: an_state_calls.append(k) or (True, ""), mode="prod", run_id="t12b", analysis_module=FakeAnalysisWorker) is None
            return "Expired approved J006 rejected before claim; subsequent tick idle", len(FakeAnalysisWorker.executed) - ex_before, {"cloud_calls": 0}

        _record(results, "REG-12", "Plan 46 R2 §8 / Core Gate Test 12", "original_preserved(legacy_gate.py)",
                "Expired approved J006 in Exchange-Analysis + subsequent idle poll", "Rejected before claim, 0 claims, 0 calls, next poll idle", 0, t12)

    # --- REG-13 through REG-22: Exact 10 standing RFQ tests from test_standing_rfq_suite.py ---
    def mk_rfq(job="J099", src_id="RFQ99", dl=None, records=None, source=None, task=None):
        if dl is None:
            dl = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=30)).isoformat(timespec="seconds").replace("+00:00", "Z")
        if source is None:
            source = (
                "Synthetic quote A: 200 units at $3.95 each, $105 freight, 5 business days. Required within 5 business days.\n"
                "Synthetic quote B: 200 units at $4.30 each, $0 freight, 4 business days. Required within 5 business days.\n"
                "Synthetic quote C: 200 units at $3.25 each, $60 freight, 8 business days. Required within 5 business days."
            )
        if records is None:
            records = [
                {"id": "A", "price": "3.95", "freight": 105, "days": 5, "quantity": 200, "limit": 5, "evidence": source.splitlines()[0]},
                {"id": "B", "price": "4.30", "freight": 0, "days": 4, "quantity": 200, "limit": 5, "evidence": source.splitlines()[1]},
                {"id": "C", "price": "3.25", "freight": 60, "days": 8, "quantity": 200, "limit": 5, "evidence": source.splitlines()[2]},
            ]
        if task is None:
            task = "Select the least expensive on-time vendor for a fictional order. Explain the tradeoff against the cheapest overall quote and ask two questions for the winning vendor. No purchase or outreach."
        obj = {
            "job": job, "revision": 1, "sourceId": src_id, "owner": "Antigravity analysis", "route": "local Qwen only",
            "protocol": "analysis-v1", "deadline": dl, "task": task, "source": source, "records": records,
            "checks": [
                {"op": "multiply", "name": "subtotal", "a": "price", "b": "quantity"},
                {"op": "add", "name": "landed", "fields": ["subtotal", "freight"]},
                {"op": "at_most", "name": "onTime", "a": "days", "b": "limit"},
            ],
            "rank": {"eligible": "onTime", "by": "landed"},
        }
        return f"# {job} | {src_id}\nMarker: KP-{job}-TEST\n" + json.dumps(obj, indent=2) + "\nMOC: KP-P7-JOBS-01\n"

    def write_settled(fdir: Path, name: str, content: str):
        p = fdir / name
        p.write_text(content, encoding="utf-8")
        old = time.time() - 120
        os.utime(p, (old, old))
        return p

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        ex = root / "Agent-Exchange"
        st = root / "KP-Gate"
        ex.mkdir()
        st.mkdir()
        local_pg = st / "purchase_guard_worker.py"
        shutil.copyfile(LEGACY_PG_PATH, local_pg)
        manifest = {
            "schema_version": 2, "worker_path": str(st / "analysis_worker.py"), "worker_sha256": "unused",
            "superseded_keys": ["20261229-2118-35", "20261229-2119-36"], "approved_jobs": {},
            "standing_categories": {
                "synthetic_rfq_purchase_v1": {
                    "enabled": True, "worker_path": str(local_pg), "worker_sha256": pg_sha,
                    "owner": "Antigravity analysis", "route": "local Qwen only", "protocol": "analysis-v1",
                    "revision": 1, "rank": {"eligible": "onTime", "by": "landed"},
                    "required_check_ops": ["multiply", "add", "at_most"], "max_bytes": 32000,
                    "min_records": 2, "max_records": 60, "requires_synthetic_source": True,
                }
            },
        }
        (st / "analysis_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        pg_mod = _load_mod("legacy_pg_verbatim", local_pg)
        cloud_calls: List[str] = []
        infer_calls: List[str] = []
        mock_reply = {"val": {"winner": "B", "cheapest": "C"}}

        def fake_infer(j, facts):
            infer_calls.append(j["job"])
            return mock_reply["val"], "qwen3:8b", 400, 25

        pg_mod.infer = fake_infer
        wake = lambda k, p: cloud_calls.append(k) or (True, "")
        prov_rfq = f"original_preserved(test_standing_rfq_suite.py; worker_sha={pg_sha[:12]} prod upgrade of 5a55487a)"

        # REG-13 (Case 1)
        def t13():
            assert gate.poll(ex, st, wake, mode="prod", run_id="c1", purchase_module=pg_mod) is None
            assert len(cloud_calls) == 0 and len(infer_calls) == 0
            return "Idle standing RFQ poll returned None, 0 calls", 0, {"cloud_calls": 0}
        _record(results, "REG-13", "Plan 46 R2 §8 / Standing RFQ Case 1", prov_rfq,
                "Empty exchange with standing_categories enabled", "None, 0 cloud and 0 local calls", 0, t13)

        # REG-14 (Case 2)
        def t14():
            i0 = len(infer_calls)
            write_settled(ex, "Chat-to-Gemini-20261230-1800-01.md", mk_rfq(job="J090", src_id="RFQ90"))
            r2 = gate.poll(ex, st, wake, mode="prod", run_id="c2", purchase_module=pg_mod)
            assert r2["status"] == "COMPLETED" and r2["route"] == "synthetic_rfq_purchase_v1"
            res90 = json.loads((ex / "J090-r1-1800-01-Result.json").read_text(encoding="utf-8"))
            assert res90["review"] == "pending human decision" and res90["analysis"]["recommendation"].startswith("Select B at $860.00")
            assert gate.poll(ex, st, wake, mode="prod", run_id="c2b", purchase_module=pg_mod) is None
            assert len(infer_calls) - i0 == 1 and len(cloud_calls) == 0
            return "Unseen J090 completed via standing route; winner B; 0 replay", len(infer_calls) - i0, {"winner": "B"}
        _record(results, "REG-14", "Plan 46 R2 §8 / Standing RFQ Case 2", prov_rfq,
                "Unseen valid J090 RFQ (no per-job manifest entry) + second poll", "COMPLETED once, winner B, 0 cloud calls, 0 replay", 1, t14)

        # REG-15 (Case 3)
        def t15():
            i0 = len(infer_calls)
            write_settled(ex, "Chat-to-Gemini-20261230-1800-02.md", mk_rfq(job="J090", src_id="RFQ90"))
            r3 = gate.poll(ex, st, wake, mode="prod", run_id="c3", purchase_module=pg_mod)
            assert r3["status"] == "REJECTED" and "duplicate_job_or_output" in r3["proof"]
            assert len(infer_calls) - i0 == 0 and len(cloud_calls) == 0
            return "Duplicate J090 under second key rejected before claim", len(infer_calls) - i0, {"proof": r3["proof"]}
        _record(results, "REG-15", "Plan 46 R2 §8 / Standing RFQ Case 3", prov_rfq,
                "Second dispatch for already-completed J090 under new key", "REJECTED duplicate_job_or_output before claim, 0 calls", 0, t15)

        # REG-16 (Case 4)
        def t16():
            i0 = len(infer_calls)
            mock_reply["val"] = {"winner": "A", "cheapest": "C"}
            write_settled(ex, "Chat-to-Gemini-20261230-1800-03.md", mk_rfq(job="J091", src_id="RFQ91"))
            r4 = gate.poll(ex, st, wake, mode="prod", run_id="c4", purchase_module=pg_mod)
            assert r4["status"] == "BLOCKED_DISCREPANCY"
            res91 = json.loads((ex / "J091-r1-1800-03-Result.json").read_text(encoding="utf-8"))
            assert res91["analysis"] is None and res91["review"] == "BLOCKED - discrepancy" and res91["rawModel"] == {"winner": "A", "cheapest": "C"}
            assert gate.poll(ex, st, wake, mode="prod", run_id="c4b", purchase_module=pg_mod) is None
            return "Wrong model winner blocked (analysis=None, rawModel preserved), 0 replay", len(infer_calls) - i0, {"review": res91["review"]}
        _record(results, "REG-16", "Plan 46 R2 §8 / Standing RFQ Case 4", prov_rfq,
                "Fake model returns wrong winner A vs deterministic B", "BLOCKED_DISCREPANCY, analysis=None, rawModel preserved, 0 replay", 1, t16)

        # REG-17 (Case 5)
        def t17():
            i0 = len(infer_calls)
            mock_reply["val"] = {"recommendation": "Select A because it is cheapest"}
            write_settled(ex, "Chat-to-Gemini-20261230-1800-04.md", mk_rfq(job="J092", src_id="RFQ92"))
            r5 = gate.poll(ex, st, wake, mode="prod", run_id="c5", purchase_module=pg_mod)
            assert r5["status"] == "BLOCKED_DISCREPANCY"
            res92 = json.loads((ex / "J092-r1-1800-04-Result.json").read_text(encoding="utf-8"))
            assert res92["analysis"] is None and res92["review"] == "BLOCKED - discrepancy"
            return "Conflicting prose/wrong schema from model blocked", len(infer_calls) - i0, {"review": res92["review"]}
        _record(results, "REG-17", "Plan 46 R2 §8 / Standing RFQ Case 5", prov_rfq,
                "Fake model returns prose dict instead of {winner, cheapest}", "BLOCKED_DISCREPANCY, analysis=None", 1, t17)

        # REG-18 (Case 6)
        def t18():
            i0 = len(infer_calls)
            tie_src = (
                "Synthetic quote X: 100 units at $5.00 each, $50 freight, 4 business days. Required within 5 business days.\n"
                "Synthetic quote Y: 100 units at $5.50 each, $0 freight, 5 business days. Required within 5 business days."
            )
            tie_recs = [
                {"id": "X", "price": "5.00", "freight": 50, "days": 4, "quantity": 100, "limit": 5, "evidence": tie_src.splitlines()[0]},
                {"id": "Y", "price": "5.50", "freight": 0, "days": 5, "quantity": 100, "limit": 5, "evidence": tie_src.splitlines()[1]},
            ]
            write_settled(ex, "Chat-to-Gemini-20261230-1800-05.md", mk_rfq(job="J093", src_id="RFQ93", source=tie_src, records=tie_recs))
            r6 = gate.poll(ex, st, wake, mode="prod", run_id="c6", purchase_module=pg_mod)
            assert r6["status"] == "REJECTED" and "deterministic_validation_failed" in r6["proof"]
            assert not (ex / "J093-r1.analysis-claim").exists() and len(infer_calls) - i0 == 0
            return "Tied lowest landed cost rejected before claim, 0 calls", len(infer_calls) - i0, {"proof": r6["proof"]}
        _record(results, "REG-18", "Plan 46 R2 §8 / Standing RFQ Case 6", prov_rfq,
                "J093 tie ($550 vs $550) in eligible quotes", "REJECTED deterministic_validation_failed, 0 claims, 0 calls", 0, t18)

        # REG-19 (Case 7)
        def t19():
            i0 = len(infer_calls)
            write_settled(ex, "Chat-to-Gemini-20261230-1800-06.md", mk_rfq(job="J094", src_id="RFQ94", dl="2020-01-01T00:00:00Z"))
            r7 = gate.poll(ex, st, wake, mode="prod", run_id="c7", purchase_module=pg_mod)
            assert r7["status"] == "REJECTED" and "deadline_expired_before_claim" in r7["proof"]
            assert not (ex / "J094-r1.analysis-claim").exists() and len(infer_calls) - i0 == 0
            return "Expired deadline rejected before claim, 0 calls", len(infer_calls) - i0, {"proof": r7["proof"]}
        _record(results, "REG-19", "Plan 46 R2 §8 / Standing RFQ Case 7", prov_rfq,
                "J094 with expired deadline 2020-01-01T00:00:00Z", "REJECTED deadline_expired_before_claim, 0 calls", 0, t19)

        # REG-20 (Case 8)
        def t20():
            i0 = len(infer_calls)
            bad_recs = [
                {"id": "A", "price": "3.9", "freight": 105, "days": 5, "quantity": 200, "limit": 5, "evidence": "Not in source"},
                {"id": "B", "price": "4.30", "freight": 0, "days": 4, "quantity": 200, "limit": 5, "evidence": "Synthetic quote B: 200 units at $4.30 each, $0 freight, 4 business days. Required within 5 business days."},
            ]
            write_settled(ex, "Chat-to-Gemini-20261230-1800-07.md", mk_rfq(job="J095", src_id="RFQ95", records=bad_recs))
            r8 = gate.poll(ex, st, wake, mode="prod", run_id="c8", purchase_module=pg_mod)
            assert r8["status"] == "REJECTED" and "deterministic_validation_failed" in r8["proof"]
            assert not (ex / "J095-r1.analysis-claim").exists() and len(infer_calls) - i0 == 0
            return "Malformed price and unsupported evidence rejected before claim", len(infer_calls) - i0, {"proof": r8["proof"]}
        _record(results, "REG-20", "Plan 46 R2 §8 / Standing RFQ Case 8", prov_rfq,
                "J095 malformed price '3.9' + unsupported evidence string", "REJECTED deterministic_validation_failed, 0 calls", 0, t20)

        # REG-21 (Case 9)
        def t21():
            i0 = len(infer_calls)
            real_src = (
                "Vendor A: 200 units at $3.95 each, $105 freight, 5 business days. Required within 5 business days.\n"
                "Vendor B: 200 units at $4.30 each, $0 freight, 4 business days. Required within 5 business days."
            )
            real_recs = [
                {"id": "A", "price": "3.95", "freight": 105, "days": 5, "quantity": 200, "limit": 5, "evidence": real_src.splitlines()[0]},
                {"id": "B", "price": "4.30", "freight": 0, "days": 4, "quantity": 200, "limit": 5, "evidence": real_src.splitlines()[1]},
            ]
            write_settled(ex, "Chat-to-Gemini-20261230-1800-08.md", mk_rfq(job="J096", src_id="PO96", source=real_src, records=real_recs, task="Buy from cheapest on-time vendor."))
            r9 = gate.poll(ex, st, wake, mode="prod", run_id="c9", purchase_module=pg_mod)
            assert r9["status"] == "REJECTED" and "non_synthetic_purchase_rejected" in r9["proof"]
            assert not (ex / "J096-r1.analysis-claim").exists() and len(infer_calls) - i0 == 0
            return "Non-synthetic real PO rejected before claim, 0 calls", len(infer_calls) - i0, {"proof": r9["proof"]}
        _record(results, "REG-21", "Plan 46 R2 §8 / Standing RFQ Case 9", prov_rfq,
                "J096 real-world PO without synthetic/fictional markers", "REJECTED non_synthetic_purchase_rejected, 0 calls", 0, t21)

        # REG-22 (Case 10)
        def t22():
            i0 = len(infer_calls)
            assert gate.poll(ex, st, wake, mode="prod", run_id="c10_idle", purchase_module=pg_mod) is None
            assert len(infer_calls) - i0 == 0 and len(cloud_calls) == 0
            return "Post-run idle poll returned None with 0 local and 0 cloud calls", 0, {"cloud_calls": 0}
        _record(results, "REG-22", "Plan 46 R2 §8 / Standing RFQ Case 10", prov_rfq,
                "Post-run idle tick after all standing RFQ cases", "Returns None, 0 local calls, 0 cloud calls", 0, t22)

    return results
