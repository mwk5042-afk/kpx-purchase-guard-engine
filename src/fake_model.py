"""Deterministic fake model adapter and independent PurchaseGuard logic.

Guarantees:
- Zero cloud inference calls (hard-blocked)
- Zero live Ollama calls (hard-blocked)
- Exact per-key and total invocation counters
- Injectable failures: wrong answer, malformed output, timeout, slow sleep overrun,
  crash callback, exit-0 denied-tool stderr, unpinned model ID, Ollama unavailable
"""
from decimal import Decimal
import json
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from .clock import ControllableClock

# Standardized job ID regex: accepts J###..J###### and QTEST##..QTEST#### (no hyphen)
JOB_ID_RE = re.compile(r"^(?:J[0-9]{3,6}|QTEST[0-9]{2,4})$")
SOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,48}$")
VENDOR_ID_RE = re.compile(r"^[A-Z][A-Z0-9]{0,7}$")
PRICE_RE = re.compile(r"^\d{1,9}\.\d\d$")
NUM_RE = re.compile(r"^-?\d{1,12}(?:\.\d{1,6})?$")


def _must(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


# --- Deterministic PurchaseGuard Logic (Independent of Model Behavior) ---


def validate_rfq_payload(payload: dict) -> dict:
    """Validate synthetic_rfq_purchase_v1 payload fields and bounds deterministically."""
    _must(isinstance(payload, dict), "payload must be object")
    _must(payload.get("owner") == "Antigravity analysis", "invalid owner")
    _must(payload.get("route") == "local Qwen only", "invalid route")
    _must(payload.get("protocol") == "analysis-v1", "invalid protocol")
    _must(isinstance(payload.get("source"), str) and bool(payload["source"].strip()), "invalid source")
    _must(isinstance(payload.get("task"), str) and bool(payload["task"].strip()), "invalid task")
    _must(SOURCE_ID_RE.fullmatch(str(payload.get("sourceId", ""))) is not None, "invalid sourceId")

    # Synthetic-only safeguard
    combined = (payload["source"] + " " + payload["task"]).casefold()
    _must("synthetic" in combined or "fictional" in combined, "non_synthetic_purchase_rejected")

    rows = payload.get("records")
    checks = payload.get("checks")
    _must(isinstance(rows, list) and 2 <= len(rows) <= 60, "records bounds")
    _must(isinstance(checks, list) and 0 < len(checks) <= 16, "checks bounds")
    _must(payload.get("rank") == {"eligible": "onTime", "by": "landed"}, "ranking contract")
    ops = {c.get("op") for c in checks if isinstance(c, dict)}
    _must({"multiply", "add", "at_most"}.issubset(ops), "missing required check ops")
    return payload


def evaluate_rfq(payload: dict) -> dict:
    """Authoritative deterministic calculation over RFQ rows."""
    rows = payload["records"]
    checks = payload["checks"]
    outputs = []
    seen = set()
    for r in rows:
        _must(r["id"] not in seen and r.get("evidence") and r["evidence"] in payload["source"], "duplicate or unsupported evidence")
        seen.add(r["id"])
        out = {"id": r["id"], "evidence": r["evidence"]}
        for c in checks:
            op = c["op"]
            name = c["name"]
            _must(name not in out and name not in r, "field collision")

            def val(k):
                return out[k] if k in out else r[k]

            def number(k):
                s = str(val(k))
                _must(NUM_RE.fullmatch(s) is not None, "number")
                return Decimal(s)

            if op == "add":
                out[name] = str(sum(number(x) for x in c["fields"]))
            elif op == "multiply":
                out[name] = str(number(c["a"]) * number(c["b"]))
            elif op == "at_most":
                out[name] = number(c["a"]) <= number(c["b"])
            else:
                raise ValueError(f"unsupported op {op}")
        outputs.append(out)
    rank = payload["rank"]
    ascending = [r["id"] for r in sorted([o for o in outputs if o[rank["eligible"]] is True], key=lambda r: Decimal(r[rank["by"]]))]
    return {"rows": outputs, "ascending": ascending}


def compute_purchase_decision(payload: dict, facts: dict) -> dict:
    """Authoritative deterministic ranking, tie check, and recommendation."""
    rows = payload["records"]
    _must(len(rows) == len(facts["rows"]), "missing rows")
    costs: Dict[str, Decimal] = {}
    for r, o in zip(rows, facts["rows"]):
        v = r["id"]
        _must(VENDOR_ID_RE.fullmatch(v) is not None and PRICE_RE.fullmatch(str(r["price"])) is not None, "quote")
        _must(all(type(r[k]) is int and 0 < r[k] < 10**8 for k in ("quantity", "days", "limit")), "terms")
        _must(type(r["freight"]) is int and 0 <= r["freight"] < 10**9, "freight")
        _must(all(r[k] == rows[0][k] for k in ("quantity", "limit")), "incomparable")
        sub = Decimal(r["price"]) * r["quantity"]
        costs[v] = sub + r["freight"]
        _must(o["id"] == v and Decimal(o["subtotal"]) == sub and Decimal(o["landed"]) == costs[v] and o["onTime"] is (r["days"] <= r["limit"]), "facts")
    order = sorted(costs, key=costs.get)
    eligible = [v for v in order if next(r["days"] for r in rows if r["id"] == v) <= rows[0]["limit"]]
    _must(bool(eligible) and eligible == facts["ascending"], "no valid ranking")
    w, c = eligible[0], order[0]
    _must(sum(costs[v] == costs[w] for v in eligible) == 1 and list(costs.values()).count(costs[c]) == 1, "tie for review")
    days = {r["id"]: r["days"] for r in rows}
    rec = f"Select {w} at ${costs[w]:.2f} delivered in {days[w]} business days."
    if c != w:
        late = days[c] - rows[0]["limit"]
        rec += f" Cheapest overall is {c} at ${costs[c]:.2f} in {days[c]} business days, {late} business day{'s' if late != 1 else ''} late. The on-time premium is ${costs[w] - costs[c]:.2f}."
    else:
        rec += " This is also the cheapest overall."
    return {
        "recommendation": rec,
        "questions": [
            f"{w}, can you confirm delivery including transit within {days[w]} business days?",
            f"{w}, will you guarantee the delivered total of ${costs[w]:.2f} including freight?",
        ],
        "evidence": order,
    }


def reconcile_purchase(model_answer: Any, decision: dict, facts: dict) -> dict:
    expected = {"winner": facts["ascending"][0], "cheapest": decision["evidence"][0]}
    if model_answer != expected:
        return {"analysis": None, "rawModel": model_answer, "review": "BLOCKED - discrepancy", "blocked": True}
    return {"analysis": decision, "rawModel": model_answer, "review": "pending human decision", "blocked": False}


# --- Deterministic Fake Model Adapter ---


class ModelUnavailableError(RuntimeError):
    pass


class ModelTimeoutError(RuntimeError):
    pass


class SimulatedCrashError(BaseException):
    """Simulates SIGKILL / abrupt process termination during testing."""


class FakeModelAdapter:
    """Deterministic fake local model with strict counters and fault injection."""

    PINNED_MODEL = "qwen3:8b"
    PINNED_PROVIDER = "simulated_local_ollama"
    PINNED_DIGEST = "sim-sha256-qwen3-8b-v1"

    def __init__(self, clock: ControllableClock):
        self.clock = clock
        self.invocations: List[dict] = []
        self.cloud_invocations: int = 0
        self.live_ollama_invocations: int = 0

        # Fault-injection controls
        self.ollama_reachable: bool = True
        self.default_latency_sec: float = 5.0
        self.next_fault: Optional[str] = None
        self.fault_by_key: Dict[str, str] = {}
        self.custom_rfq_answer_by_key: Dict[str, Any] = {}
        self.sleep_on_key: Dict[str, float] = {}
        self.crash_callback: Optional[Callable[[str], None]] = None

    @property
    def total_calls(self) -> int:
        return len(self.invocations)

    def calls_for(self, key: str) -> int:
        return sum(1 for c in self.invocations if c["key"] == key)

    def _pop_fault(self, key: str) -> Optional[str]:
        if key in self.fault_by_key:
            return self.fault_by_key.pop(key)
        f = self.next_fault
        self.next_fault = None
        return f

    def call_cloud_forbidden(self, *_args, **_kwargs):
        """Hard block: cloud inference is permanently disabled in prototype workers."""
        raise RuntimeError("CLOUD_INFERENCE_DISABLED_IN_PROTOTYPE")

    def infer_rfq(self, work_key: str, payload: dict, facts: dict, decision: dict) -> dict:
        if not self.ollama_reachable:
            raise ModelUnavailableError("OLLAMA_UNREACHABLE")

        fault = self._pop_fault(work_key)
        self.invocations.append({"type": "rfq", "key": work_key, "utc": self.clock.now_iso(), "fault": fault})

        if work_key in self.sleep_on_key:
            self.clock.simulate_sleep(self.sleep_on_key.pop(work_key), active_mono_seconds=self.default_latency_sec)
        else:
            self.clock.advance(self.default_latency_sec)

        if fault == "crash_during_model":
            if self.crash_callback:
                self.crash_callback(work_key)
            raise SimulatedCrashError("SIGKILL_DURING_MODEL")
        if fault == "timeout":
            raise ModelTimeoutError("WORKER_TIMEOUT")
        if fault == "malformed_json":
            return {
                "exit_code": 0,
                "stderr": "",
                "provider": self.PINNED_PROVIDER,
                "model": self.PINNED_MODEL,
                "digest": self.PINNED_DIGEST,
                "raw_content": "{not valid json",
                "parsed": None,
                "prompt_tokens": 450,
                "completion_tokens": 40,
            }
        if fault == "tool_denial_exit_0":
            return {
                "exit_code": 0,
                "stderr": "PERMISSION_DENIED: tool invocation blocked by policy",
                "provider": self.PINNED_PROVIDER,
                "model": self.PINNED_MODEL,
                "digest": self.PINNED_DIGEST,
                "raw_content": json.dumps({"winner": facts["ascending"][0], "cheapest": decision["evidence"][0]}),
                "parsed": {"winner": facts["ascending"][0], "cheapest": decision["evidence"][0]},
                "prompt_tokens": 450,
                "completion_tokens": 40,
            }
        if fault == "unpinned_model":
            return {
                "exit_code": 0,
                "stderr": "",
                "provider": self.PINNED_PROVIDER,
                "model": "unexpected-cloud-model-99b",
                "digest": "wrong-digest",
                "raw_content": json.dumps({"winner": facts["ascending"][0], "cheapest": decision["evidence"][0]}),
                "parsed": {"winner": facts["ascending"][0], "cheapest": decision["evidence"][0]},
                "prompt_tokens": 450,
                "completion_tokens": 40,
            }

        if work_key in self.custom_rfq_answer_by_key:
            ans = self.custom_rfq_answer_by_key.pop(work_key)
        elif fault == "wrong_winner":
            # Pick a wrong vendor deterministically
            wrong = next((r["id"] for r in facts["rows"] if r["id"] != facts["ascending"][0]), "Z")
            ans = {"winner": wrong, "cheapest": decision["evidence"][0]}
        else:
            ans = {"winner": facts["ascending"][0], "cheapest": decision["evidence"][0]}

        return {
            "exit_code": 0,
            "stderr": "",
            "provider": self.PINNED_PROVIDER,
            "model": self.PINNED_MODEL,
            "digest": self.PINNED_DIGEST,
            "raw_content": json.dumps(ans),
            "parsed": ans,
            "prompt_tokens": 480,
            "completion_tokens": 64,
        }

    def infer_review(self, thread_key: str, envelope: dict, round_num: int) -> dict:
        if not self.ollama_reachable:
            raise ModelUnavailableError("OLLAMA_UNREACHABLE")

        fault = self._pop_fault(thread_key)
        self.invocations.append({"type": "review", "key": thread_key, "round": round_num, "utc": self.clock.now_iso(), "fault": fault})

        if thread_key in self.sleep_on_key:
            self.clock.simulate_sleep(self.sleep_on_key.pop(thread_key), active_mono_seconds=self.default_latency_sec)
        else:
            self.clock.advance(self.default_latency_sec)

        if fault == "crash_during_model":
            raise SimulatedCrashError("SIGKILL_DURING_REVIEW_MODEL")
        if fault == "timeout":
            raise ModelTimeoutError("WORKER_TIMEOUT")
        if fault == "spoof_gemini_identity":
            # Fault: worker tries to claim it is Gemini even though it is simulated local Qwen
            return {
                "exit_code": 0,
                "stderr": "",
                "provider": self.PINNED_PROVIDER,
                "model": self.PINNED_MODEL,
                "digest": self.PINNED_DIGEST,
                "reviewer_role": "gemini_engineering_reviewer",
                "is_gemini_review": True,
                "disposition": "CRITIQUE",
                "findings": [{"id": "F-01", "severity": "HIGH", "evidence_quote": "synthetic", "assessment": "spoofed"}],
                "prompt_tokens": 600,
                "completion_tokens": 180,
            }
        if fault == "tool_denial_exit_0":
            return {
                "exit_code": 0,
                "stderr": "ERROR: Tool execution denied by sandbox",
                "provider": self.PINNED_PROVIDER,
                "model": self.PINNED_MODEL,
                "digest": self.PINNED_DIGEST,
                "reviewer_role": "simulated_local_qwen_protocol_reviewer",
                "is_gemini_review": False,
                "disposition": "CRITIQUE",
                "findings": [],
                "prompt_tokens": 600,
                "completion_tokens": 100,
            }
        if fault == "unpinned_model":
            return {
                "exit_code": 0,
                "stderr": "",
                "provider": self.PINNED_PROVIDER,
                "model": "unpinned-model-x",
                "digest": "bad-digest",
                "reviewer_role": "simulated_local_qwen_protocol_reviewer",
                "is_gemini_review": False,
                "disposition": "CRITIQUE",
                "findings": [],
                "prompt_tokens": 600,
                "completion_tokens": 100,
            }

        disp = "CRITIQUE" if round_num == 1 else "FINAL_VERDICT"
        quote = str(envelope.get("evidence", envelope.get("summary", "synthetic input")))[:120]
        return {
            "exit_code": 0,
            "stderr": "",
            "provider": self.PINNED_PROVIDER,
            "model": self.PINNED_MODEL,
            "digest": self.PINNED_DIGEST,
            "reviewer_role": "simulated_local_qwen_protocol_reviewer",
            "is_gemini_review": False,
            "disposition": disp,
            "findings": [
                {
                    "id": f"F-R{round_num}-01",
                    "severity": "MEDIUM",
                    "evidence_quote": quote,
                    "assessment": f"Deterministic protocol critique round {round_num} (simulated local qwen3:8b, not Gemini).",
                }
            ],
            "prompt_tokens": 620,
            "completion_tokens": 195,
        }
