# KPX PurchaseGuard Engine

[![CI — 70-Test Deterministic Suite](https://github.com/mwk5042-afk/kpx-purchase-guard-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/mwk5042-afk/kpx-purchase-guard-engine/actions/workflows/ci.yml)

**Local-First, Fail-Closed Multi-Agent Operations Prototype (Zero Third-Party Dependencies · $0 Cloud Inference)**

Built by **Michael Kirkpatrick (KPX Systems Group)** to prove how manufacturing and industrial operations teams can run an always-on local AI execution node on Apple Silicon—receiving structured work orders from a remote coordinator, executing local LLM reasoning behind deterministic Python safety guardrails, and returning cryptographically verifiable results with zero cloud data leakage.

---

## Why This Exists

Industrial teams want AI leverage for quoting audits, SOP checks, and operational triage, but standard cloud chatbots break down on three requirements:

1. **IP & Data Privacy:** Proprietary vendor pricing, plant metrics, and operating records should not leave local hardware for third-party cloud inference.
2. **Silent Math / Ranking Hallucinations:** Unguarded LLMs confidently pick wrong suppliers or miscalculate landed costs on multi-quote comparisons.
3. **Crash & Sync Safety:** Naive folder-polling scripts suffer from duplicate runs, partial writes, clock-jump bugs, and runaway API spend.

`kpx-purchase-guard-engine` applies shop-floor quality engineering—standard work, first-run verification, fail-closed containment, and immutable audit trails—to autonomous AI execution.

---

## System Architecture

```mermaid
flowchart LR
    OP["Human Operator (Approval Gate)"] --> COORD["Coordinator (Strategy, Dispatch & Independent QC)"]
    COORD -->|"Signed Work Order (JSON Schema)"| EXCH["Shared Exchange Layer (Pinned Queue Subfolders)"]
    EXCH -->|"60s Locked Poll (0 Idle Calls)"| NODE["Always-On Mac Execution Node (launchd + SQLite WAL)"]
    NODE --> GUARD["Deterministic Guardrail Engine (PurchaseGuard)"]
    GUARD <-->|"Local Inference Only ($0 Cloud)"| LLM["Local LLM Runtime (Ollama / Qwen 8B Reasoning)"]
    GUARD -->|"PASS: Signed Result | FAIL: BLOCKED - discrepancy"| OUTBOX["7-State Crash-Safe Outbox (RFC 8032 Ed25519 + SHA-256)"]
    OUTBOX --> EXCH
    EXCH -->|"Independent Readback & Gate 4 Check"| COORD
    COORD --> OP
```

### Core Engineering Highlights
- **Zero External Dependencies:** Pure Python 3.9+ standard library + SQLite WAL (`DEPENDENCIES.txt`).
- **Pure-Python RFC 8032 Ed25519 (`src/crypto_ed25519.py`):** ~130-line stdlib cryptographic signing/verification (validated against RFC 8032 §7.1 Vector 1), SHA-256 hashing, and strict duplicate-key-rejecting JSON parsing.
- **Durable SQLite WAL Ledger (`src/ledger_db.py`):** 7 tables (`work_orders`, `work_order_conflicts`, `review_threads`, `publication_outbox`, `idle_proofs`, `budget_ledger`, `meta_state`), hash-chained `events.jsonl` journal, verified rolling backups, and fail-closed startup integrity checks.
- **7-State Crash-Safe Outbox (`src/watcher.py`):** Separates `PENDING_LOCAL` → `LOCAL_WRITTEN` → `REMOTE_CONFIRMED` → `COORDINATOR_ACCEPTED` (plus `DOWNGRADED_LATE`, `CONFLICT_HELD`, `EXCEPTION_HELD`) so mid-write crashes or sync delays never double-execute inference.
- **4-Gate Deadline & Conflict Enforcement:** Pre-execution, post-inference (with sleep/clock-jump simulation), pre-publication, and remote-delivery gates fail closed on exact deadline equality (`t >= deadline_utc`).

---

## Real-World Proof: Fail-Closed Safety Caught a Live Model Error (`J007`)

During live synthetic commissioning on a 4-vendor landed-cost RFQ (`D=$1,526 / 7d late`, `E=$1,578 / 4d`, `F=$1,529 / 5d winner`, `G=$1,558 / 6d`):
1. The lightweight local `qwen3:4b-instruct` model mis-ranked the 4-quote set (`winner: E, cheapest: F`).
2. **`PurchaseGuard` caught the discrepancy deterministically**, nulled the output, wrote `review: "BLOCKED - discrepancy"`, held the job in `.review` with **0 replays on subsequent ticks**, and preserved full raw evidence.
3. Offline local benchmarking confirmed `qwen3:8b` with reasoning (`think=True`) passed 100%, leading to a controlled promotion behind the exact same SHA-256-verified guardrail.

---

## Verified Commissioning Metrics

| Metric | Result | Evidence |
| :--- | :--- | :--- |
| **Automated Test Suite** | **70 / 70 PASS (100%)** | `49` baseline (`22` legacy regression + `27` durable queue/fault tests) + `21` supplemental QC tests |
| **First-Pass Transparency** | **66 / 70 → 3 defects fixed** | Unmodified first-pass failures preserved in `evidence/first_pass_results.json` |
| **Simulated Inference Controls** | **50 / 50 expected fake calls (`0` cloud / `0` live Ollama)** | Hard-blocked cloud fallback (`cloud_inference_enabled = False`); `0` idle calls in simulated harness |
| **Measured Offline Rollback** | **2.908 ms** | Verified backup SHA-256 + legacy claim export + restore |

### Scope Disclosure & Archive Provenance
- **Offline Prototype Scope:** The automated 70-test CI suite runs against a simulated Drive (`src/sim_drive.py`) and deterministic fake model adapter (`src/fake_model.py`). It verifies orchestration logic, SQLite WAL crash recovery, Ed25519 signing, and deterministic `PurchaseGuard` math—it does not establish production host confidentiality or live LLM accuracy (live model testing requires independent runtime instrumentation).
- **Archive Manifest Mapping (`SHA256SUMS.txt`):** `SHA256SUMS.txt` preserves the original 18-file offline commissioning archive hashes. For GitHub publishing and Stage 3 commissioning, the original archive `README.md` was preserved verbatim as `PROTOTYPE-NOTES.md`, `tests/run_full_suite.py` was hardened with fail-closed non-zero exit validation (`--validate-only`, negative CI self-test, and complete `J001`–`J009` historical filename assertions), and `src/gate_admin.py` fixed an off-by-one historical filename slice caught on Stage 3 Tick 1 (`wk[-15:]` → strict prefix/regex parsing). All other 15 source, fixture, legacy, and evidence files remain byte-identical to `SHA256SUMS.txt`.

---

## Quick Start (Run All 70 Tests in < 2 Seconds)

Requires **Python 3.9+** on macOS or Linux (zero `pip` installs, zero network access):

```bash
git clone https://github.com/mwk5042-afk/kpx-purchase-guard-engine.git
cd kpx-purchase-guard-engine
python3 tests/run_full_suite.py --pass-label local-verify --out /tmp/repro_results.json
```

Expected output:
```text
70/70 PASS, 0 FAIL | Baseline (49): 49/49 PASS | Supplemental (21): 21/21 PASS
Fake model calls: 50 (expected 50) | Cloud: 0 | Live Ollama: 0
```

---

## Repository Structure

```text
├── .github/workflows/ci.yml      # Automated 70-test CI run on Ubuntu & macOS
├── src/
│   ├── clock.py                  # Wall + monotonic clock with sleep & jump simulation
│   ├── crypto_ed25519.py         # Pure-Python RFC 8032 Ed25519 + strict JSON parser
│   ├── sim_drive.py              # Dual-view simulated Drive (pagination, sync lag, faults)
│   ├── fake_model.py             # Deterministic fake LLM adapter + PurchaseGuard math
│   ├── ledger_db.py              # SQLite WAL ledger + hash-chained event journal
│   ├── watcher.py                # Single-node flock watcher + 7-state outbox + 4 deadline gates
│   ├── coordinator_sim.py        # Simulated Coordinator + Gate 4 QC + 8-class health classifier
│   └── gate_admin.py             # Historical seeding, verified backup restore & safe rollback
├── fixtures/                     # Synthetic RFQ & review envelopes + disposable test keys
├── legacy/                       # Preserved v1 watcher & PurchaseGuard for REG-01..22
├── tests/                        # 70-test automated regression & fault-injection suite
├── evidence/                     # Unmodified first-pass (66/70) & final-pass (70/70) JSON logs
├── DEPENDENCIES.txt              # Stdlib-only dependency manifest
├── PROTOTYPE-NOTES.md            # Original offline commissioning notes
└── SHA256SUMS.txt                # Original archive integrity manifest
```

---

## License
MIT License — see [LICENSE](LICENSE).
