# Plan 46 R2 Offline Prototype (Stages 1 & 2)

Isolated, disposable offline prototype and automated regression/fault-injection test harness for **Mac-P6-Queue-and-Review-Plan-46-R2.md** (SHA-256 `8809ec626d1476bf2f2655ed15f9fb9b9da687e2e0cc51c2284c3c5b13f3f3e9`) incorporating all findings from `Coordinator-QC-Queue-Plan-46.md`, the second QC review (`QC2-A..C`), `Coordinator-QC-Queue-Plan-46-R2.md`, and `Coordinator-Engineering-Review-QC-20261230.md`.

> **Review & Reproducibility Only:** Production shall never execute code directly from Google Drive. This prototype uses disposable temporary directories, a deterministic fake model adapter, simulated Drive sync, and synthetic test keys only.

## Directory Layout
- `src/clock.py` — Controllable UTC wall clock + independent monotonic clock (sleep & clock-jump simulation)
- `src/crypto_ed25519.py` — Pure-Python RFC 8032 Ed25519 signing/verification + strict duplicate-key-rejecting JSON parser + SHA-256 helpers
- `src/sim_drive.py` — Dual-view simulated Drive (local synced mount vs. remote Drive server with mandatory pagination, immutable Drive IDs, sync pause/delay, partial-write & duplicate-ID fault injection)
- `src/fake_model.py` — Deterministic fake local model with invocation counters, cloud/live-Ollama hard-block, fault injection, and independent `PurchaseGuard` logic (`J###` & standardized `QTEST##` IDs)
- `src/ledger_db.py` — Local SQLite WAL ledger (`work_orders`, `work_order_conflicts`, `review_threads`, `publication_outbox`, `idle_proofs`, `budget_ledger`, `meta_state`), `events.jsonl` hash-chained journal, `db_initialized.json` sentinel, rolling `sqlite3.backup()`, and startup DB integrity gate
- `src/watcher.py` — Plan 46 R2 single-node watcher (`fcntl.flock`, identity grouping before claiming, validated backlog persistence, 4-stage publication outbox, 3 local + 1 remote deadline gates, crash-safe `LocalIdleProof`, event-driven `Mac-Health-Snapshot.json`, `engineering_review_v1` 2-round protocol, legacy fallback firewall, pre-call call+token budget reservation)
- `src/coordinator_sim.py` — Simulated Coordinator (paginated Drive listing, Gate 4 remote acceptance verification, Ed25519 signature verification, distributed health classifier)
- `src/gate_admin.py` — Historical `J001`–`J009` seeding, verified backup + journal + Drive restore (holding uncertain attempts when DB+journal lost), and safe timed rollback to legacy watcher
- `legacy/legacy_gate.py` — Verbatim preserved production `gate.py` (SHA-256 `78c5fd2fd99fcb8cd07a0d8d3a606932306b1a3a52b4b83838681945d54ad695`) for `REG-01..22`
- `legacy/legacy_purchase_guard.py` — Verbatim preserved production `purchase_guard_worker.py` (SHA-256 `cd1148c78a0c93d6908b0b5a93b2321f7fc9d73fd9cd8f869d4f132726a64815`) for `REG-13..22`
- `fixtures/synthetic_fixtures.py` — Synthetic work-order envelopes, review envelopes, and disposable Ed25519 test key seeds (zero real keys/PII)
- `tests/test_reg_legacy.py` — Preserved 22 original regression tests (`REG-01`..`REG-22`)
- `tests/run_full_suite.py` — Automated runner executing all 49 baseline + 21 supplemental = 70 tests
- `evidence/first_pass_results.json` — Unmodified first-pass execution results (`66/70` PASS, 4 genuine failures preserved)
- `evidence/final_pass_results.json` — Final-pass execution results after defect corrections (`70/70` PASS)
- `DEPENDENCIES.txt` — Python & SQLite stdlib-only dependency inventory
- `SHA256SUMS.txt` — SHA-256 manifest of every included file

## Reproduction Instructions

Requires Python 3.9+ with standard library only (zero `pip` installs, zero network access, zero Ollama/cloud calls):

```bash
unzip Mac-P6-Plan46-R2-Offline-Prototype.zip -d plan46_r2_repro
cd plan46_r2_repro
# 1. Verify file integrity manifest
shasum -a 256 -c SHA256SUMS.txt
# 2. Run the complete 70-test suite (49 baseline + 21 supplemental)
python3 tests/run_full_suite.py --pass-label repro --out /tmp/repro_results.json
```

Expected output: `70/70 PASS, 0 FAIL`, `Baseline (49): 49/49 PASS`, `Supplemental (21): 21/21 PASS`, `Fake model calls: 50 (expected 50)`, `Cloud: 0`, `Live Ollama: 0`.
