# SplitAuditGate

Two-layer GenLayer verification primitive (`splitauditgate.1`) that separates **deterministic pre-checks** from **validator semantic consensus**, with explicit `inconclusive` handling for ambiguous evidence.

## Architecture & Trust Boundaries

1. **Layer 1 — Deterministic Gate (`eval_deterministic`)**: Evaluates numeric bounds (`gte`, `lte`), exact matches (`eq`), and SHA-256 digests (`sha256`) purely deterministically before any LLM call. If any deterministic rule fails, semantic consensus is skipped and the case resolves to `det_failed`.
2. **Layer 2 — Semantic Consensus (`gl.nondet.exec_prompt` + `gl.vm.run_nondet`)**: Only when all deterministic rules pass do validators independently audit `sem_rules` against submitted `claims`, returning `supported`, `contradicted`, or `inconclusive`.
3. **Fail-Closed Verdict & Ambiguity Recovery**: Top-level `verdict` (`det_failed` | `rejected` | `inconclusive` | `accepted`) is deterministically derived from `(det_passed, rows)`. An `inconclusive` case allows one bounded `supplement_case` retry within 24 hours.
4. **Scope**: Verifies submitted metrics and evidence claims against frozen policy rules; does not execute payouts or certify off-chain metrics authenticity beyond `evidence_hash`.

## Local Verification

```bash
pip install -r requirements-test.txt
GENVM_VERSION=v0.6.0-rc19 pytest tests -q
genvm-lint lint contracts/split_audit_gate.py
```

## Live Deployment (Studionet 61999)

- Status: Pending deployment & live verification.
