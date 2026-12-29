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

## Live Deployment & Verified Workflow (Studionet 61999)

- **Contract address**: [`0xce2FbF2fCB72704729181Ac9B8FE797020BBeDD2`](https://explorer-studio.genlayer.com/address/0xce2FbF2fCB72704729181Ac9B8FE797020BBeDD2)
- **Source SHA-256** (LF-normalized, 17,291 chars): `9ccdead763e0acc6309fb56dc1741e59ef3c58b3b94b32deef331a015276ff46`
- **Controlled 5-transaction lifecycle** (`demo.json`, verified via `node scripts/verify.mjs`):
  - `deploy` (`issuer` `0xdeda...8885`): `0x71ac685a886b8f46eea1915f4040cd3e9320c02d4b28a930b2acf15a9cbd9671`
  - `create_policy` (`issuer`): `0xbe51659d559f4f7e4f9b170e9511d40ef3535513ec7e5f172f41f7802ff62b64` (`sid`: `eadbd9bda91b7f731821f66c15e81dac521d6f97b464ee4f326055bb6cf5395c`)
  - `submit_case` (`auditor` `0x19f0...f878`): `0xc1cf73e8b692a257f1261c4731def991c49ab37fc9032e16c11aef83252f9398` (`cid`: `871ec54091fe54b812077ada8fe6fe74fc6655e90f87e6805157da2f40738fa4`, `det_passed: true`, `verdict: "accepted"`)
  - `finalize_gate` (`auditor`): `0xd795907d6b382122add0ca6f5eaae5af20dea663e3ecbf71b31e8d311cf7b9bd`
  - `revoke_policy` (`issuer`): `0x1d8da0e68007a809db8c1c4272a6185c8e8cbc367907de32d14e8632ffd8aad4` (receipt retained, `usable(cid) == false`)

```bash
npm ci --ignore-scripts
node scripts/verify.mjs
```
