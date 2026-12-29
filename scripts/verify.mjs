// Read-only verification of the controlled, ASCII-only fixture run on Studionet 61999.
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
import { createClient, abi } from 'genlayer-js'
import { studionet } from 'genlayer-js/chains'

const config = JSON.parse(readFileSync('demo.json', 'utf8'))
const { address, transactions, issuer, auditor, sid, cid } = config
assert.notEqual(issuer, auditor)
assert.equal(studionet.id, 61999)

const client = createClient({ chain: studionet })
const read = (functionName, ...args) =>
  client.readContract({
    address,
    functionName,
    args,
    transactionHashVariant: 'latest-final',
  })

const sha = (v) => createHash('sha256').update(v).digest('hex')
function pack(v) {
  if (Array.isArray(v)) return '[' + v.map(pack).join(',') + ']'
  if (v && typeof v === 'object') {
    return (
      '{' +
      Object.keys(v)
        .sort()
        .map((k) => JSON.stringify(k) + ':' + pack(v[k]))
        .join(',') +
      '}'
    )
  }
  return JSON.stringify(v)
}
const digest = (v) => sha(pack(v))
const norm = (s) => s.replaceAll('\r\n', '\n').trimEnd()

const code = norm(readFileSync('contracts/split_audit_gate.py', 'utf8'))
assert.equal(norm(await client.getContractCode(address)), code)
assert.equal(await read('version'), 'splitauditgate.1')
console.log('Matched source', sha(code))

const pol = JSON.parse(readFileSync('examples/policy.json', 'utf8'))
const evRaw = readFileSync('examples/evidence.json', 'utf8')
const ev = JSON.parse(evRaw)
const eh = sha(evRaw)

const actions = [
  ['deploy', issuer, []],
  ['create_policy', issuer, ['node-sla-v1', '-', auditor, JSON.stringify(pol.det_rules), JSON.stringify(pol.sem_rules)]],
  ['submit_case', auditor, [sid, eh, JSON.stringify(ev.metrics), JSON.stringify(ev.claims), 'case-001']],
  ['finalize_gate', auditor, [cid, eh]],
  ['revoke_policy', issuer, [sid]],
]

assert.equal(transactions.length, actions.length)
for (const [i, [method, actor, args]] of actions.entries()) {
  const tx = await client.waitForTransactionReceipt({
    hash: transactions[i],
    waitUntil: 'finalized',
    fullTransaction: true,
    retries: 10,
    interval: 6000,
  })
  assert.equal(tx.statusName, 'FINALIZED')
  assert.equal(tx.lifecycle.state, 'finalized')
  assert.equal(tx.lifecycle.outcome, 'accepted')
  assert.equal(tx.txExecutionResultName, 'FINISHED_WITH_RETURN')
  assert.equal(BigInt(tx.fees.userValue), 0n)
  assert.equal(tx.from_address.toLowerCase(), actor)
  if (i) {
    assert.equal(tx.to_address.toLowerCase(), address.toLowerCase())
    const call = abi.calldata.decode(Uint8Array.from(tx.data.calldata.raw))
    assert.equal(call.get(''), method)
    assert.deepEqual(call.get('args'), args)
  }
  console.log(method, transactions[i])
}

const policyObj = JSON.parse(await read('policy', sid))
assert.equal(digest(['policy.v1', policyObj]), sid)
assert.equal(digest(['case.v1', sid, auditor, 'case-001']), cid)
const caseObj = JSON.parse(await read('case', cid))
assert.equal(caseObj.det_passed, true)
assert.equal(caseObj.verdict, 'accepted')
assert.equal(caseObj.sem_comparison.input, digest(caseObj.sem_bundle))
const rec = JSON.parse(await read('receipt', cid))
assert.deepEqual(rec, {
  case: cid,
  case_hash: digest(caseObj),
  policy: sid,
  issuer,
  auditor,
  evidence: eh,
  finalized_at: rec.finalized_at,
})
assert.equal(await read('status', sid), 'revoked')
assert.equal(await read('usable', cid), false)
console.log('Receipt retained, policy revoked, usability disabled.')
