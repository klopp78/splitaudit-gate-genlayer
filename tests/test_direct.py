from pathlib import Path
import datetime
import hashlib
import json
import pytest
from gltest.direct import VMContext, deploy_contract

ROOT = Path(__file__).resolve().parents[1]
I, A, X = ["0x" + ch * 40 for ch in "123"]
BASE = 1798600000
POL = json.loads((ROOT / "examples" / "policy.json").read_text())
EVID = json.loads((ROOT / "examples" / "evidence.json").read_text())
PH = hashlib.sha256((ROOT / "examples" / "policy.json").read_bytes()).hexdigest()
EH = hashlib.sha256((ROOT / "examples" / "evidence.json").read_bytes()).hexdigest()
DET_RULES = json.dumps(POL["det_rules"])
SEM_RULES = json.dumps(POL["sem_rules"])
METRICS = json.dumps(EVID["metrics"])
CLAIMS = json.dumps(EVID["claims"])
OK_ROWS = [["supported", 0], ["supported", 1]]
INC_ROWS = [["supported", 0], ["inconclusive", -1]]
CON_ROWS = [["supported", 0], ["contradicted", 1]]


def digest(v):
    return hashlib.sha256(
        json.dumps(v, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def sender(vm, address):
    from genlayer import Address
    vm.sender = Address(address)


def warp(vm, offset):
    import genlayer as gl
    value = datetime.datetime.fromtimestamp(
        BASE + offset, datetime.timezone.utc
    ).isoformat()
    vm.warp(value)
    gl.message.datetime = value


@pytest.fixture
def env():
    vm = VMContext()
    with vm.activate():
        c = deploy_contract(ROOT / "contracts" / "split_audit_gate.py", vm)
        sender(vm, I)
        warp(vm, 0)
        sid = c.create_policy("node-sla-v1", "-", A, DET_RULES, SEM_RULES)
        assert sid == c.current(I, "node-sla-v1")
        assert sid == digest(["policy.v1", json.loads(c.policy(sid))])
        sender(vm, A)
        yield vm, c, sid


def submit(env, rows=OK_ROWS, metrics=METRICS, claims=CLAIMS, ev=EH, nonce="case-001"):
    vm, c, sid = env
    vm.clear_mocks()
    vm.mock_llm("SPLIT_AUDIT_V1", json.dumps(json.dumps({"rows": rows})))
    cid = c.submit_case(sid, ev, metrics, claims, nonce)
    assert cid == digest(["case.v1", sid, A, nonce])
    return cid


def test_two_layer_happy_path(env):
    vm, c, sid = env
    cid = submit(env)
    case = json.loads(c.case(cid))
    assert case["det_passed"] is True
    assert case["det_rows"] == [["pass", "uptime-bps"], ["pass", "error-rate-bps"]]
    assert case["verdict"] == "accepted"
    assert vm.run_validator()
    assert not c.usable(cid)

    rec_hash = c.finalize_gate(cid, EH)
    assert rec_hash == digest(json.loads(c.receipt(cid)))
    assert c.usable(cid)

    with pytest.raises(Exception):
        c.finalize_gate(cid, EH)

    evs = json.loads(c.events(0))
    assert evs[0] == ["policy_created", sid, BASE]
    assert evs[1] == ["case_evaluated", cid, BASE]
    assert evs[2] == ["gate_finalized", cid, BASE]


def test_deterministic_failure_skips_llm_and_blocks_supplement(env):
    vm, c, sid = env
    bad_metrics = json.dumps({"uptime-bps": 9850, "error-rate-bps": 12})
    cid = submit(env, metrics=bad_metrics, nonce="det-fail-1")
    case = json.loads(c.case(cid))
    assert case["det_passed"] is False
    assert case["det_rows"] == [["fail", "uptime-bps"], ["pass", "error-rate-bps"]]
    assert case["verdict"] == "det_failed"
    assert case["sem_comparison"]["reason"] == "deterministic_failed"
    assert case["sem_comparison"]["rows"] == [["skipped", -1], ["skipped", -1]]

    with pytest.raises(Exception):
        c.finalize_gate(cid, EH)
    with pytest.raises(Exception):
        c.supplement_case(cid, PH, CLAIMS)


@pytest.mark.parametrize(
    "field,value",
    [
        ("input", "0" * 64),
        ("reason", "other"),
        ("rows", [["supported", 1], ["supported", 0]]),
        ("rows", [["contradicted", 0], ["supported", 1]]),
        ("verdict", "rejected"),
        ("extra", True),
    ],
)
def test_validator_rejects_tampered_semantic_comparison(env, field, value):
    vm, c, sid = env
    cid = submit(env)
    comp = json.loads(c.case(cid))["sem_comparison"]
    comp[field] = value
    assert not vm.run_validator(
        leader_result=json.dumps(comp, sort_keys=True, separators=(",", ":"))
    )


def test_validator_rejects_verdict_row_mismatch(env):
    vm, c, sid = env
    cid = submit(env, rows=CON_ROWS)
    comp = json.loads(c.case(cid))["sem_comparison"]
    assert comp["verdict"] == "rejected"
    comp["verdict"] = "accepted"
    assert not vm.run_validator(
        leader_result=json.dumps(comp, sort_keys=True, separators=(",", ":"))
    )


@pytest.mark.parametrize(
    "rows",
    [
        [],
        [["supported", 0]],
        [["supported", 0], ["inconclusive", 0]],
        [["supported", True], ["supported", 1]],
        [["supported", -1], ["supported", 1]],
        [["supported", 2], ["supported", 1]],
        [["pass", 0], ["supported", 1]],
        "invalid",
        None,
    ],
)
def test_malformed_llm_fails_closed_inconclusive(env, rows):
    vm, c, sid = env
    cid = submit(env, rows=rows)
    assert json.loads(c.case(cid))["verdict"] == "inconclusive"
    with pytest.raises(Exception):
        c.finalize_gate(cid, EH)


def test_inconclusive_supplement_once_then_finalize(env):
    vm, c, sid = env
    cid = submit(env, rows=INC_ROWS)
    assert json.loads(c.case(cid))["verdict"] == "inconclusive"

    vm.clear_mocks()
    vm.mock_llm("SPLIT_AUDIT_V1", json.dumps(json.dumps({"rows": OK_ROWS})))
    warp(vm, 60)
    assert c.supplement_case(cid, PH, CLAIMS) == "accepted"
    assert vm.run_validator()

    with pytest.raises(Exception):
        c.supplement_case(cid, EH, CLAIMS)
    with pytest.raises(Exception):
        c.finalize_gate(cid, EH)
    c.finalize_gate(cid, PH)
    assert c.usable(cid)


def test_auth_replay_expiry_and_retirement(env):
    vm, c, sid = env
    sender(vm, X)
    with pytest.raises(Exception):
        c.submit_case(sid, EH, METRICS, CLAIMS, "unauth-1")

    sender(vm, A)
    cid = submit(env, nonce="case-001")
    with pytest.raises(Exception):
        submit(env, nonce="case-001")

    sender(vm, X)
    with pytest.raises(Exception):
        c.finalize_gate(cid, EH)

    sender(vm, A)
    c.finalize_gate(cid, EH)
    assert c.usable(cid)

    sender(vm, I)
    c.revoke_policy(sid)
    assert c.status(sid) == "revoked"
    assert not c.usable(cid)
    assert json.loads(c.receipt(cid))["case"] == cid
