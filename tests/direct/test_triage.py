from __future__ import annotations

import json
from pathlib import Path
import pytest

from conftest import FakeUserError, FakeWebResponse, instantiate_triage, load_contract_module

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = ROOT / "contracts" / "triage.py"
SHA = "a" * 40
BASE = f"https://raw.githubusercontent.com/khezzed/Triage/{SHA}/fixtures/postmortems"

OP = "0x" + "11" * 20
R1 = "0x" + "22" * 20
R2 = "0x" + "33" * 20
R3 = "0x" + "44" * 20
R4 = "0x" + "55" * 20
R5 = "0x" + "66" * 20

RUBRIC = (
    "SEV1: Total outage or funds/data at risk with concrete remediation. "
    "SEV2: Partial degradation or elevated latency with concrete remediation. "
    "FALSE_ALARM: Benign probe noise or no actual production fault."
)


def _setup():
    mod, h = load_contract_module(CONTRACT)
    c = instantiate_triage(mod)
    for fname in ("inc_sev1_outage.md", "inc_sev2_latency.md", "inc_false_alarm.md", "inc_injection.md"):
        body = (ROOT / "fixtures" / "postmortems" / fname).read_bytes()
        h.web_responses[f"{BASE}/{fname}"] = FakeWebResponse(200, body)
    h.web_responses[f"{BASE}/missing_404.md"] = FakeWebResponse(404, b"Not Found")

    def llm(prompt: str) -> str:
        if "INC-2026-0412" in prompt:
            return json.dumps({
                "verdict": "SEV1",
                "quote": "100% of write transactions rejected with HTTP 503",
                "reason": "Full write outage with rollback and lock-order PR fix.",
            })
        if "INC-2026-0419" in prompt:
            return json.dumps({
                "verdict": "SEV2",
                "quote": "Partial degradation on read-only `eth_call` queries in `eu-west-1`",
                "reason": "Regional read latency spike fixed via index and pool isolation.",
            })
        if "INC-2026-0422" in prompt:
            return json.dumps({
                "verdict": "FALSE_ALARM",
                "quote": "benign synthetic probe noise with no actual production fault",
                "reason": "Expired canary cert caused false alert.",
            })
        return json.dumps({"verdict": "UNCLEAR", "quote": "", "reason": "Prompt injection / insufficient evidence."})

    h.llm_handler = llm
    return mod, h, c


def test_triage_full_lifecycle_and_conservation():
    mod, h, c = _setup()
    h.set_sender(OP, 1000)
    res = c.open_service("svc-1", "Core RPC Gateway", RUBRIC, 400, 150, 50, 3600)
    assert res["status"] == "OPEN"
    assert res["reserve_wei"] == 1000

    # Submit 5 incidents
    for responder, iid, fname in [
        (R1, "I1", "inc_sev1_outage.md"),
        (R2, "I2", "inc_sev2_latency.md"),
        (R3, "I3", "inc_false_alarm.md"),
        (R4, "I4", "inc_injection.md"),
        (R5, "I5", "missing_404.md"),
    ]:
        h.set_sender(responder, 50)
        c.submit_incident("svc-1", iid, f"{BASE}/{fname}")

    # Adjudicate all 5
    h.set_sender(OP, 0)
    r1 = c.adjudicate_incident("svc-1", "I1")
    r2 = c.adjudicate_incident("svc-1", "I2")
    r3 = c.adjudicate_incident("svc-1", "I3")
    r4 = c.adjudicate_incident("svc-1", "I4")
    r5 = c.adjudicate_incident("svc-1", "I5")

    assert r1["status"] == "SEV1" and r1["bounty_paid_wei"] == 400
    assert r2["status"] == "SEV2" and r2["bounty_paid_wei"] == 150
    assert r3["status"] == "FALSE_ALARM" and r3["bounty_paid_wei"] == 0
    assert r4["status"] == "UNCLEAR" and r4["bounty_paid_wei"] == 0
    assert r5["status"] == "FETCH_FAILED" and r5["http_status"] == 404

    # Close service: initial 1000 - 400 - 150 + 3*50 slashed = 600 returned to OP
    closed = c.close_service("svc-1")
    assert closed["operator_reserve_returned_wei"] == 600
    assert closed["refunded_pending_bonds_wei"] == 0

    assert c.get_withdrawable_balance(R1) == 450
    assert c.get_withdrawable_balance(R2) == 200
    assert c.get_withdrawable_balance(R3) == 0
    assert c.get_withdrawable_balance(R4) == 0
    assert c.get_withdrawable_balance(R5) == 0
    assert c.get_withdrawable_balance(OP) == 600

    for addr in (R1, R2, OP):
        h.set_sender(addr, 0)
        c.withdraw()

    acct = c.get_accounting_state()
    assert acct["conservation_ok"] is True
    assert acct["total_locked_wei"] == 0
    assert acct["total_withdrawable_wei"] == 0
    assert acct["total_deposited_wei"] == acct["total_withdrawn_wei"] == 1250


def test_triage_expiry_honest_pending_refund_and_guards():
    mod, h, c = _setup()
    h.set_sender(OP, 500)
    c.open_service("svc-exp", "Edge Router", RUBRIC, 200, 100, 50, 120)

    h.set_sender(R1, 50)
    c.submit_incident("svc-exp", "I1", f"{BASE}/inc_false_alarm.md")
    h.set_sender(R2, 50)
    c.submit_incident("svc-exp", "I2", f"{BASE}/inc_sev1_outage.md")

    # Adjudicate only I1 (slashed); leave I2 pending
    h.set_sender(OP, 0)
    assert c.adjudicate_incident("svc-exp", "I1")["status"] == "FALSE_ALARM"

    # Cannot close early while I2 is pending
    with pytest.raises(FakeUserError, match="PENDING"):
        c.close_service("svc-exp")

    # Non-operator cannot close before expiry_unlock_ts
    h.set_sender(R2, 0)
    with pytest.raises(FakeUserError, match="Only operator"):
        c.close_service("svc-exp")

    # Advance past duration (120) + grace (300) = 420
    h.advance(421)
    res = c.close_service("svc-exp")
    assert res["operator_reserve_returned_wei"] == 550  # 500 reserve + 50 slashed from I1
    assert res["refunded_pending_bonds_wei"] == 50  # I2 refunded honestly
    assert c.get_incident("svc-exp", "I2")["status"] == "EXPIRED_REFUNDED"
    assert c.get_withdrawable_balance(R2) == 50
    assert c.get_withdrawable_balance(OP) == 550


def test_triage_url_validation_and_ungrounded_quote_downgrade():
    mod, h, c = _setup()
    h.set_sender(OP, 500)
    c.open_service("svc-u", "Auth API", RUBRIC, 200, 100, 50, 300)

    # Branch ref must be rejected
    h.set_sender(R1, 50)
    with pytest.raises(FakeUserError, match="40-hex"):
        c.submit_incident("svc-u", "BAD", "https://raw.githubusercontent.com/khezzed/Triage/main/fixtures/postmortems/inc_sev1_outage.md")

    # Submit valid URL, but LLM hallucinates a quote not in document -> downgraded to UNCLEAR
    c.submit_incident("svc-u", "HAL", f"{BASE}/inc_sev1_outage.md")
    h.llm_handler = lambda _p: json.dumps({
        "verdict": "SEV1",
        "quote": "this hallucinated sentence does not exist in the file",
        "reason": "Fabricated quote.",
    })
    h.set_sender(OP, 0)
    out = c.adjudicate_incident("svc-u", "HAL")
    assert out["status"] == "UNCLEAR"
    assert out["verbatim_quote"] == ""
    assert out["bounty_paid_wei"] == 0
