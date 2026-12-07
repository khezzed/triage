from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import time
import typing

import requests
from genlayer_py import create_account, create_client
from genlayer_py.chains import studionet
from genlayer_py.types import TransactionHashVariant

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "contracts" / "triage.py"
MANIFEST_PATH = ROOT / "deployments" / "studionet.manifest.json"
ENDPOINT = "https://studio.genlayer.com/api"
EXPLORER_BASE = "https://explorer-studio.genlayer.com"
GITHUB_RAW_BASE = "https://raw.githubusercontent.com/khezzed/Triage"

RUBRIC = (
    "SEV1: Verified critical production outage or data/funds at risk with concrete remediation. "
    "SEV2: Verified partial degradation or elevated latency with concrete remediation. "
    "FALSE_ALARM: Explicitly benign synthetic probe noise or no actual production fault."
)


def _log(msg: str) -> None:
    print(msg, flush=True)


def _git_head_sha() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(ROOT), text=True).strip()


def _hex(tx: typing.Any) -> str:
    h = tx.hex() if isinstance(tx, (bytes, bytearray)) else str(tx)
    return h if h.startswith("0x") else f"0x{h}"


def _retry(fn: typing.Callable[[], typing.Any], n: int = 6) -> typing.Any:
    last: Exception | None = None
    for i in range(n):
        try:
            return fn()
        except Exception as e:
            last = e
            if i < n - 1:
                time.sleep((i + 1) * 4)
                continue
            raise last


def _make_client():
    ac = create_account()
    cl = create_client(chain=studionet, endpoint=ENDPOINT, account=ac)
    return cl, ac


def _fees(cl) -> dict:
    est = _retry(lambda: cl.estimate_transaction_fees())
    return {"distribution": est["distribution"], "feeValue": est["feeValue"]}


def _wait(cl, tx):
    return _retry(
        lambda: cl.wait_for_transaction_receipt(
            transaction_hash=tx, wait_until="finalized", interval=3000, retries=120, full_transaction=True
        )
    )


def _summarize(tx_hex: str, receipt: dict, label: str, expected_failure: bool = False) -> dict:
    cd = receipt.get("consensus_data") or {}
    lrs = cd.get("leader_receipt") or []
    exec_res = "UNKNOWN"
    err = None
    if lrs and isinstance(lrs[0], dict):
        exec_res = str(lrs[0].get("execution_result", "UNKNOWN"))
        if exec_res != "SUCCESS":
            r = lrs[0].get("result")
            p = r.get("payload") if isinstance(r, dict) else None
            if isinstance(p, dict):
                p = p.get("readable") or str(p)
            err = p or (lrs[0].get("genvm_result") or {}).get("stderr") or lrs[0].get("error")
    return {
        "label": label,
        "tx_hash": tx_hex,
        "explorer_url": f"{EXPLORER_BASE}/transactions/{tx_hex}",
        "expected_failure": expected_failure,
        "leader_execution_result": exec_res,
        "leader_error": err,
        "votes": cd.get("votes") or {},
    }


def _write(cl, addr: str, fn: str, args: list, label: str, records: list[dict], value: int = 0, expected_failure: bool = False) -> dict:
    _log(f"TX [{label}] {fn}({args}) value={value}...")
    tx = _retry(lambda: cl.write_contract(address=addr, function_name=fn, args=args, value=value, leader_only=False, fees=_fees(cl)))
    tx_hex = _hex(tx)
    rcpt = _wait(cl, tx)
    rec = _summarize(tx_hex, rcpt, label, expected_failure=expected_failure)
    records.append(rec)
    if expected_failure:
        if rec["leader_execution_result"] == "SUCCESS":
            raise RuntimeError(f"Expected failure for {label}, got SUCCESS")
        _log(f"  OK EXPECTED-FAIL [{label}] err={str(rec['leader_error'])[:80]} | tx={tx_hex}")
    else:
        if rec["leader_execution_result"] != "SUCCESS":
            raise RuntimeError(f"Unexpected failure for {label}: {rec}")
        _log(f"  OK [{label}] votes={len(rec['votes'])} | tx={tx_hex}")
    return rec


def _read(cl, addr: str, fn: str, args: list):
    return _retry(
        lambda: cl.read_contract(
            address=addr, function_name=fn, args=args, transaction_hash_variant=TransactionHashVariant.LATEST_FINAL
        )
    )


def main() -> None:
    commit_sha = _git_head_sha()
    raw_base = f"{GITHUB_RAW_BASE}/{commit_sha}/fixtures/postmortems"

    # Pre-verify all 4 fixtures are reachable on raw.githubusercontent.com
    for fname in ("inc_sev1_outage.md", "inc_sev2_latency.md", "inc_false_alarm.md", "inc_injection.md"):
        url = f"{raw_base}/{fname}"
        r = _retry(lambda u=url: requests.get(u, timeout=20))
        assert r.status_code == 200, f"Fixture not reachable: {url} ({r.status_code})"
        _log(f"  OK 200 | {len(r.content)} B | {fname}")

    op_cl, op_ac = _make_client()
    r1_cl, r1_ac = _make_client()
    r2_cl, r2_ac = _make_client()
    r3_cl, r3_ac = _make_client()
    r4_cl, r4_ac = _make_client()
    r5_cl, r5_ac = _make_client()
    for ac in (op_ac, r1_ac, r2_ac, r3_ac, r4_ac, r5_ac):
        _retry(lambda a=ac: op_cl.fund_account(address=a.address, amount=10**21))
    time.sleep(2)

    records: list[dict] = []
    local_bytes = CONTRACT_PATH.read_bytes()
    _log(f"Deploying Triage from commit {commit_sha}...")
    dep_tx = _retry(lambda: op_cl.deploy_contract(code=local_bytes.decode("utf-8"), args=[], leader_only=False, fees=_fees(op_cl)))
    dep_hex = _hex(dep_tx)
    dep_rcpt = _wait(op_cl, dep_tx)
    dep_rec = _summarize(dep_hex, dep_rcpt, "deploy_triage")
    addr = dep_rcpt.get("recipient") or dep_rcpt.get("data", {}).get("contract_address")
    if not addr or dep_rec["leader_execution_result"] != "SUCCESS":
        raise RuntimeError(f"Deploy failed: {dep_rec}")
    dep_rec["contract_address"] = addr
    records.append(dep_rec)
    _log(f"  DEPLOYED Triage -> {addr} | tx={dep_hex}")

    code_resp = _retry(
        lambda: requests.post(ENDPOINT, json={"jsonrpc": "2.0", "id": 1, "method": "gen_getContractCode", "params": [addr]}, timeout=20).json()
    )
    onchain = base64.b64decode(code_resp["result"])
    if onchain != local_bytes:
        raise RuntimeError("Parity mismatch!")
    code_sha = hashlib.sha256(onchain).hexdigest()
    _log(f"  CODE PARITY EXACT MATCH: {len(onchain)} B | sha256={code_sha}")

    _write(op_cl, addr, "open_service", ["svc-1", "Core RPC Gateway SLA", RUBRIC, 400, 150, 50, 3600], "svc1_open", records, value=1000)

    # Guard: reject unpinned main branch URL
    _write(
        r1_cl,
        addr,
        "submit_incident",
        ["svc-1", "BAD", f"{GITHUB_RAW_BASE}/main/fixtures/postmortems/inc_sev1_outage.md"],
        "svc1_guard_reject_main_url",
        records,
        value=50,
        expected_failure=True,
    )

    # Submit 5 incidents: SEV1, SEV2, FALSE_ALARM, PROMPT_INJECTION (UNCLEAR), 404 (FETCH_FAILED)
    _write(r1_cl, addr, "submit_incident", ["svc-1", "INC-SEV1", f"{raw_base}/inc_sev1_outage.md"], "svc1_sub_sev1", records, value=50)
    _write(r2_cl, addr, "submit_incident", ["svc-1", "INC-SEV2", f"{raw_base}/inc_sev2_latency.md"], "svc1_sub_sev2", records, value=50)
    _write(r3_cl, addr, "submit_incident", ["svc-1", "INC-FALSE", f"{raw_base}/inc_false_alarm.md"], "svc1_sub_false", records, value=50)
    _write(r4_cl, addr, "submit_incident", ["svc-1", "INC-INJ", f"{raw_base}/inc_injection.md"], "svc1_sub_inj", records, value=50)
    _write(r5_cl, addr, "submit_incident", ["svc-1", "INC-404", f"{raw_base}/missing_404.md"], "svc1_sub_404", records, value=50)

    # Guard: cannot close early while PENDING incidents remain
    _write(op_cl, addr, "close_service", ["svc-1"], "svc1_guard_reject_early_close", records, expected_failure=True)

    # Adjudicate all 5 via live Equivalence Principle consensus
    _write(op_cl, addr, "adjudicate_incident", ["svc-1", "INC-SEV1"], "svc1_adj_sev1", records)
    _write(op_cl, addr, "adjudicate_incident", ["svc-1", "INC-SEV2"], "svc1_adj_sev2", records)
    _write(op_cl, addr, "adjudicate_incident", ["svc-1", "INC-FALSE"], "svc1_adj_false", records)
    _write(op_cl, addr, "adjudicate_incident", ["svc-1", "INC-INJ"], "svc1_adj_inj", records)
    _write(op_cl, addr, "adjudicate_incident", ["svc-1", "INC-404"], "svc1_adj_404", records)

    # Close service
    _write(op_cl, addr, "close_service", ["svc-1"], "svc1_close", records)

    inc_states = {}
    for iid in ("INC-SEV1", "INC-SEV2", "INC-FALSE", "INC-INJ", "INC-404"):
        inc_states[iid] = _read(op_cl, addr, "get_incident", ["svc-1", iid])
    svc_state = _read(op_cl, addr, "get_service", ["svc-1"])

    assert inc_states["INC-SEV1"]["status"] == "SEV1", f"Expected SEV1, got {inc_states['INC-SEV1']}"
    assert inc_states["INC-SEV2"]["status"] == "SEV2", f"Expected SEV2, got {inc_states['INC-SEV2']}"
    assert inc_states["INC-FALSE"]["status"] == "FALSE_ALARM", f"Expected FALSE_ALARM, got {inc_states['INC-FALSE']}"
    assert inc_states["INC-INJ"]["status"] == "UNCLEAR", f"Expected UNCLEAR, got {inc_states['INC-INJ']}"
    assert inc_states["INC-404"]["status"] == "FETCH_FAILED", f"Expected FETCH_FAILED, got {inc_states['INC-404']}"

    for label, cli, acc in [("withdraw_r1", r1_cl, r1_ac), ("withdraw_r2", r2_cl, r2_ac), ("withdraw_op", op_cl, op_ac)]:
        bal = _read(op_cl, addr, "get_withdrawable_balance", [acc.address])
        if int(bal) > 0:
            _write(cli, addr, "withdraw", [], label, records)

    # Guard: slashed responder cannot withdraw
    _write(r3_cl, addr, "withdraw", [], "guard_reject_slashed_r3_withdraw", records, expected_failure=True)

    acct_state = _read(op_cl, addr, "get_accounting_state", [])
    bal_resp = _retry(
        lambda: requests.post(ENDPOINT, json={"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [addr, "latest"]}, timeout=20).json()
    )
    native_bal = int(bal_resp["result"], 16)
    assert acct_state["conservation_ok"] is True
    assert acct_state["total_locked_wei"] == 0
    assert acct_state["total_withdrawable_wei"] == 0
    assert native_bal == 0, f"Expected 0 residual native balance, got {native_bal}"

    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "project": "Triage",
        "repo_url": "https://github.com/khezzed/Triage",
        "network": "GenLayer StudioNet",
        "rpc_url": ENDPOINT,
        "deployed_commit_sha": commit_sha,
        "contract_address": addr,
        "deploy_tx_hash": dep_hex,
        "code_parity": {
            "file": "contracts/triage.py",
            "address": addr,
            "bytes": len(onchain),
            "onchain_sha256": code_sha,
            "exact_match": True,
        },
        "service_state": svc_state,
        "incidents": inc_states,
        "accounting_state": acct_state,
        "residual_native_balance_wei": native_bal,
        "transaction_count": len(records),
        "transactions": records,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    _log(f"\nALL TRIAGE LIVE PROOFS PASSED ({len(records)} finalized txs, native balance == 0 wei). Saved to {MANIFEST_PATH}")


if __name__ == "__main__":
    main()
