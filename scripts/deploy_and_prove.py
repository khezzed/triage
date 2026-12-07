from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
import typing

import requests
from genlayer_py import create_account, create_client
from genlayer_py.chains import studionet
from genlayer_py.types import TransactionStatus

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "contracts" / "triage.py"
MANIFEST_PATH = ROOT / "deployments" / "studionet.manifest.json"
RPC_URL = "https://studio.genlayer.com/api"
GITHUB_RAW_BASE = "https://raw.githubusercontent.com/khezzed/Triage"

RUBRIC = (
    "SEV1: Verified critical production outage or data/funds at risk with concrete remediation. "
    "SEV2: Verified partial degradation or elevated latency with concrete remediation. "
    "FALSE_ALARM: Explicitly benign synthetic probe noise or no actual production fault."
)


def _git_head_sha() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(ROOT), text=True).strip()


def _retry(fn: typing.Callable[[], typing.Any], attempts: int = 5, delay: float = 3.0) -> typing.Any:
    last_exc: Exception | None = None
    for idx in range(attempts):
        try:
            return fn()
        except Exception as exc:
            last_exc = exc
            if idx + 1 < attempts:
                time.sleep(delay * (idx + 1))
    assert last_exc is not None
    raise last_exc


def _rpc(method: str, params: list[typing.Any]) -> typing.Any:
    def _do() -> typing.Any:
        r = requests.post(RPC_URL, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=30)
        r.raise_for_status()
        data = r.json()
        if "error" in data and data["error"]:
            raise RuntimeError(f"RPC error: {data['error']}")
        return data["result"]

    return _retry(_do)


def _norm_code(raw: typing.Any) -> str:
    if isinstance(raw, str):
        if raw.startswith("0x"):
            return bytes.fromhex(raw[2:]).decode("utf-8")
        return raw
    raise RuntimeError(f"Unexpected contract code type: {type(raw)}")


def _extract_votes(receipt: dict[str, typing.Any]) -> int:
    cd = receipt.get("consensus_data") or {}
    votes = cd.get("votes") or {}
    if isinstance(votes, dict):
        return len(votes)
    return 0


def _write_tx(
    client: typing.Any,
    address: str,
    fn_name: str,
    args: list[typing.Any],
    label: str,
    value: int = 0,
    expect_fail: bool = False,
) -> dict[str, typing.Any]:
    print(f"TX [{label}] {fn_name}({args}) value={value}...")
    tx_hash = _retry(
        lambda: client.write_contract(
            address=address,
            function_name=fn_name,
            args=args,
            value=value,
            consensus_max_rotations=3,
        )
    )
    receipt = _retry(
        lambda: client.wait_for_transaction_receipt(
            transaction_hash=tx_hash,
            status=TransactionStatus.ACCEPTED,
            retries=120,
            interval=3000,
        )
    )
    cd = receipt.get("consensus_data") or {}
    leader = (cd.get("leader_receipt") or [{}])[0]
    exec_res = leader.get("execution_result", "")
    err_msg = ""
    if isinstance(leader.get("result"), dict):
        err_msg = str(leader["result"].get("payload", ""))

    if expect_fail:
        if exec_res == "SUCCESS":
            raise RuntimeError(f"[{label}] Expected failure but tx succeeded! tx={tx_hash}")
        print(f"  OK EXPECTED-FAIL [{label}] exec={exec_res} | tx={tx_hash}")
    else:
        if exec_res != "SUCCESS":
            raise RuntimeError(f"[{label}] Tx failed: exec={exec_res} err={err_msg} tx={tx_hash}")
        print(f"  OK [{label}] votes={_extract_votes(receipt)} | tx={tx_hash}")

    return {
        "label": label,
        "function": fn_name,
        "args": args,
        "value_wei": value,
        "tx_hash": tx_hash,
        "execution_result": exec_res,
        "votes": _extract_votes(receipt),
        "expected_fail": expect_fail,
    }


def main() -> None:
    commit_sha = _git_head_sha()
    raw_base = f"{GITHUB_RAW_BASE}/{commit_sha}/fixtures/postmortems"
    source_bytes = CONTRACT_PATH.read_bytes()
    source_sha = hashlib.sha256(source_bytes).hexdigest()
    source_text = source_bytes.decode("utf-8")

    # Create accounts (Operator + 5 Responders)
    op = create_account()
    r1, r2, r3, r4, r5 = [create_account() for _ in range(5)]

    c_op = create_client(chain=studionet, account=op)
    c_r1 = create_client(chain=studionet, account=r1)
    c_r2 = create_client(chain=studionet, account=r2)
    c_r3 = create_client(chain=studionet, account=r3)
    c_r4 = create_client(chain=studionet, account=r4)
    c_r5 = create_client(chain=studionet, account=r5)

    print(f"Deploying Triage from commit {commit_sha}...")
    deploy_tx = _retry(lambda: c_op.deploy_contract(code=source_text, args=[], consensus_max_rotations=3))
    deploy_rcpt = _retry(
        lambda: c_op.wait_for_transaction_receipt(
            transaction_hash=deploy_tx,
            status=TransactionStatus.ACCEPTED,
            retries=120,
            interval=3000,
        )
    )
    contract_addr = deploy_rcpt.get("data", {}).get("contract_address") or deploy_rcpt.get("to_address")
    if not contract_addr:
        raise RuntimeError(f"Could not extract contract address from deploy receipt: {deploy_rcpt}")
    print(f"Deployed Triage at {contract_addr} (tx={deploy_tx})")

    # Verify byte-identical source code parity
    deployed_code = _norm_code(_rpc("gen_getContractCode", [contract_addr]))
    deployed_sha = hashlib.sha256(deployed_code.encode("utf-8")).hexdigest()
    assert deployed_sha == source_sha, f"Code parity mismatch: local={source_sha} != live={deployed_sha}"
    print(f"Byte-identical parity verified: sha256={deployed_sha}")

    txs: list[dict[str, typing.Any]] = []
    txs.append(_write_tx(c_op, contract_addr, "open_service", ["svc-1", "Core RPC Gateway SLA", RUBRIC, 400, 150, 50, 3600], "svc1_open", value=1000))

    # Guard: reject unpinned main branch URL
    txs.append(
        _write_tx(
            c_r1,
            contract_addr,
            "submit_incident",
            ["svc-1", "BAD", f"{GITHUB_RAW_BASE}/main/fixtures/postmortems/inc_sev1_outage.md"],
            "svc1_guard_reject_main_url",
            value=50,
            expect_fail=True,
        )
    )

    # Submit 5 incidents: SEV1, SEV2, FALSE_ALARM, PROMPT_INJECTION (UNCLEAR), 404 (FETCH_FAILED)
    txs.append(_write_tx(c_r1, contract_addr, "submit_incident", ["svc-1", "INC-SEV1", f"{raw_base}/inc_sev1_outage.md"], "svc1_sub_sev1", value=50))
    txs.append(_write_tx(c_r2, contract_addr, "submit_incident", ["svc-1", "INC-SEV2", f"{raw_base}/inc_sev2_latency.md"], "svc1_sub_sev2", value=50))
    txs.append(_write_tx(c_r3, contract_addr, "submit_incident", ["svc-1", "INC-FALSE", f"{raw_base}/inc_false_alarm.md"], "svc1_sub_false", value=50))
    txs.append(_write_tx(c_r4, contract_addr, "submit_incident", ["svc-1", "INC-INJ", f"{raw_base}/inc_injection.md"], "svc1_sub_inj", value=50))
    txs.append(_write_tx(c_r5, contract_addr, "submit_incident", ["svc-1", "INC-404", f"{raw_base}/missing_404.md"], "svc1_sub_404", value=50))

    # Guard: cannot close early while PENDING incidents remain
    txs.append(_write_tx(c_op, contract_addr, "close_service", ["svc-1"], "svc1_guard_reject_early_close", expect_fail=True))

    # Adjudicate all 5 via live Equivalence Principle consensus
    txs.append(_write_tx(c_op, contract_addr, "adjudicate_incident", ["svc-1", "INC-SEV1"], "svc1_adj_sev1"))
    txs.append(_write_tx(c_op, contract_addr, "adjudicate_incident", ["svc-1", "INC-SEV2"], "svc1_adj_sev2"))
    txs.append(_write_tx(c_op, contract_addr, "adjudicate_incident", ["svc-1", "INC-FALSE"], "svc1_adj_false"))
    txs.append(_write_tx(c_op, contract_addr, "adjudicate_incident", ["svc-1", "INC-INJ"], "svc1_adj_inj"))
    txs.append(_write_tx(c_op, contract_addr, "adjudicate_incident", ["svc-1", "INC-404"], "svc1_adj_404"))

    # Close service and withdraw all balances
    txs.append(_write_tx(c_op, contract_addr, "close_service", ["svc-1"], "svc1_close"))

    inc_states = {}
    for iid in ("INC-SEV1", "INC-SEV2", "INC-FALSE", "INC-INJ", "INC-404"):
        inc_states[iid] = _retry(lambda i=iid: c_op.read_contract(address=contract_addr, function_name="get_incident", args=["svc-1", i]))
    svc_state = _retry(lambda: c_op.read_contract(address=contract_addr, function_name="get_service", args=["svc-1"]))

    assert inc_states["INC-SEV1"]["status"] == "SEV1", f"Expected SEV1, got {inc_states['INC-SEV1']}"
    assert inc_states["INC-SEV2"]["status"] == "SEV2", f"Expected SEV2, got {inc_states['INC-SEV2']}"
    assert inc_states["INC-FALSE"]["status"] == "FALSE_ALARM", f"Expected FALSE_ALARM, got {inc_states['INC-FALSE']}"
    assert inc_states["INC-INJ"]["status"] == "UNCLEAR", f"Expected UNCLEAR, got {inc_states['INC-INJ']}"
    assert inc_states["INC-404"]["status"] == "FETCH_FAILED", f"Expected FETCH_FAILED, got {inc_states['INC-404']}"

    for label, cli, acc in [("withdraw_r1", c_r1, r1), ("withdraw_r2", c_r2, r2), ("withdraw_op", c_op, op)]:
        bal = _retry(lambda a=acc: c_op.read_contract(address=contract_addr, function_name="get_withdrawable_balance", args=[a.address]))
        if int(bal) > 0:
            txs.append(_write_tx(cli, contract_addr, "withdraw", [], label))

    acct_state = _retry(lambda: c_op.read_contract(address=contract_addr, function_name="get_accounting_state", args=[]))
    native_bal = int(_rpc("eth_getBalance", [contract_addr, "latest"]), 16)
    assert acct_state["conservation_ok"] is True
    assert acct_state["total_locked_wei"] == 0
    assert acct_state["total_withdrawable_wei"] == 0
    assert native_bal == 0, f"Expected 0 residual native balance, got {native_bal}"

    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "project": "Triage",
        "network": "GenLayer StudioNet",
        "rpc_url": RPC_URL,
        "commit_sha": commit_sha,
        "contract_address": contract_addr,
        "deploy_tx_hash": deploy_tx,
        "source_sha256": source_sha,
        "deployed_code_sha256": deployed_sha,
        "code_parity_exact": deployed_sha == source_sha,
        "service_state": svc_state,
        "incidents": inc_states,
        "accounting_state": acct_state,
        "residual_native_balance_wei": native_bal,
        "transaction_count": len(txs) + 1,
        "transactions": txs,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"\nALL TRIAGE PROOFS PASSED! Manifest saved to {MANIFEST_PATH}")
    print(f"Contract: {contract_addr} | Txs: {len(txs) + 1} | Native residual: {native_bal} wei")


if __name__ == "__main__":
    main()
