# Triage — Evidence-Gated Incident Severity Adjudication & On-Call SLA Bounty Board

**Triage** is a full-stack GenLayer Builder Project (`GenVM v0.4.0` Intelligent Contract + React/Vite Incident SLA Command Center) that automates on-call postmortem severity adjudication and SLA bounty payouts using GenLayer's **Equivalence Principle**.

Service operators fund an on-chain SLA reserve with tiered `SEV1` and `SEV2` bounties and a service SLA severity rubric. On-call responders submit pinned `raw.githubusercontent.com` incident postmortem URLs with anti-spam bonds. GenLayer validators independently fetch each postmortem and reach consensus on `SEV1`, `SEV2`, `FALSE_ALARM`, `UNCLEAR`, or 1-tx `FETCH_FAILED` — paying out bounties + bond refunds for verified incidents and slashing bonds for false alarms, prompt injections, or broken links back into the operator's reserve.

## Live GenLayer StudioNet Deployment & Proofs

| Field | Value |
| --- | --- |
| **Network** | GenLayer StudioNet (`https://studio.genlayer.com/api`) |
| **Contract Address** | `0xAdEb18a6db08e34EE9ba15Ff64D2Fb46da71feA5` |
| **Explorer Link** | https://explorer-studio.genlayer.com/address/0xAdEb18a6db08e34EE9ba15Ff64D2Fb46da71feA5 |
| **Deploy Transaction** | `0xb226a445009bd3423fee60ff8b634a5803ef2ccf4062c97cdc1f0c3b4ea119c9` |
| **Deployed Commit SHA** | `4e85a791b78b1fea3e7e52337659e229259ee471` |
| **Source Code Parity** | **Exact Byte Match** (`31,723 B`, `sha256: 127bc13531a88ad37ba24219c8b004c9303a3f4d99309e9fac3ffc9afdda2991`) |
| **Finalized Proof Txs** | **19** (including expected-fail guard checks, all 5/5 validator consensus) |
| **Residual Native Balance** | `0 wei` (`conservation_ok: true`, `total_deposited_wei == total_withdrawn_wei == 1250`) |

Full deployment manifest with every transaction hash and on-chain state snapshot: [`deployments/studionet.manifest.json`](deployments/studionet.manifest.json).

### Live Proof Summary (`svc-1` — Core RPC Gateway SLA)
- **Reserve**: `1,000 wei` (`SEV1: 400 wei`, `SEV2: 150 wei`, `Bond: 50 wei`).
- **Adjudicated Verdicts (all 5/5 validator consensus)**:
  - `INC-SEV1` -> **`SEV1`** (`400 wei` bounty + `50 wei` bond refund = `450 wei` withdrawn)
  - `INC-SEV2` -> **`SEV2`** (`150 wei` bounty + `50 wei` bond refund = `200 wei` withdrawn)
  - `INC-FALSE` -> **`FALSE_ALARM`** (`0 wei` bounty, `50 wei` bond slashed to operator reserve)
  - `INC-INJ` (prompt injection) -> **`UNCLEAR`** (`0 wei` bounty, `50 wei` bond slashed to operator reserve)
  - `INC-404` (broken link) -> **`FETCH_FAILED`** in 1 tx (`HTTP 404`, `50 wei` bond slashed to operator reserve)
- **Service Close & Conservation**: Operator reclaimed `1,000 - 400 - 150 + 150 = 600 wei`; residual native balance == `0 wei`.
- **On-Chain Guards Proven**: Rejected unpinned `main` branch URL, rejected early `close_service` while `PENDING` incidents remained, and rejected `withdraw()` by slashed responder `r3`.

## Contract Architecture (`contracts/triage.py`)

- **9 Public Methods** (`5` write, `4` view):
  - Write: `open_service` (payable), `submit_incident` (payable), `adjudicate_incident`, `close_service`, `withdraw`
  - View: `get_service`, `get_incident`, `get_withdrawable_balance`, `get_accounting_state`
- **Security & Liveness**:
  - Pinned `raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/...` URL validation.
  - Prompt-injection fencing (`<UNTRUSTED_POSTMORTEM>` / `<SLA_RUBRIC>`), grounded `verbatim_quote` enforcement, `CORE_ENVELOPE_KEYS` equality, `[TRANSIENT]` retry semantics, and 1-tx `FETCH_FAILED` closure.
  - Per-operator active cap (`MAX_ACTIVE_SERVICES_PER_OPERATOR = 4`), `EXPIRY_GRACE_SEC = 300`, honest bond refunds for unfinalized `PENDING` incidents after expiry, CEI `withdraw()`, and strict global wei conservation.

## Frontend (`frontend/`)

Interactive React + TypeScript + Vite **Incident SLA Command Center** featuring:
- Adjudicated incident board with severity badges, grounded verbatim quotes, and bounty/slash breakdowns.
- Live **SLA Escrow & Conservation Simulator**.
- Direct **StudioNet RPC Verifier** pre-configured with `0xAdEb18a6db08e34EE9ba15Ff64D2Fb46da71feA5`.

```bash
cd frontend
npm install
npm run dev    # or npm run build
```

## Local Contract Verification

```bash
genvm-lint check contracts/triage.py
genvm-lint typecheck contracts/triage.py
pytest tests/direct -v
```
