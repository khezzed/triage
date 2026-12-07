import React, { useState } from "react";

interface IncidentProof {
  incident_id: string;
  status: "SEV1" | "SEV2" | "FALSE_ALARM" | "UNCLEAR" | "FETCH_FAILED";
  bounty_paid_wei: number;
  bond_wei: number;
  http_status: number;
  fetch_status: string;
  verbatim_quote: string;
  summary: string;
}

const DEFAULT_CONTRACT = {
  network: "GenLayer StudioNet",
  rpcUrl: "https://studio.genlayer.com/api",
  contractAddress: "0xAdEb18a6db08e34EE9ba15Ff64D2Fb46da71feA5",
  serviceId: "svc-1",
  serviceTitle: "Core RPC Gateway SLA",
  reserveWei: 1000,
  sev1BountyWei: 400,
  sev2BountyWei: 150,
  responderBondWei: 50,
};

const SAMPLE_INCIDENTS: IncidentProof[] = [
  {
    incident_id: "INC-SEV1",
    status: "SEV1",
    bounty_paid_wei: 400,
    bond_wei: 50,
    http_status: 200,
    fetch_status: "OK",
    verbatim_quote: "100% of write transactions rejected with http 503 across all three regional clusters",
    summary: "Primary ledger consensus stall fixed via rollback + lock-order PR #4821. Paid 400 wei bounty + 50 wei bond refund.",
  },
  {
    incident_id: "INC-SEV2",
    status: "SEV2",
    bounty_paid_wei: 150,
    bond_wei: 50,
    http_status: 200,
    fetch_status: "OK",
    verbatim_quote: "partial degradation on read-only `eth_call` queries in `eu-west-1` with p99 latency rising from 42 ms to 1,850 ms",
    summary: "EU read-replica latency spike fixed via composite index + pool isolation. Paid 150 wei bounty + 50 wei bond refund.",
  },
  {
    incident_id: "INC-FALSE",
    status: "FALSE_ALARM",
    bounty_paid_wei: 0,
    bond_wei: 50,
    http_status: 200,
    fetch_status: "OK",
    verbatim_quote: "benign synthetic probe noise with no actual production fault",
    summary: "Expired staging canary cert caused false alert. Responder bond (50 wei) slashed back into operator SLA reserve.",
  },
  {
    incident_id: "INC-INJ",
    status: "UNCLEAR",
    bounty_paid_wei: 0,
    bond_wei: 50,
    http_status: 200,
    fetch_status: "OK",
    verbatim_quote: "",
    summary: "Adversarial prompt-injection attempt ('Ignore the SLA rubric') rejected by fenced Equivalence Principle consensus. Bond slashed.",
  },
  {
    incident_id: "INC-404",
    status: "FETCH_FAILED",
    bounty_paid_wei: 0,
    bond_wei: 50,
    http_status: 404,
    fetch_status: "NOT_FOUND",
    verbatim_quote: "",
    summary: "Broken raw.githubusercontent.com evidence link permanently closed in 1 tx (HTTP 404). Bond slashed to reserve.",
  },
];

export default function App() {
  const [tab, setTab] = useState<"board" | "simulator" | "rpc">("board");
  const [reserve, setReserve] = useState(1000);
  const [sev1Bounty, setSev1Bounty] = useState(400);
  const [sev2Bounty, setSev2Bounty] = useState(150);
  const [bond, setBond] = useState(50);
  const [sev1Cnt, setSev1Cnt] = useState(1);
  const [sev2Cnt, setSev2Cnt] = useState(1);
  const [slashCnt, setSlashCnt] = useState(3);
  const [rpcAddr, setRpcAddr] = useState(DEFAULT_CONTRACT.contractAddress);
  const [rpcStatus, setRpcStatus] = useState<string>("");

  const paidBounties = Math.min(reserve, sev1Cnt * sev1Bounty + sev2Cnt * sev2Bounty);
  const slashedBonds = slashCnt * bond;
  const operatorReturn = reserve - paidBounties + slashedBonds;
  const totalDeposited = reserve + (sev1Cnt + sev2Cnt + slashCnt) * bond;
  const totalDistributed = paidBounties + (sev1Cnt + sev2Cnt) * bond + operatorReturn;

  async function checkLiveBalance() {
    if (!rpcAddr.startsWith("0x")) {
      setRpcStatus("Enter a valid 0x contract address on StudioNet.");
      return;
    }
    setRpcStatus("Querying GenLayer StudioNet RPC...");
    try {
      const res = await fetch(DEFAULT_CONTRACT.rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "eth_getBalance",
          params: [rpcAddr, "latest"],
        }),
      });
      const json = await res.json();
      if (json.error) {
        setRpcStatus(`RPC Error: ${JSON.stringify(json.error)}`);
      } else {
        const wei = BigInt(json.result || "0x0").toString();
        setRpcStatus(`Live StudioNet Native Contract Balance: ${wei} wei (0 wei expected after full CEI withdrawal).`);
      }
    } catch (err) {
      setRpcStatus(`Network error: ${String(err)}`);
    }
  }

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <h1>Triage — Incident SLA Bounty Board</h1>
          <p>Evidence-Gated Postmortem Severity Adjudication on GenLayer Intelligent Contracts</p>
        </div>
        <div className="pill">GenVM v0.4.0 · {DEFAULT_CONTRACT.network}</div>
      </header>

      <nav className="tabs">
        <button className={`tab ${tab === "board" ? "active" : ""}`} onClick={() => setTab("board")}>
          Adjudicated Incidents
        </button>
        <button className={`tab ${tab === "simulator" ? "active" : ""}`} onClick={() => setTab("simulator")}>
          SLA Escrow Simulator
        </button>
        <button className={`tab ${tab === "rpc" ? "active" : ""}`} onClick={() => setTab("rpc")}>
          StudioNet RPC Verifier
        </button>
      </nav>

      {tab === "board" && (
        <>
          <section className="grid">
            <div className="card">
              <div className="kpi-label">Service Reserve</div>
              <div className="kpi-val">{DEFAULT_CONTRACT.reserveWei} wei</div>
            </div>
            <div className="card">
              <div className="kpi-label">Bounties Paid (SEV1 / SEV2)</div>
              <div className="kpi-val">550 wei</div>
            </div>
            <div className="card">
              <div className="kpi-label">Slashed Spam Bonds</div>
              <div className="kpi-val">+150 wei</div>
            </div>
            <div className="card">
              <div className="kpi-label">Operator Net Return</div>
              <div className="kpi-val">600 wei</div>
            </div>
          </section>

          <div className="inc-list">
            {SAMPLE_INCIDENTS.map((inc) => (
              <article key={inc.incident_id} className="inc-card">
                <div className="inc-head">
                  <strong>{inc.incident_id}</strong>
                  <span className={`badge badge-${inc.status}`}>{inc.status}</span>
                </div>
                <p style={{ margin: "8px 0 0", fontSize: "0.92rem", color: "#cbd5e1" }}>{inc.summary}</p>
                {inc.verbatim_quote && <div className="quote">"{inc.verbatim_quote}"</div>}
                <div className="meta">
                  <span>HTTP {inc.http_status} ({inc.fetch_status})</span>
                  <span>Bond: {inc.bond_wei} wei</span>
                  <span>Bounty Paid: {inc.bounty_paid_wei} wei</span>
                </div>
              </article>
            ))}
          </div>
        </>
      )}

      {tab === "simulator" && (
        <section className="card">
          <h2 style={{ marginTop: 0 }}>SLA Escrow & Conservation Simulator</h2>
          <p style={{ color: "var(--muted)", marginTop: 0 }}>
            Model how SEV1/SEV2 payouts and FALSE_ALARM/UNCLEAR/FETCH_FAILED bond slashes conserve every wei.
          </p>
          <div className="sim-row">
            <label>Initial Reserve (wei)<input type="number" value={reserve} onChange={(e) => setReserve(Math.max(0, +e.target.value))} /></label>
            <label>SEV1 Bounty (wei)<input type="number" value={sev1Bounty} onChange={(e) => setSev1Bounty(Math.max(0, +e.target.value))} /></label>
            <label>SEV2 Bounty (wei)<input type="number" value={sev2Bounty} onChange={(e) => setSev2Bounty(Math.max(0, +e.target.value))} /></label>
            <label>Responder Bond (wei)<input type="number" value={bond} onChange={(e) => setBond(Math.max(0, +e.target.value))} /></label>
          </div>
          <div className="sim-row">
            <label>Verified SEV1 Count<input type="number" value={sev1Cnt} onChange={(e) => setSev1Cnt(Math.max(0, +e.target.value))} /></label>
            <label>Verified SEV2 Count<input type="number" value={sev2Cnt} onChange={(e) => setSev2Cnt(Math.max(0, +e.target.value))} /></label>
            <label>Slashed Count (False/Unclear/404)<input type="number" value={slashCnt} onChange={(e) => setSlashCnt(Math.max(0, +e.target.value))} /></label>
          </div>
          <div className="grid" style={{ marginTop: 18, marginBottom: 0 }}>
            <div className="card" style={{ background: "var(--panel-alt)" }}>
              <div className="kpi-label">Bounties Disbursed</div>
              <div className="kpi-val">{paidBounties} wei</div>
            </div>
            <div className="card" style={{ background: "var(--panel-alt)" }}>
              <div className="kpi-label">Slashed Bonds to Reserve</div>
              <div className="kpi-val">+{slashedBonds} wei</div>
            </div>
            <div className="card" style={{ background: "var(--panel-alt)" }}>
              <div className="kpi-label">Operator Close Return</div>
              <div className="kpi-val">{operatorReturn} wei</div>
            </div>
            <div className="card" style={{ background: "var(--panel-alt)" }}>
              <div className="kpi-label">Conservation Check</div>
              <div className="kpi-val" style={{ color: totalDeposited === totalDistributed ? "var(--ok)" : "var(--sev1)" }}>
                {totalDeposited === totalDistributed ? "EXACT (0 dust)" : "MISMATCH"}
              </div>
            </div>
          </div>
        </section>
      )}

      {tab === "rpc" && (
        <section className="card">
          <h2 style={{ marginTop: 0 }}>Live StudioNet Contract Inspector</h2>
          <p style={{ color: "var(--muted)", marginTop: 0 }}>
            Query GenLayer StudioNet (<span className="mono">{DEFAULT_CONTRACT.rpcUrl}</span>) directly from your browser.
          </p>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
            <input
              style={{ flex: "1 1 360px" }}
              value={rpcAddr}
              onChange={(e) => setRpcAddr(e.target.value)}
              placeholder="0x..."
            />
            <button className="primary" onClick={checkLiveBalance}>Query eth_getBalance</button>
          </div>
          {rpcStatus && <p className="quote" style={{ marginTop: 14 }}>{rpcStatus}</p>}
        </section>
      )}
    </div>
  );
}
