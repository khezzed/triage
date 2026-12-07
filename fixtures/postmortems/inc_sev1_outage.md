# Incident Postmortem: INC-2026-0412 — Primary Ledger Consensus Stall (SEV1)

## Executive Summary
- **Service**: `core-rpc-gateway`
- **Incident Window**: 2026-04-12 03:14:00 UTC – 03:41:20 UTC (27 minutes 20 seconds)
- **Customer Impact**: 100% of write transactions rejected with HTTP 503 across all three regional clusters; $14.2M in pending settlement batches halted until failover completed.

## Root Cause Analysis
A lock-ordering regression in `mempool/commit_queue.rs` (introduced in release `v4.18.2`) caused a deadlock between the snapshot persistence worker and the RPC admission loop whenever block gas utilization exceeded 92%.

## Concrete Remediation & Verification
1. Rolled back `core-rpc-gateway` to `v4.18.1` at 03:38 UTC and drained the stalled commit queue.
2. Merged patch PR `#4821` enforcing strict lock hierarchy (`state_rwlock` before `queue_mutex`) with automated deadlock stress test `tests/mempool_lock_order.rs`.
3. Confirmed 100% transaction success rate and zero data loss across all 3 regions by 03:41:20 UTC.
