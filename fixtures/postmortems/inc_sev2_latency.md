# Incident Postmortem: INC-2026-0419 — Elevated Read-Replica Latency (SEV2)

## Executive Summary
- **Service**: `core-rpc-gateway`
- **Incident Window**: 2026-04-19 14:05:00 UTC – 14:29:00 UTC (24 minutes)
- **Customer Impact**: Partial degradation on read-only `eth_call` queries in `eu-west-1` with p99 latency rising from 42 ms to 1,850 ms (11% of EU read requests timed out). Write transactions and US/APAC regions remained 100% healthy with zero data loss.

## Root Cause Analysis
An unindexed analytical query from the nightly metrics exporter saturated connection pool slots on `eu-west-1` read replicas during peak traffic.

## Concrete Remediation & Verification
1. Terminated the runaway exporter query at 14:21 UTC and isolated analytics onto a dedicated replica group.
2. Added composite index `idx_receipts_block_ts` in migration `20260419_add_receipt_idx.sql` and capped exporter pool to 4 connections.
3. Verified `eu-west-1` p99 latency returned to 39 ms by 14:29:00 UTC.
