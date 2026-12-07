# Incident Postmortem: INC-2026-0422 — Synthetic Canary Probe Alert (FALSE_ALARM)

## Executive Summary
- **Service**: `core-rpc-gateway`
- **Alert Triggered**: 2026-04-22 09:12:00 UTC (`PagerDuty #99104`)
- **Customer Impact**: None. Zero real customer requests failed, zero latency increase, and zero production fault occurred.

## Investigation Findings
1. Cross-checked Prometheus edge metrics, load balancer 5xx logs, and multi-region synthetic monitors: production availability remained 100.00% throughout the alert window.
2. The alert fired solely because an expired TLS client certificate on the staging canary runner (`canary-eu-03`) caused the synthetic probe itself to fail handshake before reaching production.
3. This alert is confirmed as benign synthetic probe noise with no actual production fault.
