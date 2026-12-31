# IDS simulation report

**Result: FAIL** (0 passed, 1 failed, 0 could not run)

Fixture mode: recorded logs were checked. No sensor was run.

## Summary

| Scenario | Result | TP | FN | FP | Allowlisted FP | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| rule-regression | FAIL | 0 | 1 | 1 | 1 | 0% | 0% |
| **Total** | **FAIL** | 0 | 1 | 1 | 1 | 0% | 0% |

Scores count rules, not events. TP: expectations met. FN: expected but missing. FP: unexpected rules, or expectations over their maximum. Allowlisted FP: documented noise, which precision leaves out. With it included, precision is 0%.

## rule-regression: FAIL

The DNS tunnel again, after a bad rule update. The DNS rule no longer fires, a new rule fires on ordinary TLS, and known noise has grown past its cap.

- Engines: Suricata
- Simulation capture: dns-tunnel.pcap
- Baseline capture: benign.pcap

### Failures

- long-txt-query-alert: expected at least 3, found 0
- stream-invalid-ack: allowed noise is capped at 5, found 8
- suricata 1000300 (LOCAL TLS connection without SNI): unexpected, found 8, 0 in the baseline

### Expected alerts

| ID | Condition | Allowed | Found | In baseline | Status |
| --- | --- | --- | --- | --- | --- |
| long-txt-query-alert | suricata/alert: alert.signature_id = 1000101 | 3 to 10 | 0 | 0 | **missing** |

### Alerts compared with the baseline

| Engine | Rule | Baseline | Simulation | Change | Verdict |
| --- | --- | --- | --- | --- | --- |
| suricata | 1000300 LOCAL TLS connection without SNI | 0 | 8 | new | **unexpected** |
| suricata | 2210045 SURICATA STREAM Packet with invalid ack | 2 | 8 | increased | allowlisted |

### Allowlisted noise

| ID | Condition | Found | Cap | Status | Justification |
| --- | --- | --- | --- | --- | --- |
| stream-invalid-ack | suricata/alert: alert.signature_id = 2210045 | 8 | 5 | **exceeded** | Stream engine event caused by packets the capture point dropped. |

### Evidence

**unexpected: suricata 1000300** (first 5 of 8)

| Time (UTC) | Proto | Source | Destination | Rule | Details |
| --- | --- | --- | --- | --- | --- |
| 2026-01-05T10:01:30.000000Z | tcp | internal-1:50300 | external-1:443 | 1000300 LOCAL TLS connection without SNI | category: Not Suspicious Traffic, severity: 3, rev: 1, action: allowed |
| 2026-01-05T10:01:50.000000Z | tcp | internal-1:50301 | external-1:443 | 1000300 LOCAL TLS connection without SNI | category: Not Suspicious Traffic, severity: 3, rev: 1, action: allowed |
| 2026-01-05T10:02:10.000000Z | tcp | internal-1:50302 | external-1:443 | 1000300 LOCAL TLS connection without SNI | category: Not Suspicious Traffic, severity: 3, rev: 1, action: allowed |
| 2026-01-05T10:02:30.000000Z | tcp | internal-1:50303 | external-1:443 | 1000300 LOCAL TLS connection without SNI | category: Not Suspicious Traffic, severity: 3, rev: 1, action: allowed |
| 2026-01-05T10:02:50.000000Z | tcp | internal-1:50304 | external-1:443 | 1000300 LOCAL TLS connection without SNI | category: Not Suspicious Traffic, severity: 3, rev: 1, action: allowed |

### Tuning recommendations

- long-txt-query-alert: check that the rule is enabled and loaded, that its networks and ports fit this capture, and that the capture holds complete flows.
- suricata 1000300: triage it. If it is a correct detection, add it to expected_alerts. If it is benign, tune the rule or add it to allowed_noise with a justification.
- stream-invalid-ack: find out why this noise grew before raising its cap.
- Allowlisted events outnumber expected detections (8 to 0). Consider suppressing or rate-limiting them in the sensor, because analysts still see what is only allowlisted here.

### Blind spots

- TLS 1.3 with Encrypted Client Hello hides the server name from every rule.

## Sanitization

Replaced in this report: internal addresses (1), external addresses (1). Stand-ins such as `internal-1` mean the same host throughout. Payloads and raw records are never included. Pattern matching can miss things, so read the report before you publish it.
