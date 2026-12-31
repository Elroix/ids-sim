# IDS simulation report

**Result: PASS** (3 passed, 0 failed, 0 could not run)

Fixture mode: recorded logs were checked. No sensor was run.

## Summary

| Scenario | Result | TP | FN | FP | Allowlisted FP | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| benign-traffic | PASS | 0 | 0 | 0 | 2 | n/a | n/a |
| dns-tunnel | PASS | 2 | 0 | 0 | 2 | 100% | 100% |
| ssh-password-guessing | PASS | 2 | 0 | 0 | 1 | 100% | 100% |
| **Total** | **PASS** | 4 | 0 | 0 | 5 | 100% | 100% |

Scores count rules, not events. TP: expectations met. FN: expected but missing. FP: unexpected rules, or expectations over their maximum. Allowlisted FP: documented noise, which precision leaves out. With it included, precision is 44%.

## benign-traffic: PASS

Ordinary browsing, DNS and one SSH session. No detection may fire on it.

- Engines: Suricata, Zeek
- Simulation capture: benign.pcap

### Expected alerts

| ID | Condition | Allowed | Found | In baseline | Status |
| --- | --- | --- | --- | --- | --- |
| no-long-txt-query-alert | The baseline has a normal TXT lookup, which must not trigger the rule.<br>suricata/alert: alert.signature_id = 1000101 | 0 | 0 | - | met |

### Alerts

| Engine | Rule | Baseline | Simulation | Change | Verdict |
| --- | --- | --- | --- | --- | --- |
| suricata | 2210045 SURICATA STREAM Packet with invalid ack | - | 2 | - | allowlisted |
| zeek | dns_unmatched_reply | - | 1 | - | allowlisted |

### Allowlisted noise

| ID | Condition | Found | Cap | Status | Justification |
| --- | --- | --- | --- | --- | --- |
| stream-invalid-ack | suricata/alert: alert.signature_id = 2210045 | 2 | 5 | suppressed | Stream engine event caused by packets the capture point dropped. |
| dns-unmatched-reply | zeek/weird: name = dns_unmatched_reply | 1 | 3 | suppressed | The capture starts mid-exchange, so some replies have no query. |

### Blind spots

- A small capture cannot show how noisy a rule is on a production network.

## dns-tunnel: PASS

One workstation sends a burst of TXT queries with very long names to a single domain, on top of the benign baseline traffic.

- Engines: Suricata, Zeek
- Simulation capture: dns-tunnel.pcap
- Baseline capture: benign.pcap

### Expected alerts

| ID | Condition | Allowed | Found | In baseline | Status |
| --- | --- | --- | --- | --- | --- |
| long-txt-query-alert | The local rule fires, but its threshold keeps it from firing per query.<br>suricata/alert: alert.signature_id = 1000101 | 3 to 10 | 6 | 0 | met |
| long-txt-queries | Zeek logs the queries themselves, whatever Suricata does.<br>zeek/dns: qtype_name = TXT and query endswith .tunnel.example.test and query min_length 60 | 10 or more | 12 | 0 | met |

### Alerts compared with the baseline

| Engine | Rule | Baseline | Simulation | Change | Verdict |
| --- | --- | --- | --- | --- | --- |
| suricata | 1000101 LOCAL DNS TXT query with an unusually long name | 0 | 6 | new | expected |
| suricata | 2210045 SURICATA STREAM Packet with invalid ack | 2 | 2 | unchanged | allowlisted |
| zeek | dns_unmatched_reply | 1 | 1 | unchanged | allowlisted |

### Allowlisted noise

| ID | Condition | Found | Cap | Status | Justification |
| --- | --- | --- | --- | --- | --- |
| stream-invalid-ack | suricata/alert: alert.signature_id = 2210045 | 2 | 5 | suppressed | Stream engine event caused by packets the capture point dropped. It also appears in benign traffic and says nothing about the DNS activity. |
| dns-unmatched-reply | zeek/weird: name = dns_unmatched_reply | 1 | 3 | suppressed | The capture starts mid-exchange, so some replies have no query. |

### Evidence

**long-txt-query-alert** (first 5 of 6)

| Time (UTC) | Proto | Source | Destination | Rule | Details |
| --- | --- | --- | --- | --- | --- |
| 2026-01-05T10:01:00.000000Z | udp | internal-1:51000 | internal-2:53 | 1000101 LOCAL DNS TXT query with an unusually long name | category: Potentially Bad Traffic, severity: 2, rev: 1, action: allowed |
| 2026-01-05T10:01:10.000000Z | udp | internal-1:51002 | internal-2:53 | 1000101 LOCAL DNS TXT query with an unusually long name | category: Potentially Bad Traffic, severity: 2, rev: 1, action: allowed |
| 2026-01-05T10:01:20.000000Z | udp | internal-1:51004 | internal-2:53 | 1000101 LOCAL DNS TXT query with an unusually long name | category: Potentially Bad Traffic, severity: 2, rev: 1, action: allowed |
| 2026-01-05T10:01:30.000000Z | udp | internal-1:51006 | internal-2:53 | 1000101 LOCAL DNS TXT query with an unusually long name | category: Potentially Bad Traffic, severity: 2, rev: 1, action: allowed |
| 2026-01-05T10:01:40.000000Z | udp | internal-1:51008 | internal-2:53 | 1000101 LOCAL DNS TXT query with an unusually long name | category: Potentially Bad Traffic, severity: 2, rev: 1, action: allowed |

**long-txt-queries** (first 5 of 12)

| Time (UTC) | Proto | Source | Destination | Rule | Details |
| --- | --- | --- | --- | --- | --- |
| 2026-01-05T10:01:00.000000Z | udp | internal-1:51000 | internal-2:53 | - | query: REDACTED-59-CHARS.tunnel.example.test, qtype_name: TXT, rcode_name: NOERROR |
| 2026-01-05T10:01:05.000000Z | udp | internal-1:51001 | internal-2:53 | - | query: REDACTED-59-CHARS.tunnel.example.test, qtype_name: TXT, rcode_name: NOERROR |
| 2026-01-05T10:01:10.000000Z | udp | internal-1:51002 | internal-2:53 | - | query: REDACTED-59-CHARS.tunnel.example.test, qtype_name: TXT, rcode_name: NOERROR |
| 2026-01-05T10:01:15.000000Z | udp | internal-1:51003 | internal-2:53 | - | query: REDACTED-59-CHARS.tunnel.example.test, qtype_name: TXT, rcode_name: NOERROR |
| 2026-01-05T10:01:20.000000Z | udp | internal-1:51004 | internal-2:53 | - | query: REDACTED-59-CHARS.tunnel.example.test, qtype_name: TXT, rcode_name: NOERROR |

### Blind spots

- DNS over HTTPS or TLS hides query names, so this traffic would be visible only as connections to a resolver.
- A slow tunnel that stays under the count thresholds is not covered.

## ssh-password-guessing: PASS

One external host opens 30 short SSH connections to a server in a minute. The baseline has a single, long administrator session.

- Engines: Zeek
- Simulation capture: ssh-password-guessing.pcap
- Baseline capture: benign.pcap

### Expected alerts

| ID | Condition | Allowed | Found | In baseline | Status |
| --- | --- | --- | --- | --- | --- |
| password-guessing-notice | zeek/notice: note = SSH::Password_Guessing | 1 | 1 | 0 | met |
| short-ssh-connections | The connections behind the notice, from outside the lab network.<br>zeek/conn: id.resp_p = 22 and id.orig_h cidr external-2/24 and duration lte 5 | 30 or more | 30 | 0 | met |

### Alerts compared with the baseline

| Engine | Rule | Baseline | Simulation | Change | Verdict |
| --- | --- | --- | --- | --- | --- |
| zeek | SSH::Password_Guessing | 0 | 1 | new | expected |
| zeek | dns_unmatched_reply | 1 | 1 | unchanged | allowlisted |

### Allowlisted noise

| ID | Condition | Found | Cap | Status | Justification |
| --- | --- | --- | --- | --- | --- |
| dns-unmatched-reply | zeek/weird: name = dns_unmatched_reply | 1 | 3 | suppressed | The capture starts mid-exchange, so some replies have no query. |

### Evidence

**password-guessing-notice**

| Time (UTC) | Proto | Source | Destination | Rule | Details |
| --- | --- | --- | --- | --- | --- |
| 2026-01-05T10:02:00.100000Z | - | external-1 | - | SSH::Password_Guessing | msg: external-1 appears to be guessing SSH passwords (seen in 30 connections). |

**short-ssh-connections** (first 5 of 30)

| Time (UTC) | Proto | Source | Destination | Rule | Details |
| --- | --- | --- | --- | --- | --- |
| 2026-01-05T10:01:00.000000Z | tcp | external-1:40000 | internal-3:22 | - | service: ssh, conn_state: SF, duration: 1.4, orig_bytes: 1180, resp_bytes: 1652 |
| 2026-01-05T10:01:02.000000Z | tcp | external-1:40001 | internal-3:22 | - | service: ssh, conn_state: SF, duration: 1.4, orig_bytes: 1180, resp_bytes: 1652 |
| 2026-01-05T10:01:04.000000Z | tcp | external-1:40002 | internal-3:22 | - | service: ssh, conn_state: SF, duration: 1.4, orig_bytes: 1180, resp_bytes: 1652 |
| 2026-01-05T10:01:06.000000Z | tcp | external-1:40003 | internal-3:22 | - | service: ssh, conn_state: SF, duration: 1.4, orig_bytes: 1180, resp_bytes: 1652 |
| 2026-01-05T10:01:08.000000Z | tcp | external-1:40004 | internal-3:22 | - | service: ssh, conn_state: SF, duration: 1.4, orig_bytes: 1180, resp_bytes: 1652 |

### Blind spots

- SSH encrypts authentication. Zeek infers failed logins from packet sizes, so it can miss or misjudge them.
- Guessing spread over many source addresses stays under the per-host threshold.

## Sanitization

Replaced in this report: internal addresses (3), external addresses (2). Stand-ins such as `internal-1` mean the same host throughout. Payloads and raw records are never included. Pattern matching can miss things, so read the report before you publish it.
