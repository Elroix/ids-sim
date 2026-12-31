# ids-sim

A test harness for intrusion detection. It replays offline packet captures through [Suricata](https://suricata.io/) and [Zeek](https://zeek.org/), checks the alerts against scenarios written in YAML, compares them with benign traffic, and writes a sanitized report.

It answers three questions after a rule or sensor change:

1. **Do the detections still fire?** Each scenario lists the alerts it expects, with minimum and maximum counts.
2. **Did anything new start firing?** Every other alert must be on a documented allowlist, or it is compared with a benign baseline.
3. **What can this sensor not see?** Known blind spots are part of each scenario and appear in the report.

```text
$ ids-sim scenarios/failing
FAILED  rule-regression
        - long-txt-query-alert: expected at least 3, found 0
        - stream-invalid-ack: allowed noise is capped at 5, found 8
        - suricata 1000300 (LOCAL TLS connection without SNI): unexpected, found 8, 0 in the baseline
fixture mode: 0 passed, 1 failed, 0 could not run
```

Sample reports: [all passing](reports/sample.md) and [a rule regression](reports/regression.md).

## Scope

ids-sim is for defensive validation only. It reads captures you already have. It does not generate attack traffic, contain exploit payloads, scan anything or help traffic avoid detection. Sensors run with offline reads only, so no network interface is opened and no root privileges are needed.

## How it works

```mermaid
flowchart LR
    S[Scenario YAML] --> R
    P[Simulation and<br>baseline captures] --> R
    F[Recorded logs] --> R
    subgraph R[Runners]
        direction TB
        SU[Suricata<br>eve.json]
        ZE[Zeek<br>conn, dns, weird, notice]
        FX[Fixture<br>no sensor]
    end
    R -->|normalized records| A[Assertions<br>tolerances, allowlist]
    A --> D[Baseline diff]
    D --> C[Sanitizer]
    C --> M[Markdown report]
    C --> J[JSON summary]
    A --> X[Exit code]
```

| File | Purpose |
| ---- | ------- |
| `ids_sim/models.py` | Data types for scenarios, records, diffs and results. |
| `ids_sim/loader.py` | Reads and strictly validates scenario files. |
| `ids_sim/runners/` | Suricata and Zeek adapters, and the fixture runner. |
| `ids_sim/assertions.py` | Matching, tolerances, allowlist and baseline diff. No I/O. |
| `ids_sim/report.py` | Sanitizer, recommendations, Markdown and JSON. |
| `ids_sim/harness.py`, `cli.py` | Runs scenarios, sets exit codes, handles options. |
| `tools/make_test_captures.py` | Writes the synthetic captures for the live check. |

## Setup

Requires Python 3.10 or later. From a copy of this repository:

```bash
pip install .
ids-sim scenarios
```

That uses **fixture mode**, the default. It checks the recorded logs in `scenarios/fixtures`, so it needs no sensor and suits CI. The fixtures are synthetic. They test the harness and the scenarios, not a real sensor.

### Checking a real sensor

`scenarios/live` tests the live path with real sensors. It uses one demo rule and two small synthetic captures that hold only DNS lookups for reserved example names. With [Docker](https://docs.docker.com/get-started/get-docker/) running:

```bash
docker pull jasonish/suricata:8.0.9
docker pull zeek/zeek:8.0.12
ids-sim scenarios/live --mode docker --report live.md
```

It should pass, with about 6 Suricata alerts and exactly 12 Zeek DNS records. For installed sensors, use `--mode local`; the demo rule needs Suricata 8. `python tools/make_test_captures.py scenarios/pcaps` rebuilds the captures.

### Replaying your own captures

The other sample scenarios have recorded logs but no captures. Put your own at the paths named in the scenario, then pick a mode:

```bash
ids-sim my-scenario.yaml --mode docker     # sensors in containers
ids-sim my-scenario.yaml --mode local      # sensors installed on this machine
ids-sim my-scenario.yaml --mode docker --dry-run   # show the commands, run nothing
```

Docker mode uses `jasonish/suricata:8.0.9` and `zeek/zeek:8.0.12`. Change them with `--suricata-image` and `--zeek-image`. Containers get no network, and captures are mounted read-only. Pull the images first, because a download counts toward `--timeout` (300 seconds per sensor run by default).

Only analyze captures you are allowed to use. `.gitignore` excludes capture files, since they hold real addresses and payloads. The two synthetic ones are the only exceptions.

## Usage

```bash
ids-sim scenarios --report report.md --json summary.json
ids-sim scenarios --strict                 # warnings are failures too
ids-sim my-scenario.yaml --mode local --keep-logs raw-logs   # keep raw sensor logs
```

A folder argument runs the `.yaml`, `.yml` and `.json` files directly inside it, not in its subfolders. `python -m ids_sim` works without installing the command.

### Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | Every scenario passed. |
| `1` | Something could not run: bad scenario, missing file, sensor error or bad arguments. |
| `2` | An assertion failed or an unexpected alert appeared. |

If some scenarios fail and others cannot run, the code is `2`, because a failure is a definite result.

This repository's [CI workflow](.github/workflows/ci.yml) runs the tests, the sample scenarios and the live check with real sensors in containers. Reports appear on the run page, and raw sensor logs are kept for a week if the live check fails. As a gate elsewhere:

```yaml
- run: pip install .
- run: ids-sim scenarios --strict --report report.md
```

## Writing scenarios

```yaml
name: dns-tunnel
description: A burst of TXT queries with very long names.
engines: [suricata, zeek]

pcap_path: pcaps/dns-tunnel.pcap            # relative to this file
baseline_pcap_path: pcaps/benign.pcap       # optional
fixtures:                                   # used in fixture mode
  simulation: {suricata: fixtures/dns-tunnel/eve.json, zeek: fixtures/dns-tunnel/zeek}
  baseline: {suricata: fixtures/benign/eve.json, zeek: fixtures/benign/zeek}

suricata_rules: rules/local.rules           # optional, replaces the configured rules
suricata_config: suricata.yaml              # optional
zeek_scripts: [policy/protocols/ssh/detect-bruteforcing]   # optional, names or files

expected_alerts:
  - id: long-txt-query-alert
    engine: suricata
    sid: 1000101
    min_count: 3
    max_count: 10
  - id: long-txt-queries
    engine: zeek
    log: dns
    where:
      qtype_name: TXT
      query: {endswith: .tunnel.example.test, min_length: 60}
    min_count: 10

allowed_noise:
  - id: stream-invalid-ack
    engine: suricata
    sid: 2210045
    max_count: 5
    justification: Caused by packets the capture point dropped.

blind_spots:
  - DNS over HTTPS hides query names from both sensors.
```

**Choosing records.** Suricata alerts accept `sid`, `signature` and `category`. Zeek needs a `log`: `conn`, `dns`, `weird` (with `name`) or `notice` (with `note`). For any other field, use `where`:

| Condition | Meaning |
| --------- | ------- |
| `field: value` or `equals` | Exact match, case-sensitive. |
| `field: [a, b]` or `in` | Any of these values. |
| `contains`, `startswith`, `endswith` | Text match. On a list field, `contains` looks for a whole item. |
| `gte`, `lte` | Number limits. |
| `min_length` | Text or list length. |
| `cidr` | Address is in this network. |

All conditions must hold. Use the sensor's own field names, such as `id.resp_p` or `alert.severity`. A field missing from the record never matches.

**Counts.** `min_count` defaults to 1. Use `max_count: 0` alone to say that an alert must not fire.

**Strictness.** Unknown keys, duplicate keys, an allowlist entry without a justification or conditions, and expectations that can never fail are all rejected. A typo should not quietly weaken a test.

### How alerts are judged

Suricata alerts and Zeek `notice` and `weird` records are detections, and each one must be explained. Zeek `conn` and `dns` records are telemetry and count only when an expectation asks for them.

| Detection | Result |
| --------- | ------ |
| Matches an expectation | Expected. Checked first, so the allowlist cannot hide it. |
| Matches the allowlist | Suppressed. Fails above the entry's `max_count`. |
| Neither, and more frequent than in the baseline | Regression: fails. |
| Neither, but no more frequent than in the baseline | Undocumented noise: a warning. |

An expectation that the benign baseline also meets gives a warning, because it does not show that anything was detected. Without a baseline, every unexplained detection fails.

The baseline diff compares plain counts, so use captures of similar length. The most useful simulation capture is the benign traffic with the scenario's traffic added.

### Scores

Scores count rules, not events, so one noisy rule cannot dominate.

- **True positives:** expectations met by at least one record.
- **False negatives:** expectations that found too few.
- **False positives:** unexpected rules, plus expectations over their maximum.
- **Allowlisted false positives:** allowlist entries that were used. Precision leaves them out, and the report also shows precision with them included.

These describe your scenarios, not the sensor's accuracy on real traffic.

## Tuning workflow

1. **Record a baseline.** Capture normal traffic and run it with `expected_alerts: []`. Everything that fires is noise.
2. **Tune or document it.** Prefer fixing the rule. Otherwise add an `allowed_noise` entry with a reason and a tight `max_count`.
3. **Add the detection.** Write the expectation before you change the rule, and check that the scenario fails.
4. **Change the rule** until the scenario passes. Heed warnings that the baseline also meets the expectation.
5. **Turn the run into a fixture.** Use `--keep-logs`, remove real addresses and payloads from those logs by hand, and commit them for CI. Raw logs are **not** sanitized.
6. **Repeat after every rule, sensor or configuration update.** Live reports include sensor versions and capture hashes, so runs can be compared.

Fixture mode does not re-run the rules. After changing one, repeat the live run and record new fixtures.

## Sanitization

Reports are built from a short list of fields, then every string is cleaned before either format is written.

| Data | In the report |
| ---- | ------------- |
| IP addresses | Stable stand-ins: `internal-1`, `external-1`. Multicast and broadcast addresses stay. |
| Internal host names (`.local`, `.lan`, `.corp` and similar) | `internal-host-1` |
| Passwords, tokens, cookies, private keys, URL logins | `REDACTED-CREDENTIAL` |
| Email and MAC addresses, user folders, long encoded strings | Redacted |
| DNS names | Last three labels only, and long labels are hidden. |
| Payloads and raw records | Never included |

Text from captures is escaped, so a crafted value cannot add links or HTML to the report. Reports have no run time or temporary paths, so the same input always gives the same bytes.

The sanitizer uses patterns and can miss things: public host names, user names in free text and unusual secret formats, for example. Timestamps and ports are kept. Read a report before you publish it.

## Limitations

- **Live testing is narrow.** CI runs the live check in Docker with real Suricata and Zeek on pushes to `main` and on pull requests, but it covers only synthetic DNS traffic. Local mode is tested only with mocked sensors, so check your first run by hand.
- **One thread.** Suricata runs single-threaded so that results are repeatable. Large captures take longer.
- **Encryption.** TLS 1.3 and Encrypted Client Hello hide certificates and server names. Rules that need content cannot match.
- **Capture quality.** Dropped packets, one-way traffic and a badly placed SPAN port look the same as a missed detection. Checksum validation is turned off, since captures taken on the sending host often have unfilled checksums.
- **Replay is not production.** Offline replay does not show packet loss under load, inline blocking or hardware offload effects.
- **Supported data.** From Suricata, only alerts. From Zeek, only `conn`, `dns`, `weird` and `notice`. Logs are read into memory, so very large captures need a lot of it.
- **Zeek scripts in Docker.** Files are mounted one at a time, so a script that loads others by relative path will not find them.

## Development

```bash
pip install -e ".[dev]"
pytest
```

Tests use recorded logs and a fake in place of each sensor. A fixture fails any test that opens a connection or starts a program.

The files in `reports/` are checked byte for byte. After an intended change to the output, regenerate them:

```bash
ids-sim scenarios --report reports/sample.md --json reports/sample.json
ids-sim scenarios/failing --report reports/regression.md --json reports/regression.json
```

## License

[MIT](LICENSE)
