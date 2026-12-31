"""Build a sanitized summary, and render it as JSON or Markdown.

Results become plain data, the Sanitizer cleans every string in that data, and
only then is it rendered. Both formats therefore get the same protection, and
new fields are covered without extra work. Raw records never enter the summary:
evidence is limited to the fields in EVIDENCE_FIELDS.

Reports contain no run time, duration or temporary path, so identical input
gives identical output.
"""

from __future__ import annotations

import html
import ipaddress
import json
import re
from collections import Counter
from typing import Any

from . import __version__
from .assertions import is_undiscriminating
from .models import Capture, Counts, ScenarioResult, TelemetryRecord

EVIDENCE_LIMIT = 5
CELL_LIMIT = 160

# Record fields that may appear in a report, by log.
EVIDENCE_FIELDS = {
    "alert": ("alert.category", "alert.severity", "alert.rev", "alert.action"),
    "conn": ("service", "conn_state", "duration", "orig_bytes", "resp_bytes"),
    "dns": ("query", "qtype_name", "rcode_name"),
    "weird": (),
    "notice": ("msg",),
}

MODES = {
    "fixture": "Fixture mode: recorded logs were checked. No sensor was run.",
    "local": "Local mode: captures were replayed through installed sensors.",
    "docker": "Docker mode: captures were replayed through sensors in containers.",
}


# --- Sanitizing -------------------------------------------------------------

INTERNAL_NETWORKS = [
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
        "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
    )
]  # fmt: skip

CREDENTIAL = "REDACTED-CREDENTIAL"

# Applied in order: (kind, pattern, replacement).
PATTERNS = [
    (
        "credentials",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*-----|\Z)", re.S),
        CREDENTIAL,
    ),
    ("credentials", re.compile(r"(?<=://)[^/\s:@]*:[^/\s@]+(?=@)"), CREDENTIAL),
    (
        "credentials",
        re.compile(
            r"(authorization[\"']?\s*[:=]\s*[\"']?)(?!(?:\w+\s+)?REDACTED)"
            r"((?:basic|bearer|digest|negotiate|ntlm)\s+)?[^\s\"']+",
            re.I,
        ),
        rf"\1\2{CREDENTIAL}",
    ),
    # Without the header name, require a value that does not look like a word.
    (
        "credentials",
        re.compile(r"\b((?i:bearer|basic))\s+(?=\S*(?:[\d=]|[a-z][A-Z]))[\w.~+/=-]{8,}"),
        rf"\1 {CREDENTIAL}",
    ),
    (
        "credentials",
        re.compile(
            r"([\w-]{0,30}(?:password|passwd|passphrase|pwd|secret|token|cookie|api[_-]?key|username)"
            rf"[\w-]{{0,30}}[\"']?\s*[:=]\s*)(?!{CREDENTIAL})(?:\"[^\"]*\"|'[^']*'|[^\s,;&]+)",
            re.I,
        ),
        rf"\1{CREDENTIAL}",
    ),
    ("credentials", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), CREDENTIAL),
    ("credentials", re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]*"), CREDENTIAL),
    (
        "emails",
        re.compile(r"(?<![\w.+-])(?!REDACTED-CREDENTIAL@)[\w.+-]+@[\w-]{1,63}(?:\.[\w-]{1,63})+"),
        "REDACTED-EMAIL",
    ),
    (
        "hardware addresses",
        re.compile(r"\b[0-9a-f]{2}(?:([:-])[0-9a-f]{2})(?:\1[0-9a-f]{2}){4}\b", re.I),
        "REDACTED-MAC",
    ),
    (
        "user folders",
        re.compile(r"([a-z]:[\\/]+users[\\/]+|/home/|/users/)[^\\/\s\"']+", re.I),
        r"\1REDACTED-USER",
    ),
    # Encoded data: long runs that mix letters and digits.
    (
        "encoded data",
        re.compile(r"(?<![\w+/=])(?=[A-Za-z+/=]*\d)(?=[\d+/=]*[A-Za-z])[\w+/=]{32,}"),
        "REDACTED-DATA",
    ),
]
IPV6_RUN = re.compile(r"[0-9A-Fa-f:.]{3,}")
IPV4 = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
INTERNAL_HOST = re.compile(
    r"\b[\w-]{1,63}(?:\.[\w-]{1,63}){0,8}"
    r"\.(?:local|localdomain|lan|corp|internal|intranet|home)\b(?!\.\w)",
    re.I,
)


class Sanitizer:
    """Removes sensitive values from text.

    Each address and internal host name gets a stable stand-in such as
    internal-1, so a reader can still follow one host through a report.
    """

    def __init__(self) -> None:
        self.redactions: Counter = Counter()
        self._aliases: dict[str, str] = {}
        self._alias_counts: Counter = Counter()

    def clean(self, value: Any) -> Any:
        """Sanitize every string inside nested dicts and lists."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            # A digest identifies a capture without revealing its content.
            return {k: v if k == "sha256" else self.clean(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.clean(item) for item in value]
        return value

    def text(self, text: str) -> str:
        for kind, pattern, replacement in PATTERNS:
            text, found = pattern.subn(replacement, text)
            self.redactions[kind] += found
        text = IPV6_RUN.sub(self._ipv6, text)
        text = IPV4.sub(self._ipv4, text)
        return INTERNAL_HOST.sub(lambda match: self._alias("internal-host", match[0].lower()), text)

    def _ipv6(self, match: re.Match) -> str:
        run = match[0]
        if run.count(":") < 2:
            return run
        before = match.string[match.start() - 1] if match.start() else " "
        after = match.string[match.end()] if match.end() < len(match.string) else " "
        if after.isalnum() or after == "_":
            return run  # Part of a word, as in Scan::Address_Scan.
        glued = before.isalnum() or before == "_"
        # Punctuation may be attached to the address, as in "host:fd00::5:".
        trims = (run.lstrip(":."), run.strip(":."))
        for candidate in trims if glued else (run, run.rstrip(":."), *trims):
            try:
                address = ipaddress.IPv6Address(candidate)
            except ValueError:
                continue
            return run.replace(candidate, self._address(address.ipv4_mapped or address), 1)
        return run

    def _ipv4(self, match: re.Match) -> str:
        octets = [int(part) for part in match[0].split(".")]
        if max(octets) > 255:
            return match[0]
        return self._address(ipaddress.IPv4Address(bytes(octets)))

    def _address(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
        # These are the same on every network, so they identify nobody.
        if address.is_multicast or address.is_unspecified or str(address) == "255.255.255.255":
            return str(address)
        internal = any(address in network for network in INTERNAL_NETWORKS)
        return self._alias("internal" if internal else "external", str(address))

    def _alias(self, kind: str, value: str) -> str:
        if value not in self._aliases:
            self._alias_counts[kind] += 1
            self._aliases[value] = f"{kind}-{self._alias_counts[kind]}"
        return self._aliases[value]

    def summary(self) -> dict[str, int]:
        """Count what was replaced: distinct names and addresses, or matches."""
        names = {
            "internal": "internal addresses",
            "external": "external addresses",
            "internal-host": "internal host names",
        }
        counts = {label: self._alias_counts[kind] for kind, label in names.items()}
        for kind, _, _ in PATTERNS:
            counts[kind] = self.redactions[kind]
        return {kind: count for kind, count in counts.items() if count}


def _shorten_query(query: str) -> str:
    """Hide the parts of a DNS name that could carry data."""
    labels = query.split(".")
    hidden = ".".join(labels[:-3])
    kept = [part if len(part) <= 15 else f"REDACTED-{len(part)}-CHARS" for part in labels[-3:]]
    return ".".join([f"REDACTED-{len(hidden)}-CHARS", *kept] if hidden else kept)


# --- Summary ----------------------------------------------------------------


def build_summary(
    results: list[ScenarioResult], mode: str, exit_code: int, strict: bool = False
) -> dict[str, Any]:
    """Return the sanitized summary that both report formats are made from."""
    sanitizer = Sanitizer()
    scenarios = sanitizer.clean([_scenario(result) for result in results])
    statuses = [result.status for result in results]
    return {
        "schema_version": 1,
        "tool": {"name": "ids-sim", "version": __version__},
        "mode": mode,
        "strict": strict,
        "status": {0: "passed", 1: "error", 2: "failed"}[exit_code],
        "exit_code": exit_code,
        "scenario_counts": {s: statuses.count(s) for s in ("passed", "failed", "error")},
        "counts": _counts(sum((result.counts for result in results), Counts())),
        "scenarios": scenarios,
        "redactions": sanitizer.summary(),
    }


def _counts(counts: Counts) -> dict[str, Any]:
    def rounded(value: float | None) -> float | None:
        return None if value is None else round(value, 4)

    return {
        "true_positives": counts.true_positives,
        "false_negatives": counts.false_negatives,
        "false_positives": counts.false_positives,
        "allowlisted_false_positives": counts.allowlisted,
        "precision": rounded(counts.precision),
        "precision_without_allowlist": rounded(counts.untuned_precision),
        "recall": rounded(counts.recall),
    }


def _scenario(result: ScenarioResult) -> dict[str, Any]:
    scenario = result.scenario
    baseline = scenario.baseline_pcap_path
    return {
        "name": scenario.name,
        "description": scenario.description,
        "status": result.status,
        "error": result.error,
        "captures": {
            "simulation": _capture(scenario.pcap_path.name, result.simulation),
            "baseline": _capture(baseline.name, result.baseline) if baseline else None,
        },
        "engines": {
            engine: result.simulation.engine_versions.get(engine) if result.simulation else None
            for engine in scenario.engines
        },
        "counts": _counts(result.counts),
        "failures": list(result.failures),
        "warnings": list(result.warnings),
        "expected_alerts": [
            {
                "id": item.expected.id,
                "description": item.expected.description,
                "condition": item.expected.matcher.describe(),
                "status": item.status,
                "min_count": item.expected.min_count,
                "max_count": item.expected.max_count,
                "count": len(item.records),
                "baseline_count": item.baseline_count,
                "evidence": _evidence(item.records),
            }
            for item in result.expectations
        ],
        "diff": [
            {
                "engine": entry.engine,
                "log": entry.log,
                "key": entry.key,
                "title": entry.title,
                "disposition": entry.disposition,
                "change": entry.change if baseline else None,
                "baseline_count": entry.baseline_count if baseline else None,
                "count": entry.simulation_count,
                "evidence": _evidence(entry.records)
                if entry.disposition == "unexpected" and entry.simulation_count
                else [],
            }
            for entry in result.diff
        ],
        "allowed_noise": [
            {
                "id": item.noise.id,
                "condition": item.noise.matcher.describe(),
                "justification": item.noise.justification,
                "status": item.status,
                "max_count": item.noise.max_count,
                "count": item.count,
                "baseline_count": item.baseline_count,
            }
            for item in result.noise
        ],
        "recommendations": recommendations(result),
        "blind_spots": list(scenario.blind_spots),
    }


def _capture(name: str, capture: Capture | None) -> dict[str, Any]:
    return {"file": name, "sha256": capture.pcap_sha256 if capture else None}


def _evidence(records: tuple[TelemetryRecord, ...]) -> list[dict[str, Any]]:
    return [
        {
            "timestamp": record.timestamp,
            "proto": record.proto,
            "src_ip": record.src_ip,
            "src_port": record.src_port,
            "dst_ip": record.dst_ip,
            "dst_port": record.dst_port,
            "rule": {"id": record.key, "title": record.title} if record.key else None,
            "details": _details(record),
        }
        for record in records[:EVIDENCE_LIMIT]
    ]


def _details(record: TelemetryRecord) -> dict[str, Any]:
    details = {}
    for name in EVIDENCE_FIELDS[record.log]:
        value: Any = record.fields
        if name in record.fields:
            value = record.fields[name]
        else:
            for part in name.split("."):
                value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, (str, int, float)) and value != "":
            if name == "query":
                value = _shorten_query(str(value))
            details[name.removeprefix("alert.")] = value
    return details


def recommendations(result: ScenarioResult) -> list[str]:
    """Suggest what to do about each finding, most urgent first."""
    advice = []
    for item in result.expectations:
        name, matcher = item.expected.id, item.expected.matcher
        if item.status == "missing" and matcher.log == "alert":
            advice.append(
                f"{name}: check that the rule is enabled and loaded, that its networks "
                "and ports fit this capture, and that the capture holds "
                "complete flows."
            )
        elif item.status == "missing" and matcher.log == "notice":
            advice.append(f"{name}: check that zeek_scripts loads the script raising this notice.")
        elif item.status == "missing":
            advice.append(
                f"{name}: compare the conditions with the values in {matcher.log}.log, "
                "then decide whether the capture, the sensor or the threshold is wrong."
            )
        elif item.status == "excess":
            advice.append(
                f"{name}: narrow the rule or add a rate threshold. "
                "Raise max_count only if the higher volume is correct."
            )
        if is_undiscriminating(item):
            advice.append(
                f"{name}: tighten the conditions until the baseline no longer meets them."
            )
    for entry in result.diff:
        label = f"{entry.engine} {entry.key}"
        if entry.is_regression:
            advice.append(
                f"{label}: triage it. If it is a correct detection, add it to expected_alerts. "
                "If it is benign, tune the rule or add it to allowed_noise with a justification."
            )
        elif entry.disposition == "unexpected":
            advice.append(
                f"{label}: fires on benign traffic. Tune the rule, or document it in allowed_noise."
            )
    for item in result.noise:
        if item.status == "exceeded":
            advice.append(f"{item.noise.id}: find out why this noise grew before raising its cap.")
        elif item.status == "unused":
            advice.append(
                f"{item.noise.id}: matched nothing. Remove it so it cannot hide a later alert."
            )

    allowed = sum(e.simulation_count for e in result.diff if e.disposition == "allowlisted")
    expected = sum(e.simulation_count for e in result.diff if e.disposition == "expected")
    detects = any(item.expected.min_count for item in result.expectations)
    if detects and allowed > expected:
        advice.append(
            f"Allowlisted events outnumber expected detections ({allowed} to {expected}). "
            "Consider suppressing or rate-limiting them in the sensor, "
            "because analysts still see what is only allowlisted here."
        )
    return advice


# --- Rendering --------------------------------------------------------------


def render_json(summary: dict[str, Any]) -> str:
    return json.dumps(summary, indent=2, ensure_ascii=False) + "\n"


LABELS = {"passed": "PASS", "failed": "FAIL", "error": "ERROR"}


def render_markdown(summary: dict[str, Any]) -> str:
    tally = summary["scenario_counts"]
    counts = summary["counts"]
    lines = [
        "# IDS simulation report",
        "",
        f"**Result: {LABELS[summary['status']]}** "
        f"({tally['passed']} passed, {tally['failed']} failed, {tally['error']} could not run)",
        "",
        MODES[summary["mode"]] + (" Strict: warnings count as failures." * summary["strict"]),
        "",
        "## Summary",
        "",
        *_table(
            ["Scenario", "Result", "TP", "FN", "FP", "Allowlisted FP", "Precision", "Recall"],
            [
                *(
                    [_text(s["name"]), LABELS[s["status"]], *_score_cells(s["counts"])]
                    for s in summary["scenarios"]
                ),
                ["**Total**", f"**{LABELS[summary['status']]}**", *_score_cells(counts)],
            ],
        ),
        "",
        "Scores count rules, not events. TP: expectations met. FN: expected but missing. "
        "FP: unexpected rules, or expectations over their maximum. "
        "Allowlisted FP: documented noise, which precision leaves out. "
        f"With it included, precision is {_percent(counts['precision_without_allowlist'])}.",
    ]
    for scenario in summary["scenarios"]:
        lines += ["", *_scenario_section(scenario)]
    replaced = ", ".join(f"{kind} ({count})" for kind, count in summary["redactions"].items())
    lines += [
        "",
        "## Sanitization",
        "",
        f"Replaced in this report: {replaced or 'nothing'}. Stand-ins such as `internal-1` mean "
        "the same host throughout. Payloads and raw records are never included. "
        "Pattern matching can miss things, so read the report before you publish it.",
    ]
    return "\n".join(lines) + "\n"


def _scenario_section(scenario: dict[str, Any]) -> list[str]:
    engines = ", ".join(
        engine.capitalize() + (f" {version}" if version else "")
        for engine, version in scenario["engines"].items()
    )
    lines = [
        f"## {_text(scenario['name'])}: {LABELS[scenario['status']]}",
        "",
        _text(scenario["description"]),
        "",
        f"- Engines: {_text(engines)}",
    ]
    for phase, capture in scenario["captures"].items():
        if capture:
            digest = f" (SHA-256 `{capture['sha256']}`)" if capture["sha256"] else ""
            lines.append(f"- {phase.capitalize()} capture: {_text(capture['file'])}{digest}")
    if scenario["error"]:
        return [*lines, "", f"**Could not run:** {_text(scenario['error'])}"]

    lines += _bullets("Failures", scenario["failures"])
    lines += _bullets("Warnings", scenario["warnings"])
    if scenario["expected_alerts"]:
        lines += ["", "### Expected alerts", "", *_expected_table(scenario["expected_alerts"])]
    if scenario["diff"]:
        title = (
            "Alerts compared with the baseline" if scenario["captures"]["baseline"] else "Alerts"
        )
        lines += ["", f"### {title}", "", *_diff_table(scenario["diff"])]
    if scenario["allowed_noise"]:
        lines += ["", "### Allowlisted noise", "", *_noise_table(scenario["allowed_noise"])]
    lines += _evidence_section(scenario)
    lines += _bullets("Tuning recommendations", scenario["recommendations"])
    lines += _bullets("Blind spots", scenario["blind_spots"])
    return lines


def _expected_table(items: list[dict[str, Any]]) -> list[str]:
    return _table(
        ["ID", "Condition", "Allowed", "Found", "In baseline", "Status"],
        [
            [
                _text(item["id"]),
                (_text(item["description"]) + "<br>") * bool(item["description"])
                + _text(item["condition"]),
                _range(item["min_count"], item["max_count"]),
                item["count"],
                _or_dash(item["baseline_count"]),
                item["status"] if item["status"] == "met" else f"**{item['status']}**",
            ]
            for item in items
        ],
    )


def _diff_table(entries: list[dict[str, Any]]) -> list[str]:
    return _table(
        ["Engine", "Rule", "Baseline", "Simulation", "Change", "Verdict"],
        [
            [
                entry["engine"],
                _rule(entry["key"], entry["title"]),
                _or_dash(entry["baseline_count"]),
                entry["count"],
                _or_dash(entry["change"]),
                f"**{entry['disposition']}**"
                if entry["disposition"] == "unexpected"
                else entry["disposition"],
            ]
            for entry in entries
        ],
    )


def _noise_table(items: list[dict[str, Any]]) -> list[str]:
    return _table(
        ["ID", "Condition", "Found", "Cap", "Status", "Justification"],
        [
            [
                _text(item["id"]),
                _text(item["condition"]),
                item["count"],
                _or_dash(item["max_count"]),
                f"**{item['status']}**" if item["status"] == "exceeded" else item["status"],
                _text(item["justification"], limit=None),
            ]
            for item in items
        ],
    )


def _evidence_section(scenario: dict[str, Any]) -> list[str]:
    groups = [(item["id"], item) for item in scenario["expected_alerts"]]
    groups += [
        (f"unexpected: {entry['engine']} {entry['key']}", entry) for entry in scenario["diff"]
    ]
    lines: list[str] = []
    for label, item in groups:
        if not item["evidence"]:
            continue
        shown = len(item["evidence"])
        more = f" (first {shown} of {item['count']})" if item["count"] > shown else ""
        lines += ["", f"**{_text(label)}**{more}", ""]
        lines += _table(
            ["Time (UTC)", "Proto", "Source", "Destination", "Rule", "Details"],
            [
                [
                    row["timestamp"],
                    _text(_or_dash(row["proto"])),
                    _text(_endpoint(row["src_ip"], row["src_port"])),
                    _text(_endpoint(row["dst_ip"], row["dst_port"])),
                    _rule(row["rule"]["id"], row["rule"]["title"]) if row["rule"] else "-",
                    _text(", ".join(f"{k}: {v}" for k, v in row["details"].items()) or "-"),
                ]
                for row in item["evidence"]
            ],
        )
    return ["", "### Evidence", *lines] if lines else []


def _table(header: list[str], rows: list[list[Any]]) -> list[str]:
    return [
        "| " + " | ".join(header) + " |",
        "|" + " --- |" * len(header),
        *("| " + " | ".join(str(cell) for cell in row) + " |" for row in rows),
    ]


def _bullets(title: str, items: list[str]) -> list[str]:
    if not items:
        return []
    return ["", f"### {title}", "", *(f"- {_text(item, limit=None)}" for item in items)]


def _text(value: Any, limit: int | None = CELL_LIMIT) -> str:
    """Escape text for Markdown. Log values can be chosen by an attacker."""
    text = "".join(c if c.isprintable() else " " for c in str(value))
    text = " ".join(text.split())
    if limit and len(text) > limit:
        text = text[: limit - 3] + "..."
    # Break links, so that nothing from a capture is clickable.
    text = text.replace("://", "[:]//").replace("www.", "www[.]")
    text = re.sub(r"([\\`*\[\]|~])", r"\\\1", html.escape(text, quote=False))
    return text.replace("$", "&#36;")  # GitHub renders $...$ as a formula.


def _rule(key: str, title: str) -> str:
    return _text(key if key == title else f"{key} {title}")


def _endpoint(address: str | None, port: int | None) -> str:
    return (address or "-") + (f":{port}" if port is not None else "")


def _range(minimum: int, maximum: int | None) -> str:
    if maximum is None:
        return f"{minimum} or more"
    return str(minimum) if minimum == maximum else f"{minimum} to {maximum}"


def _score_cells(counts: dict[str, Any]) -> list[Any]:
    return [
        counts["true_positives"],
        counts["false_negatives"],
        counts["false_positives"],
        counts["allowlisted_false_positives"],
        _percent(counts["precision"]),
        _percent(counts["recall"]),
    ]


def _percent(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def _or_dash(value: Any) -> Any:
    return "-" if value is None else value
