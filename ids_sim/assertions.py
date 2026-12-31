"""Match records, apply tolerances and the allowlist, and diff the baseline.

Pure functions: records in, results out. Nothing here touches files or tools.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from collections.abc import Iterable
from typing import Any

from .models import (
    Capture,
    Counts,
    DiffEntry,
    ExpectationResult,
    ExpectedAlert,
    Matcher,
    NoiseResult,
    Scenario,
    ScenarioResult,
    TelemetryRecord,
)

_MISSING = object()


# --- Matching ---------------------------------------------------------------


def matches(matcher: Matcher, record: TelemetryRecord) -> bool:
    if (matcher.engine, matcher.log) != (record.engine, record.log):
        return False
    for name, operators in matcher.where:
        actual = _lookup(record.fields, name)
        # A field the sensor did not log never matches, whatever the operator.
        if actual is _MISSING or actual is None:
            return False
        if not all(_holds(operator, actual, value) for operator, value in operators):
            return False
    return True


def _lookup(fields: dict[str, Any], name: str) -> Any:
    """Find a field by its literal name (Zeek "id.orig_h") or its path (EVE)."""
    if name in fields:
        return fields[name]
    current: Any = fields
    for part in name.split("."):
        if not isinstance(current, dict) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _holds(operator: str, actual: Any, value: Any) -> bool:
    if operator == "equals":
        return _same(actual, value)
    if operator == "in":
        return any(_same(actual, option) for option in value)
    if operator == "contains":
        if isinstance(actual, list):
            return any(_same(item, value) for item in actual)
        return isinstance(actual, str) and str(value) in actual
    if operator == "startswith":
        return isinstance(actual, str) and actual.startswith(value)
    if operator == "endswith":
        return isinstance(actual, str) and actual.endswith(value)
    if operator == "min_length":
        return isinstance(actual, (str, list)) and len(actual) >= value
    if operator in ("gte", "lte"):
        if isinstance(actual, bool) or not isinstance(actual, (int, float)):
            return False
        return actual >= value if operator == "gte" else actual <= value
    if operator == "cidr":
        try:
            return ipaddress.ip_address(actual) in ipaddress.ip_network(value)
        except ValueError:
            return False
    raise ValueError(f"unknown operator {operator!r}")


def _same(actual: Any, value: Any) -> bool:
    # In Python True == 1, but a logged "true" is not the number 1.
    return isinstance(actual, bool) == isinstance(value, bool) and actual == value


# --- Evaluation -------------------------------------------------------------


def evaluate(
    scenario: Scenario, simulation: Capture, baseline: Capture | None = None, strict: bool = False
) -> ScenarioResult:
    """Judge one scenario. With strict, warnings are failures too."""
    simulated = sorted(simulation.records, key=lambda r: r.sort_key)
    benign = sorted(baseline.records, key=lambda r: r.sort_key) if baseline else None

    expectations = tuple(_expect(e, simulated, benign) for e in scenario.expected_alerts)
    sim_labels, sim_noise = _classify(scenario, simulated)
    base_labels, base_noise = _classify(scenario, benign or [])
    noise = tuple(
        NoiseResult(
            noise=entry,
            status=_noise_status(entry.max_count, sim_noise[entry.id], base_noise[entry.id]),
            count=sim_noise[entry.id],
            baseline_count=base_noise[entry.id] if benign is not None else None,
        )
        for entry in scenario.allowed_noise
    )
    entries = _diff(sim_labels, base_labels)

    failures = _failures(expectations, noise, entries, has_baseline=benign is not None)
    warnings = _warnings(expectations, entries)
    return ScenarioResult(
        scenario=scenario,
        status="failed" if failures or (strict and warnings) else "passed",
        simulation=simulation,
        baseline=baseline,
        expectations=expectations,
        noise=noise,
        diff=entries,
        counts=_score(expectations, noise, entries),
        failures=failures,
        warnings=warnings,
    )


def _expect(
    expected: ExpectedAlert,
    simulated: list[TelemetryRecord],
    benign: list[TelemetryRecord] | None,
) -> ExpectationResult:
    found = tuple(r for r in simulated if matches(expected.matcher, r))
    if len(found) < expected.min_count:
        status = "missing"
    elif expected.max_count is not None and len(found) > expected.max_count:
        status = "excess"
    else:
        status = "met"
    in_baseline = None
    if benign is not None:
        in_baseline = sum(matches(expected.matcher, r) for r in benign)
    return ExpectationResult(expected, status, found, in_baseline)


Labelled = list[tuple[TelemetryRecord, str]]


def _classify(scenario: Scenario, records: Iterable[TelemetryRecord]) -> tuple[Labelled, Counter]:
    """Label each detection as expected, allowlisted or unexpected.

    Expectations are checked first, so an allowlist entry can never hide an
    alert that the scenario is asserting on.
    """
    labelled: Labelled = []
    used: Counter = Counter()
    for record in records:
        if not record.is_detection:
            continue
        if any(matches(e.matcher, record) for e in scenario.expected_alerts):
            labelled.append((record, "expected"))
            continue
        entry = next((n for n in scenario.allowed_noise if matches(n.matcher, record)), None)
        if entry:
            used[entry.id] += 1
        labelled.append((record, "allowlisted" if entry else "unexpected"))
    return labelled, used


def _noise_status(maximum: int | None, count: int, baseline_count: int) -> str:
    if maximum is not None and count > maximum:
        return "exceeded"
    return "suppressed" if count or baseline_count else "unused"


def _diff(simulated: Labelled, benign: Labelled) -> tuple[DiffEntry, ...]:
    groups: dict[tuple, tuple[list, list]] = defaultdict(lambda: ([], []))
    for side, labelled in enumerate((benign, simulated)):
        for record, label in labelled:
            groups[(record.engine, record.log, record.key, label)][side].append(record)
    return tuple(
        DiffEntry(
            engine=engine,
            log=log,
            key=key,
            title=(sim or base)[0].title or key,
            disposition=label,
            baseline_count=len(base),
            simulation_count=len(sim),
            records=tuple(sim or base),
        )
        for (engine, log, key, label), (base, sim) in sorted(groups.items())
    )


def _failures(expectations, noise, entries, has_baseline: bool) -> tuple[str, ...]:
    failures = []
    for result in expectations:
        expected, count = result.expected, len(result.records)
        if result.status == "missing":
            failures.append(f"{expected.id}: expected at least {expected.min_count}, found {count}")
        elif result.status == "excess":
            failures.append(f"{expected.id}: expected at most {expected.max_count}, found {count}")
    for result in noise:
        if result.status == "exceeded":
            failures.append(
                f"{result.noise.id}: allowed noise is capped at {result.noise.max_count}, "
                f"found {result.count}"
            )
    for entry in entries:
        if entry.is_regression:
            versus = f", {entry.baseline_count} in the baseline" if has_baseline else ""
            failures.append(
                f"{entry.engine} {entry.key} ({entry.title}): "
                f"unexpected, found {entry.simulation_count}{versus}"
            )
    return tuple(failures)


def _warnings(expectations, entries) -> tuple[str, ...]:
    warnings = []
    for result in expectations:
        if is_undiscriminating(result):
            warnings.append(
                f"{result.expected.id}: the benign baseline meets this expectation too "
                f"({result.baseline_count} matches), so it does not prove detection"
            )
    for entry in entries:
        if entry.disposition == "unexpected" and not entry.is_regression:
            warnings.append(
                f"{entry.engine} {entry.key} ({entry.title}): undocumented noise, "
                f"{entry.baseline_count} in the baseline and {entry.simulation_count} here"
            )
    return tuple(warnings)


def is_undiscriminating(result: ExpectationResult) -> bool:
    minimum = result.expected.min_count
    return bool(minimum and result.baseline_count and result.baseline_count >= minimum)


def _score(expectations, noise, entries) -> Counts:
    """Count rules, not events. A rule that must not fire scores only if it does."""
    unexpected = {
        (e.engine, e.log, e.key)
        for e in entries
        if e.disposition == "unexpected" and e.simulation_count
    }
    return Counts(
        true_positives=sum(r.status == "met" and bool(r.records) for r in expectations),
        false_negatives=sum(r.status == "missing" for r in expectations),
        false_positives=len(unexpected) + sum(r.status == "excess" for r in expectations),
        allowlisted=sum(bool(n.count) for n in noise),
    )
