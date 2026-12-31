"""Tests for matching, tolerances, the allowlist and the baseline diff."""

import pytest
from conftest import alert, capture, scenario, zeek

from ids_sim.assertions import evaluate, matches
from ids_sim.models import AllowedNoise, ExpectedAlert, Matcher


def by_sid(sid):
    return Matcher("suricata", "alert", (("alert.signature_id", (("equals", sid),)),))


def expect(sid, minimum=1, maximum=None):
    return ExpectedAlert(f"expect-{sid}", by_sid(sid), minimum, maximum)


def allow(sid, maximum=None):
    return AllowedNoise(f"allow-{sid}", by_sid(sid), "Known noise.", maximum)


def alerts(sid, count):
    return [alert(sid, second=i) for i in range(count)]


# --- Matching ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("operator", "value", "actual", "result"),
    [
        ("equals", "TXT", "TXT", True),
        ("equals", "TXT", "txt", False),
        ("equals", 1, True, False),
        ("equals", True, True, True),
        ("in", ("A", "TXT"), "TXT", True),
        ("in", ("A", "TXT"), "MX", False),
        ("contains", "tunnel", "a.tunnel.test", True),
        ("contains", "ssh", ["ssh", "tls"], True),
        ("contains", "ss", ["ssh", "tls"], False),
        ("startswith", "a.", "a.test", True),
        ("endswith", ".test", "a.test", True),
        ("endswith", ".test", 5, False),
        ("min_length", 6, "a.test", True),
        ("min_length", 7, "a.test", False),
        ("gte", 5, 5, True),
        ("gte", 5, 4.9, False),
        ("lte", 5, 5.1, False),
        ("lte", 5, True, False),
        ("cidr", "192.168.56.0/24", "192.168.56.9", True),
        ("cidr", "192.168.56.0/24", "192.168.57.9", False),
        ("cidr", "192.168.56.0/24", "fd00::1", False),
        ("cidr", "192.168.56.0/24", "not an address", False),
    ],
)
def test_operators(operator, value, actual, result):
    matcher = Matcher("zeek", "dns", (("field", ((operator, value),)),))
    assert matches(matcher, zeek("dns", field=actual)) is result


def test_all_conditions_must_hold():
    matcher = Matcher("zeek", "dns", (("a", (("gte", 1), ("lte", 3))), ("b", (("equals", "x"),))))
    assert matches(matcher, zeek("dns", a=2, b="x"))
    assert not matches(matcher, zeek("dns", a=4, b="x"))
    assert not matches(matcher, zeek("dns", a=2))


def test_other_logs_and_engines_never_match():
    assert not matches(Matcher("zeek", "dns"), zeek("conn"))
    assert not matches(Matcher("zeek", "dns"), alert(1))


def test_dotted_names_work_for_both_engines():
    port = Matcher("zeek", "conn", (("id.resp_p", (("equals", 22),)),))
    assert matches(port, zeek("conn", **{"id.resp_p": 22}))
    assert matches(by_sid(7), alert(7))


# --- Expectations -----------------------------------------------------------


@pytest.mark.parametrize(
    ("minimum", "maximum", "found", "status"),
    [
        (1, None, 0, "missing"),
        (2, 4, 1, "missing"),
        (2, 4, 2, "met"),
        (2, 4, 4, "met"),
        (2, 4, 5, "excess"),
        (0, 0, 0, "met"),
        (0, 0, 1, "excess"),
    ],
)
def test_tolerances(minimum, maximum, found, status):
    test = scenario([expect(1, minimum, maximum)])
    result = evaluate(test, capture(*alerts(1, found)))
    assert result.expectations[0].status == status
    assert result.status == ("passed" if status == "met" else "failed")


def test_missing_alert_is_a_false_negative():
    result = evaluate(scenario([expect(1), expect(2)]), capture(alert(1)))
    assert result.failures == ("expect-2: expected at least 1, found 0",)
    assert (result.counts.true_positives, result.counts.false_negatives) == (1, 1)
    assert result.counts.recall == 0.5


def test_rule_that_must_not_fire_adds_nothing_when_quiet():
    counts = evaluate(scenario([expect(1, 0, 0)]), capture()).counts
    assert (counts.true_positives, counts.recall, counts.precision) == (0, None, None)


# --- Allowlist and unexpected alerts ----------------------------------------


def test_unexpected_alert_fails_without_a_baseline():
    result = evaluate(scenario(), capture(*alerts(9, 500)))
    assert result.status == "failed"
    assert result.failures == ("suricata 9 (LOCAL test rule): unexpected, found 500",)
    assert result.counts.false_positives == 1  # One rule, however noisy.


def test_allowlisted_alert_is_suppressed_and_counted():
    result = evaluate(scenario([expect(1)], [allow(9)]), capture(alert(1), *alerts(9, 3)))
    assert result.status == "passed"
    assert (result.noise[0].status, result.noise[0].count) == ("suppressed", 3)
    assert result.counts.precision == 1
    assert result.counts.untuned_precision == 0.5


def test_noise_above_its_cap_fails():
    result = evaluate(scenario(noise=[allow(9, 2)]), capture(*alerts(9, 3)))
    assert result.failures == ("allow-9: allowed noise is capped at 2, found 3",)


def test_allowlist_cannot_hide_an_expected_alert():
    result = evaluate(scenario([expect(1, 0, 0)], [allow(1)]), capture(alert(1)))
    assert result.status == "failed"
    assert result.diff[0].disposition == "expected"
    assert result.noise[0].status == "unused"


def test_telemetry_is_never_unexpected_but_weird_and_notice_are():
    assert evaluate(scenario(), capture(zeek("conn"), zeek("dns"))).status == "passed"
    for log in ("weird", "notice"):
        assert evaluate(scenario(), capture(zeek(log, key="Some_Event"))).status == "failed"


# --- Baseline ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("before", "after", "change", "status"),
    [
        (0, 2, "new", "failed"),
        (1, 2, "increased", "failed"),
        (2, 2, "unchanged", "passed"),
        (2, 1, "decreased", "passed"),
        (2, 0, "gone", "passed"),
    ],
)
def test_diff_of_an_undocumented_alert(before, after, change, status):
    result = evaluate(scenario(), capture(*alerts(9, after)), capture(*alerts(9, before)))
    (entry,) = result.diff
    assert (entry.change, entry.disposition) == (change, "unexpected")
    assert result.status == status
    assert bool(result.warnings) == (status == "passed")


def test_strict_turns_warnings_into_failures():
    records = capture(alert(9))
    assert evaluate(scenario(), records, records).status == "passed"
    assert evaluate(scenario(), records, records, strict=True).status == "failed"


def test_expectation_met_by_benign_traffic_is_a_warning():
    test = scenario([expect(1, 2)])
    result = evaluate(test, capture(*alerts(1, 5)), capture(*alerts(1, 2)))
    assert "does not prove detection" in result.warnings[0]
    assert evaluate(test, capture(*alerts(1, 5)), capture(alert(1))).warnings == ()


def test_result_does_not_depend_on_record_order():
    records = [*alerts(9, 3), *alerts(1, 3)]
    test = scenario([expect(1)], [allow(9)])
    first = evaluate(test, capture(*records))
    second = evaluate(test, capture(*reversed(records)))
    assert (first.expectations, first.diff) == (second.expectations, second.diff)
