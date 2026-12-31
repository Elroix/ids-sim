"""Tests for sanitizing, evidence and both report formats."""

import json

import pytest
from conftest import alert, capture, scenario, zeek

from ids_sim.assertions import evaluate
from ids_sim.harness import exit_code
from ids_sim.models import ExpectedAlert, Matcher, ScenarioResult
from ids_sim.report import Sanitizer, build_summary, render_json, render_markdown


def summarize(*results):
    return build_summary(list(results), "fixture", exit_code(list(results)))


# --- Sanitizer --------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "clean"),
    [
        ("from 10.1.2.3.", "from internal-1."),
        ("172.31.0.1 to 172.32.0.1", "internal-1 to external-1"),
        ("10.0.0.5:443, 10.0.0.5:80", "internal-1:443, internal-1:80"),
        ("src=[fd00::5]:443", "src=[internal-1]:443"),
        ("addr:fe80::1%eth0", "addr:internal-1%eth0"),
        ("from fd00::5: timeout", "from internal-1: timeout"),
        ("::1", "internal-1"),
        ("::ffff:10.0.0.5 is 10.0.0.5", "internal-1 is internal-1"),
        ("2001:db8::1", "external-1"),
        ("FILES01.corp.internal and files01.corp.internal", "internal-host-1 and internal-host-1"),
        ("password=hunter2 rest", "password=REDACTED-CREDENTIAL rest"),
        ('"api_key": "a b c"', '"api_key": REDACTED-CREDENTIAL'),
        ("Authorization: Basic dXNlcjpwYXNz", "Authorization: Basic REDACTED-CREDENTIAL"),
        ("authorization=abcdefgh", "authorization=REDACTED-CREDENTIAL"),
        ("Bearer abcdEfgh", "Bearer REDACTED-CREDENTIAL"),
        ("Set-Cookie: sid=abc; Path=/", "Set-Cookie: REDACTED-CREDENTIAL; Path=/"),
        ("ftp://bob:pw@files.example.com/", "ftp://REDACTED-CREDENTIAL@files.example.com/"),
        ("AKIAABCDEFGHIJKLMNOP", "REDACTED-CREDENTIAL"),
        ("mail bob@example.com now", "mail REDACTED-EMAIL now"),
        ("00:1A:2b:3c:4d:5e", "REDACTED-MAC"),
        ("C:\\Users\\bob\\x.pcap", "C:\\Users\\REDACTED-USER\\x.pcap"),
        ("/home/bob/x.pcap", "/home/REDACTED-USER/x.pcap"),
        ("0123456789abcdef" * 3, "REDACTED-DATA"),
    ],
)
def test_sensitive_values_are_replaced(text, clean):
    assert Sanitizer().text(text) == clean


@pytest.mark.parametrize(
    "text",
    [
        "SSH::Password_Guessing",
        "Scan::Address_Scan",
        "2026-01-05T10:00:00.000000Z",
        "Suricata 8.0.9",
        "LOCAL Possible password guessing over HTTP",
        "Basic authentication over HTTP",
        "multicast 224.0.0.251 and 0.0.0.0",
        "name = dns_unmatched_reply",
        "not an address: 999.1.1.1",
    ],
)
def test_ordinary_text_is_left_alone(text):
    sanitizer = Sanitizer()
    assert sanitizer.text(text) == text
    assert sanitizer.summary() == {}


def test_private_key_is_removed_even_if_cut_off():
    text = "x -----BEGIN RSA PRIVATE KEY-----\nabc\ndef"
    assert Sanitizer().text(text) == "x REDACTED-CREDENTIAL"


def test_sanitizing_twice_changes_nothing():
    sanitizer = Sanitizer()
    once = sanitizer.text(
        "10.0.0.5 password=x bob@example.com a.lan Authorization: Basic abcdefgh ftp://a:b@c.test"
    )
    assert sanitizer.text(once) == once


# --- Reports ----------------------------------------------------------------

SECRETS = ["10.9.8.7", "hunter2", "bob@example.com", "dc01.corp.internal", "rawpayload"]


def sensitive_result():
    """Put sensitive values everywhere that a report could pick them up."""
    records = capture(
        alert(9, "Login from 10.9.8.7 password=hunter2", src_ip="10.9.8.7", payload="rawpayload"),
        zeek(
            "notice",
            key="Demo::Note",
            msg="bob@example.com on dc01.corp.internal",
            sub="rawpayload",
        ),
        zeek("dns", query="rawpayload.secret.data.example.test", qtype_name="TXT"),
    )
    test = scenario(
        [ExpectedAlert("all-dns", Matcher("zeek", "dns"))],
        description="Runs against 10.9.8.7",
        blind_spots=("Nothing seen behind dc01.corp.internal",),
    )
    return evaluate(test, records)


def test_reports_contain_no_sensitive_values():
    broken = ScenarioResult(scenario(name="broken"), "error", error="cannot reach 10.9.8.7")
    summary = summarize(sensitive_result(), broken)
    for output in (render_markdown(summary), render_json(summary)):
        assert not [secret for secret in SECRETS if secret in output]
        assert "internal-1" in output
        assert "REDACTED-CREDENTIAL" in output


def test_dns_names_keep_only_the_last_labels():
    evidence = summarize(sensitive_result())["scenarios"][0]["expected_alerts"][0]["evidence"]
    assert evidence[0]["details"]["query"] == "REDACTED-17-CHARS.data.example.test"


def test_log_text_cannot_inject_markdown():
    title = "a|b <img src=x> [c](http://evil.test) `d` $x$\n# e"
    text = render_markdown(summarize(evaluate(scenario(), capture(alert(9, title)))))
    assert "<img" not in text
    assert "http://" not in text
    assert "\n# e" not in text
    (row,) = [line for line in text.splitlines() if line.startswith("| suricata |")]
    assert r"a\|b &lt;img src=x&gt; \[c\](http\[:\]//evil.test) \`d\` &#36;x&#36; # e" in row


def test_evidence_is_limited_but_the_count_is_not():
    result = evaluate(scenario(), capture(*(alert(9, second=i) for i in range(8))))
    summary = summarize(result)
    (entry,) = summary["scenarios"][0]["diff"]
    assert (len(entry["evidence"]), entry["count"]) == (5, 8)
    assert "(first 5 of 8)" in render_markdown(summary)


def test_reports_are_deterministic_and_json_is_valid():
    first, second = summarize(sensitive_result()), summarize(sensitive_result())
    assert render_markdown(first) == render_markdown(second)
    assert render_json(first) == render_json(second)
    assert json.loads(render_json(first)) == first


@pytest.mark.parametrize(
    ("statuses", "code", "label"),
    [
        (["passed", "passed"], 0, "PASS"),
        (["passed", "error"], 1, "ERROR"),
        (["error", "failed"], 2, "FAIL"),
        ([], 1, "ERROR"),
    ],
)
def test_overall_result(statuses, code, label):
    results = [ScenarioResult(scenario(name=f"s{i}"), s) for i, s in enumerate(statuses)]
    assert exit_code(results) == code
    assert f"**Result: {label}**" in render_markdown(summarize(*results))
