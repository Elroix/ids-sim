"""End-to-end tests over the sample scenarios, plus options and exit codes."""

import json
import re

import pytest
from conftest import ROOT, SCENARIOS

from ids_sim.cli import main

FAILING = SCENARIOS / "failing"


def test_sample_scenarios_pass(capsys):
    assert main([str(SCENARIOS)]) == 0
    assert "3 passed, 0 failed, 0 could not run" in capsys.readouterr().out


def test_regression_sample_fails_for_all_three_reasons(capsys):
    assert main([str(FAILING)]) == 2
    out = capsys.readouterr().out
    assert "long-txt-query-alert: expected at least 3, found 0" in out
    assert "stream-invalid-ack: allowed noise is capped at 5, found 8" in out
    assert "suricata 1000300 (LOCAL TLS connection without SNI): unexpected" in out


@pytest.mark.parametrize(("source", "name"), [(SCENARIOS, "sample"), (FAILING, "regression")])
def test_committed_reports_are_current(tmp_path, source, name):
    """Regenerate the reports in the repository; every byte must match."""
    report, summary = tmp_path / f"{name}.md", tmp_path / f"{name}.json"
    main([str(source), "--report", str(report), "--json", str(summary)])
    for path in (report, summary):
        committed = (ROOT / "reports" / path.name).read_bytes().replace(b"\r\n", b"\n")
        assert path.read_bytes() == committed
        assert not re.search(rb"192\.168\.|198\.51\.|203\.0\.", committed)


def test_json_summary(tmp_path):
    path = tmp_path / "new" / "summary.json"
    main([str(FAILING), "--json", str(path)])
    summary = json.loads(path.read_text(encoding="utf-8"))
    assert (summary["status"], summary["exit_code"], summary["mode"]) == ("failed", 2, "fixture")
    assert summary["counts"]["false_negatives"] == 1


def test_one_broken_scenario_does_not_hide_the_others(tmp_path, capsys):
    text = (FAILING / "rule-regression.yaml").read_text(encoding="utf-8")
    broken = tmp_path / "broken.yaml"  # Its relative fixture paths lead nowhere.
    broken.write_text(text.replace("name: rule-regression", "name: broken"), encoding="utf-8")
    assert main([str(broken), str(SCENARIOS / "dns-tunnel.yaml")]) == 1
    assert "1 passed, 0 failed, 1 could not run" in capsys.readouterr().out
    assert main([str(broken), str(FAILING)]) == 2


def test_live_mode_without_a_capture_is_an_error(capsys):
    assert main([str(SCENARIOS / "dns-tunnel.yaml"), "--mode", "local"]) == 1
    assert "cannot read simulation capture dns-tunnel.pcap" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("mode", "shown"), [("fixture", "read "), ("local", "zeek -C -r"), ("docker", "docker run")]
)
def test_dry_run_starts_nothing(capsys, mode, shown):
    assert main([str(SCENARIOS), "--mode", mode, "--dry-run"]) == 0
    assert shown in capsys.readouterr().out


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["--no-such-option"],
        ["does-not-exist.yaml"],
        [str(SCENARIOS), "--timeout", "0"],
        [str(SCENARIOS), "--timeout", "nan"],
        [str(SCENARIOS), "--keep-logs", "x"],
    ],
)
def test_usage_problems_exit_with_1(arguments, capsys):
    try:
        code = main(arguments)
    except SystemExit as exc:
        code = exc.code
    assert code == 1
    assert "error:" in capsys.readouterr().err


def test_unwritable_report_is_an_error(tmp_path, capsys):
    assert main([str(SCENARIOS), "--report", str(tmp_path)]) == 1
    assert "cannot write" in capsys.readouterr().err
