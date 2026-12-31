"""Tests for the synthetic captures, the demo rule and the live scenario."""

import re
import runpy
from pathlib import Path

import pytest
from conftest import ROOT, SCENARIOS

from ids_sim.cli import main
from ids_sim.loader import load_scenario
from ids_sim.runners import SuricataRunner, suricata, zeek

TOOL = runpy.run_path(str(ROOT / "tools" / "make_test_captures.py"))
LIVE = SCENARIOS / "live" / "live-check.yaml"


@pytest.mark.parametrize("name", ["live-baseline.pcap", "live-check.pcap"])
def test_committed_captures_match_the_tool(name):
    assert (SCENARIOS / "pcaps" / name).read_bytes() == TOOL["build"]()[name]


def test_captures_hold_only_reserved_names():
    names = [name for _, name, _ in TOOL["ORDINARY"] + TOOL["LONG"]]
    assert all(re.search(r"(^|\.)example\.(com|test)$", name) for name in names)


def test_captures_fit_the_scenario():
    """The rule and the scenario use the same limit: names over 60 characters."""
    scenario = load_scenario(LIVE)
    telemetry = next(e for e in scenario.expected_alerts if e.matcher.engine == "zeek")
    assert telemetry.min_count == telemetry.max_count == len(TOOL["LONG"])
    assert all(len(name) > 60 for _, name, _ in TOOL["LONG"])
    assert all(len(name) <= 60 for _, name, _ in TOOL["ORDINARY"])
    assert scenario.pcap_path.is_file() and scenario.baseline_pcap_path.is_file()


def test_demo_rule_defines_the_expected_sid():
    scenario = load_scenario(LIVE)
    rules = [
        line
        for line in scenario.suricata_rules.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    sids = [int(re.search(r"\bsid:(\d+);", rule)[1]) for rule in rules]
    expected = next(e for e in scenario.expected_alerts if e.matcher.engine == "suricata")
    assert expected.matcher.where == (("alert.signature_id", (("equals", sids[0]),)),)
    assert len(sids) == 1
    assert "-S" in SuricataRunner().command(scenario, "simulation", Path("logs"))


def test_live_check_refuses_fixture_mode(capsys):
    assert main([str(LIVE)]) == 1
    assert "fixture mode needs fixtures.simulation.suricata" in capsys.readouterr().out


def test_ci_pulls_the_default_images():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    pulled = re.findall(r"docker pull --quiet (\S+)", workflow)
    assert pulled == [suricata.DEFAULT_IMAGE, zeek.DEFAULT_IMAGE]
