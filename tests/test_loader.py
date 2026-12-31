"""Tests for scenario files: what is accepted, and what must be refused."""

import json

import pytest
import yaml
from conftest import SCENARIOS

from ids_sim.loader import find_scenarios, load_scenario, load_scenarios
from ids_sim.models import IdsSimError

VALID = {
    "name": "demo",
    "description": "A demo.",
    "engines": ["suricata", "zeek"],
    "pcap_path": "demo.pcap",
    "expected_alerts": [{"id": "one", "engine": "suricata", "sid": 1000001}],
}


@pytest.fixture
def write(tmp_path):
    def _write(**changes):
        data = {k: v for k, v in {**VALID, **changes}.items() if v is not None}
        path = tmp_path / "demo.yaml"
        path.write_text(yaml.safe_dump(data), encoding="utf-8")
        return path

    return _write


def expected(**entry):
    return {"expected_alerts": [{"id": "one", "engine": "suricata", "sid": 1, **entry}]}


def noise(**entry):
    base = {"id": "n", "engine": "suricata", "sid": 1, "justification": "Known."}
    return {"allowed_noise": [{k: v for k, v in {**base, **entry}.items() if v is not None}]}


def test_sample_scenarios_load():
    names = [s.name for s in load_scenarios([SCENARIOS, SCENARIOS / "failing"])]
    assert names == ["benign-traffic", "dns-tunnel", "ssh-password-guessing", "rule-regression"]


def test_paths_are_relative_to_the_scenario_file(write, tmp_path):
    loaded = load_scenario(write(suricata_rules="rules/my.rules"))
    assert loaded.pcap_path == tmp_path / "demo.pcap"
    assert loaded.suricata_rules == tmp_path / "rules/my.rules"


def test_json_scenarios_are_supported(tmp_path):
    path = tmp_path / "demo.json"
    path.write_text(json.dumps(VALID), encoding="utf-8")
    assert load_scenario(path).expected_alerts[0].matcher.where == (
        ("alert.signature_id", (("equals", 1000001),)),
    )


@pytest.mark.parametrize(
    ("limits", "result"),
    [
        ({}, (1, None)),
        ({"max_count": 0}, (0, 0)),
        ({"max_count": 5}, (1, 5)),
        ({"min_count": 0, "max_count": 5}, (0, 5)),
    ],
)
def test_count_defaults(write, limits, result):
    entry = load_scenario(write(**expected(**limits))).expected_alerts[0]
    assert (entry.min_count, entry.max_count) == result


def test_zeek_scripts_can_be_files_or_names(write, tmp_path):
    (tmp_path / "mine.zeek").write_text("", encoding="utf-8")
    loaded = load_scenario(write(zeek_scripts=["mine.zeek", "policy/tuning/defaults"]))
    assert loaded.zeek_scripts == (tmp_path / "mine.zeek", "policy/tuning/defaults")


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"name": None}, "missing required key 'name'"),
        ({"expected_alerts": None}, "missing required key 'expected_alerts'"),
        ({"name": "../escape"}, "name must use only"),
        ({"expected_alert": []}, 'unknown key "expected_alert"'),
        ({"engines": []}, "at least one engine"),
        ({"engines": ["snort"]}, "unknown engine"),
        ({"engines": [["zeek"]]}, "unknown engine"),
        ({"engines": "zeek"}, "engines must be a list"),
        ({"blind_spots": [1]}, "blind_spots must be a list of text"),
        ({"zeek_scripts": ["-i eth0"]}, "zeek_scripts"),
        ({"fixtures": {"simulation": {"zeek": "z"}}}, "has no logs for suricata"),
        ({"fixtures": {"baseline": {}}}, "needs a baseline_pcap_path"),
        (expected(sid="1"), "sid must be a number"),
        (expected(sid=True), "sid must be a number"),
        (expected(min_count=-1), "whole number"),
        (expected(min_count=3, max_count=2), "lower than min_count"),
        (expected(min_count=0), "can never fail"),
        (expected(engine="zeek"), "log must be one of"),
        (expected(engine="zeek", log="dns"), "works only with the alert log"),
        (expected(where={"alert.signature_id": 2}), "already set"),
        (expected(where={"proto": {"regex": "x"}}), "unknown operator"),
        (expected(where={"proto": {}}), "no condition given"),
        (expected(where={"proto": {"contains": ""}}), "non-empty"),
        (expected(where={"src_ip": {"cidr": "10.0.0.1/8"}}), "host bits set"),
        (expected(where={"src_port": {"gte": "80"}}), "wrong type"),
        (noise(justification=None), "justification is required"),
        (noise(justification="  "), "non-empty text"),
        (noise(sid=None), "would allow every alert"),
        (noise(max_count=0), "allows nothing"),
        (noise(id="one"), "used more than once"),
        (noise(sid=None, engine="zeek", log="dns", where={"query": "x"}), "never count as noise"),
    ],
)
def test_invalid_scenarios_are_refused(write, changes, message):
    with pytest.raises(IdsSimError, match="demo.yaml") as error:
        load_scenario(write(**changes))
    assert message in str(error.value)


def test_duplicate_keys_are_refused(tmp_path):
    path = tmp_path / "demo.yaml"
    path.write_text("name: a\ndescription: b\nname: c\n", encoding="utf-8")
    with pytest.raises(IdsSimError, match="duplicate key 'name' on line 3"):
        load_scenario(path)


@pytest.mark.parametrize("content", ["name: [", "", "- a", "!!python/object:os.system {}"])
def test_unusable_files_are_refused(tmp_path, content):
    path = tmp_path / "demo.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(IdsSimError):
        load_scenario(path)


def test_missing_file_and_empty_folder(tmp_path):
    with pytest.raises(IdsSimError, match="cannot read"):
        load_scenarios([tmp_path / "none.yaml"])
    with pytest.raises(IdsSimError, match="no scenario files"):
        find_scenarios([tmp_path])


def test_scenario_names_must_be_unique(write):
    path = write()
    with pytest.raises(IdsSimError, match="already named 'demo'"):
        load_scenarios([path, path])
