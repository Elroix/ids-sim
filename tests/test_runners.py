"""Tests for commands, tool failures and log parsing. No sensor is started."""

import json
import subprocess
from pathlib import Path

import pytest
from conftest import scenario

from ids_sim.harness import run_scenario
from ids_sim.models import IdsSimError
from ids_sim.runners import FixtureRunner, SuricataRunner, ZeekRunner
from ids_sim.runners.base import utc_timestamp
from ids_sim.runners.suricata import parse_eve
from ids_sim.runners.zeek import parse_log, parse_logs

EVE_ALERT = {
    "timestamp": "2026-01-05T11:00:00.250000+0100",
    "event_type": "alert",
    "src_ip": "192.168.56.20",
    "src_port": 50000,
    "dest_ip": "203.0.113.10",
    "dest_port": 443,
    "proto": "TCP",
    "alert": {"signature_id": 1000001, "signature": "LOCAL demo", "severity": 2},
}
ZEEK_CONN = {
    "ts": 1767607200.25,
    "id.orig_h": "192.168.56.20",
    "id.orig_p": 50000,
    "id.resp_h": "203.0.113.10",
    "id.resp_p": 443,
    "proto": "tcp",
    "duration": 1.5,
    "local_orig": True,
    "tunnel_parents": [],
}
ZEEK_CONN_TSV = "\n".join(
    [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        "#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration"
        "\tlocal_orig\ttunnel_parents",
        "#types\ttime\taddr\tport\taddr\tport\tenum\tstring\tinterval\tbool\tset[string]",
        "1767607200.250000\t192.168.56.20\t50000\t203.0.113.10\t443\ttcp\t-\t1.500000\tT\t(empty)",
        "#close\t2026-01-05-10-00-01",
        "",
    ]
)


class FakeTool:
    """Stands in for subprocess.run and writes logs the way a sensor would."""

    def __init__(self, logs=None, returncode=0, stderr="", version="", raises=None):
        self.logs = logs or {}
        self.returncode = returncode
        self.stderr = stderr
        self.version = version
        self.raises = raises
        self.commands = []

    def __call__(self, command, **options):
        self.commands.append(command)
        if self.raises:
            raise self.raises
        if command[-1] in ("-V", "--version"):
            return subprocess.CompletedProcess(command, 0, self.version, "")
        for name, text in self.logs.items():
            (Path(options["cwd"]) / name).write_text(text, encoding="utf-8")
        return subprocess.CompletedProcess(command, self.returncode, "", self.stderr)


def lines(*rows):
    return "".join(json.dumps(row) + "\n" for row in rows)


@pytest.fixture
def live(tmp_path):
    """A scenario whose capture exists, so that live runs can start."""
    pcap = tmp_path / "test.pcap"
    pcap.write_bytes(b"synthetic")
    return lambda **changes: scenario(pcap_path=pcap, **changes)


# --- Commands ---------------------------------------------------------------


def test_local_suricata_command(live, tmp_path):
    rules = tmp_path / "my.rules"
    command = SuricataRunner().command(live(suricata_rules=rules), "simulation", tmp_path)
    assert command == [
        "suricata",
        "-r", str(tmp_path / "test.pcap"),
        "-l", str(tmp_path),
        "-k", "none",
        "--init-errors-fatal",
        "--runmode", "single",
        "-S", str(rules),
    ]  # fmt: skip


def test_docker_command_is_offline_and_read_only(live, tmp_path):
    test = live(suricata_config=tmp_path / "suricata.yaml")
    command = SuricataRunner(image="example/suricata:1").command(test, "simulation", tmp_path)
    assert command[:3] == ["docker", "run", "--rm"]
    assert command[command.index("--network") + 1] == "none"
    mounts = [command[i + 1] for i, part in enumerate(command) if part == "--mount"]
    assert [m.split("target=")[1] for m in mounts] == [
        "/logs",
        "/input/capture.pcap,readonly",
        "/input/suricata.yaml,readonly",
    ]
    # The image's entrypoint starts Suricata, so the arguments follow directly.
    assert command[command.index("example/suricata:1") + 1 :][:4] == [
        "-r", "/input/capture.pcap", "-l", "/logs",
    ]  # fmt: skip


def test_docker_zeek_command_maps_script_files_only(live, tmp_path):
    test = live(zeek_scripts=(tmp_path / "mine.zeek", "policy/tuning/defaults"))
    command = ZeekRunner(image="zeek/zeek:1").command(test, "simulation", tmp_path)
    assert command[command.index("zeek/zeek:1") + 1 :] == [
        "zeek", "-C", "-r", "/input/capture.pcap", "LogAscii::use_json=T",
        "/input/scripts/0-mine.zeek", "policy/tuning/defaults",
    ]  # fmt: skip


@pytest.mark.parametrize("image", [None, "example/ids:1"])
@pytest.mark.parametrize("runner", [SuricataRunner, ZeekRunner])
def test_commands_never_open_an_interface(live, tmp_path, runner, image):
    command = runner(image=image).command(live(), "simulation", tmp_path)
    assert not {"-i", "--af-packet", "--pcap", "--net=host", "--privileged"} & set(command)


# --- Live runs with a mocked tool -------------------------------------------


def test_mocked_live_run_passes_records_versions_and_digest(live):
    suricata = FakeTool(
        {"eve.json": lines(EVE_ALERT)}, version="This is Suricata version 8.0.9 REL"
    )
    zeek = FakeTool({"conn.log": lines(ZEEK_CONN)}, version="zeek version 8.0.12")
    result = run_scenario(
        live(),
        {"suricata": SuricataRunner(execute=suricata), "zeek": ZeekRunner(execute=zeek)},
    )
    assert result.status == "failed"  # The scenario does not expect the alert.
    assert [r.log for r in result.simulation.records] == ["alert", "conn"]
    assert result.simulation.engine_versions == {"suricata": "8.0.9", "zeek": "8.0.12"}
    assert len(result.simulation.pcap_sha256) == 64


@pytest.mark.parametrize(
    ("tool", "message"),
    [
        (FakeTool(raises=FileNotFoundError()), "not installed"),
        (FakeTool(raises=PermissionError(13, "Permission denied")), "Permission denied"),
        (FakeTool(raises=subprocess.TimeoutExpired("x", 5)), "did not finish within 5 s"),
        (FakeTool(returncode=1, stderr="E: bad rule\n"), "exited with code 1: E: bad rule"),
        (FakeTool(), "no eve.json was found"),
        (FakeTool({"eve.json": "{broken\n"}), "eve.json line 1"),
    ],
)
def test_tool_problems_are_errors_not_failed_assertions(live, tool, message):
    runner = SuricataRunner(timeout=5, execute=tool)
    result = run_scenario(live(engines=("suricata",)), {"suricata": runner})
    assert result.status == "error"
    assert message in result.error


def test_missing_capture_is_an_error():
    tool = FakeTool()
    result = run_scenario(
        scenario(engines=("suricata",)), {"suricata": SuricataRunner(execute=tool)}
    )
    assert "cannot read simulation capture test.pcap" in result.error
    assert tool.commands == []


def test_container_is_removed_after_a_timeout(live, tmp_path):
    tool = FakeTool(raises=subprocess.TimeoutExpired("docker", 5))
    with pytest.raises(IdsSimError, match="did not finish"):
        SuricataRunner(image="example/suricata:1", execute=tool).run(live(), "simulation", tmp_path)
    run, cleanup = tool.commands
    assert cleanup == ["docker", "rm", "--force", run[run.index("--name") + 1]]


def test_kept_logs_are_never_mixed_with_an_earlier_run(live, tmp_path):
    runners = {"suricata": SuricataRunner(execute=FakeTool({"eve.json": ""}))}
    test = live(engines=("suricata",))
    keep = tmp_path / "raw-logs"
    assert run_scenario(test, runners, keep_logs=keep).status == "passed"
    assert (keep / "test/simulation/suricata/eve.json").is_file()
    assert "already holds logs" in run_scenario(test, runners, keep_logs=keep).error


# --- Parsing ----------------------------------------------------------------


def test_eve_keeps_alerts_and_normalizes_them(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text(lines({"event_type": "stats"}, EVE_ALERT) + "\n", encoding="utf-8")
    (record,) = parse_eve(path)
    assert (record.key, record.title, record.proto) == ("1000001", "LOCAL demo", "tcp")
    assert (record.dst_ip, record.dst_port) == ("203.0.113.10", 443)
    assert record.timestamp == "2026-01-05T10:00:00.250000Z"


@pytest.mark.parametrize(
    "bad", ["[]\n", "{\n", lines({**EVE_ALERT, "alert": {}}), lines({**EVE_ALERT, "timestamp": ""})]
)
def test_malformed_eve_lines_are_errors(tmp_path, bad):
    path = tmp_path / "eve.json"
    path.write_text(lines(EVE_ALERT) + bad, encoding="utf-8")
    with pytest.raises(IdsSimError, match="eve.json line 2"):
        parse_eve(path)


def test_zeek_json_and_tsv_give_the_same_record(tmp_path):
    as_json, as_tsv = tmp_path / "json.log", tmp_path / "tsv.log"
    as_json.write_text(lines(ZEEK_CONN), encoding="utf-8")
    as_tsv.write_text(ZEEK_CONN_TSV, encoding="utf-8")
    assert parse_log(as_json, "conn") == parse_log(as_tsv, "conn")
    assert parse_log(as_json, "conn")[0].fields == ZEEK_CONN


def test_zeek_notice_without_a_connection_uses_src(tmp_path):
    path = tmp_path / "notice.log"
    path.write_text(
        lines({"ts": 0, "note": "SSH::Password_Guessing", "src": "198.51.100.77"}),
        encoding="utf-8",
    )
    (record,) = parse_log(path, "notice")
    assert (record.key, record.src_ip, record.is_detection) == (
        "SSH::Password_Guessing",
        "198.51.100.77",
        True,
    )


@pytest.mark.parametrize("bad", ["a\tb\n", ZEEK_CONN_TSV.replace("\tT\t(empty)", ""), "{}\n"])
def test_malformed_zeek_lines_are_errors(tmp_path, bad):
    path = tmp_path / "conn.log"
    path.write_text(bad, encoding="utf-8")
    with pytest.raises(IdsSimError, match="conn.log line"):
        parse_log(path, "conn")


def test_absent_zeek_log_means_no_records_but_an_empty_folder_is_an_error(tmp_path):
    with pytest.raises(IdsSimError, match="no logs were found"):
        parse_logs(tmp_path)
    (tmp_path / "conn.log").write_text(lines(ZEEK_CONN), encoding="utf-8")
    assert len(parse_logs(tmp_path)) == 1


def test_fixture_runner_needs_a_fixture(tmp_path):
    with pytest.raises(IdsSimError, match="fixtures.baseline.zeek"):
        FixtureRunner("zeek").run(scenario(), "baseline", tmp_path)


@pytest.mark.parametrize("value", [None, "", "yesterday", True, 1e30, float("nan")])
def test_invalid_timestamps_are_errors(value):
    with pytest.raises(IdsSimError, match="timestamp"):
        utc_timestamp(value)
