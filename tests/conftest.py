"""Shared fixtures and record builders."""

import socket
import subprocess
from pathlib import Path

import pytest

from ids_sim.models import Capture, Scenario, TelemetryRecord

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ROOT / "scenarios"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """Fail any test that opens a connection or starts a real program."""

    def refuse(*args, **kwargs):
        raise AssertionError("tests must not use the network or start programs")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


def alert(sid, signature="LOCAL test rule", second=0, **fields):
    return TelemetryRecord(
        engine="suricata",
        log="alert",
        timestamp=f"2026-01-05T10:00:{second:02}.000000Z",
        src_ip=fields.pop("src_ip", "192.168.56.20"),
        src_port=50000,
        dst_ip="203.0.113.10",
        dst_port=443,
        proto="tcp",
        key=str(sid),
        title=signature,
        fields={"alert": {"signature_id": sid, "signature": signature}, **fields},
    )


def zeek(log, second=0, key=None, **fields):
    return TelemetryRecord(
        engine="zeek",
        log=log,
        timestamp=f"2026-01-05T10:00:{second:02}.000000Z",
        key=key,
        title=key,
        fields=fields,
    )


def capture(*records):
    return Capture(tuple(records))


def scenario(expected=(), noise=(), **changes):
    values = {
        "name": "test",
        "description": "A test scenario.",
        "pcap_path": Path("test.pcap"),
        "engines": ("suricata", "zeek"),
        "expected_alerts": tuple(expected),
        "allowed_noise": tuple(noise),
    }
    return Scenario(**{**values, **changes})
