"""Suricata adapter: offline replay and EVE JSON parsing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..models import IdsSimError, Scenario, TelemetryRecord
from .base import CommandRunner, PathMapper, utc_timestamp

DEFAULT_IMAGE = "jasonish/suricata:8.0.9"


class SuricataRunner(CommandRunner):
    engine = "suricata"
    local_program = ("suricata",)
    # The image's entrypoint creates /etc/suricata and then starts Suricata, so
    # it must stay in place and gets only the arguments.
    image_program = ()
    version_flag = "-V"

    def arguments(
        self, scenario: Scenario, pcap: str, log_dir: str, map_path: PathMapper
    ) -> list[str]:
        arguments = [
            "-r", pcap,
            "-l", log_dir,
            # Captures taken on the sending host often have unfilled checksums.
            "-k", "none",
            # Otherwise a rule that fails to load looks like a missed detection.
            "--init-errors-fatal",
            # With several threads, packet order varies, and so does which packet
            # reaches a rule's threshold first.
            "--runmode", "single",
        ]  # fmt: skip
        if scenario.suricata_config:
            arguments += ["-c", map_path(scenario.suricata_config, "/input/suricata.yaml")]
        if scenario.suricata_rules:
            arguments += ["-S", map_path(scenario.suricata_rules, "/input/scenario.rules")]
        return arguments

    def parse(self, log_dir: Path) -> list[TelemetryRecord]:
        return parse_eve(log_dir / "eve.json")


def parse_eve(path: Path) -> list[TelemetryRecord]:
    """Return the alerts in an eve.json file.

    A malformed line is an error. Skipping it could hide an alert.
    """
    records = []
    try:
        with path.open(encoding="utf-8", errors="replace") as lines:
            for number, line in enumerate(lines, 1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        raise ValueError("not an object")
                    if event.get("event_type") == "alert":
                        records.append(_alert(event))
                except (ValueError, IdsSimError) as exc:
                    raise IdsSimError(f"{path.name} line {number}: {exc}") from exc
    except FileNotFoundError as exc:
        raise IdsSimError(f"suricata: no {path.name} was found") from exc
    except OSError as exc:
        raise IdsSimError(f"suricata: cannot read {path.name}: {exc.strerror}") from exc
    return records


def _alert(event: dict[str, Any]) -> TelemetryRecord:
    alert = event.get("alert")
    if not isinstance(alert, dict) or type(alert.get("signature_id")) is not int:
        raise ValueError("alert has no signature_id")
    proto = event.get("proto")
    return TelemetryRecord(
        engine="suricata",
        log="alert",
        timestamp=utc_timestamp(event.get("timestamp")),
        src_ip=event.get("src_ip"),
        src_port=event.get("src_port"),
        dst_ip=event.get("dest_ip"),
        dst_port=event.get("dest_port"),
        proto=proto.lower() if isinstance(proto, str) else None,
        key=str(alert["signature_id"]),
        title=str(alert.get("signature") or "(unnamed signature)"),
        fields=event,
    )
