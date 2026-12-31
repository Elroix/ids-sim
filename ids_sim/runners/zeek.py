"""Zeek adapter: offline replay, plus JSON and TSV log parsing."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..models import ENGINE_LOGS, IdsSimError, Scenario, TelemetryRecord
from .base import CommandRunner, PathMapper, utc_timestamp

DEFAULT_IMAGE = "zeek/zeek:8.0.12"


class ZeekRunner(CommandRunner):
    engine = "zeek"
    local_program = ("zeek",)
    image_program = ("zeek",)
    version_flag = "--version"

    def arguments(
        self, scenario: Scenario, pcap: str, log_dir: str, map_path: PathMapper
    ) -> list[str]:
        # Zeek writes to its working directory, which the caller sets to log_dir.
        # -C: captures taken on the sending host often have unfilled checksums.
        arguments = ["-C", "-r", pcap, "LogAscii::use_json=T"]
        for index, script in enumerate(scenario.zeek_scripts):
            if isinstance(script, Path):
                arguments.append(map_path(script, f"/input/scripts/{index}-{script.name}"))
            else:
                arguments.append(script)
        return arguments

    def parse(self, log_dir: Path) -> list[TelemetryRecord]:
        return parse_logs(log_dir)


def parse_logs(directory: Path) -> list[TelemetryRecord]:
    """Return the records of every supported log in a directory.

    Zeek creates a log only when it has something to write, so one missing log
    means zero records. No logs at all means that Zeek did not run properly.
    """
    if not directory.is_dir() or not any(directory.glob("*.log")):
        raise IdsSimError("zeek: no logs were found")
    records = []
    for log in ENGINE_LOGS["zeek"]:
        path = directory / f"{log}.log"
        if path.is_file():
            records += parse_log(path, log)
    return records


def parse_log(path: Path, log: str) -> list[TelemetryRecord]:
    """Parse one log, detecting whether each line is JSON or TSV."""
    records = []
    header = _TsvHeader()
    try:
        with path.open(encoding="utf-8", errors="replace", newline="\n") as lines:
            for number, line in enumerate(lines, 1):
                line = line.rstrip("\r\n")
                if not line.strip():
                    continue
                try:
                    if line.startswith("#"):
                        header.read(line)
                        continue
                    row = json.loads(line) if line.startswith("{") else header.row(line)
                    records.append(_record(row, log))
                except (ValueError, IdsSimError) as exc:
                    raise IdsSimError(f"{path.name} line {number}: {exc}") from exc
    except OSError as exc:
        raise IdsSimError(f"zeek: cannot read {path.name}: {exc.strerror}") from exc
    return records


def _record(row: dict[str, Any], log: str) -> TelemetryRecord:
    key = title = None
    if log in ("weird", "notice"):
        key = row.get("name" if log == "weird" else "note")
        if not isinstance(key, str):
            raise ValueError(f"{log} record has no type")
        title = key
    # A notice raised by a summary has no connection, only src and dst.
    proto = row.get("proto")
    return TelemetryRecord(
        engine="zeek",
        log=log,
        timestamp=utc_timestamp(row.get("ts")),
        src_ip=row.get("id.orig_h", row.get("src")),
        src_port=row.get("id.orig_p"),
        dst_ip=row.get("id.resp_h", row.get("dst")),
        dst_port=row.get("id.resp_p", row.get("p")),
        proto=proto.lower() if isinstance(proto, str) else None,
        key=key,
        title=title,
        fields=row,
    )


class _TsvHeader:
    """Zeek's TSV format describes itself in lines that start with '#'."""

    def __init__(self) -> None:
        self.separator = "\t"
        self.set_separator = ","
        self.empty = "(empty)"
        self.unset = "-"
        self.fields: list[str] = []
        self.types: list[str] = []

    def read(self, line: str) -> None:
        if line.startswith("#separator "):
            self.separator = _unescape(line.split(" ", 1)[1])
            return
        name, *values = line.split(self.separator)
        if name == "#fields":
            self.fields = values
        elif name == "#types":
            self.types = values
        elif name in ("#set_separator", "#empty_field", "#unset_field") and values:
            attribute = {"#empty_field": "empty", "#unset_field": "unset"}
            setattr(self, attribute.get(name, "set_separator"), values[0])

    def row(self, line: str) -> dict[str, Any]:
        if not self.fields or len(self.fields) != len(self.types):
            raise ValueError("neither JSON nor TSV with #fields and #types headers")
        values = line.split(self.separator)
        if len(values) != len(self.fields):
            raise ValueError(f"expected {len(self.fields)} columns, found {len(values)}")
        return {
            name: self._convert(value, kind)
            for name, kind, value in zip(self.fields, self.types, values, strict=True)
            if value != self.unset
        }

    def _convert(self, value: str, kind: str) -> Any:
        container = re.fullmatch(r"(?:set|vector)\[(.+)\]", kind)
        if container:
            if value == self.empty:
                return []
            return [self._convert(v, container[1]) for v in value.split(self.set_separator)]
        if value == self.empty:
            return ""
        if kind in ("count", "int", "port"):
            return int(value)
        if kind in ("double", "interval", "time"):
            return float(value)
        if kind == "bool":
            return value == "T"
        return value


def _unescape(text: str) -> str:
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda match: chr(int(match[1], 16)), text)
