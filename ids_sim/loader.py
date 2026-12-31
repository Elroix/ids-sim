"""Load scenario files and reject anything ambiguous.

A misspelled key would silently weaken a test, so unknown keys, duplicate keys
and wrong types are all errors.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import yaml

from .models import (
    DETECTION_LOGS,
    ENGINE_LOGS,
    AllowedNoise,
    ExpectedAlert,
    IdsSimError,
    Matcher,
    Scenario,
)

NAME = re.compile(r"[a-z0-9][a-z0-9_-]*")

SCENARIO_KEYS = {
    "name", "description", "engines", "pcap_path", "baseline_pcap_path", "fixtures",
    "suricata_config", "suricata_rules", "zeek_scripts",
    "expected_alerts", "allowed_noise", "blind_spots",
}  # fmt: skip
MATCHER_KEYS = {"id", "engine", "log", "sid", "signature", "category", "note", "name", "where"}

# Shorthand key -> (log it applies to, field in the raw record, type).
SHORTHAND = {
    "sid": ("alert", "alert.signature_id", int),
    "signature": ("alert", "alert.signature", str),
    "category": ("alert", "alert.category", str),
    "note": ("notice", "note", str),
    "name": ("weird", "name", str),
}

OPERATOR_TYPES = {
    "equals": (str, int, float, bool),
    "in": (list,),
    "contains": (str, int, float),
    "startswith": (str,),
    "endswith": (str,),
    "gte": (int, float),
    "lte": (int, float),
    "min_length": (int,),
    "cidr": (str,),
}


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate keys instead of keeping the last one."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if isinstance(key, (str, int)) and key in seen:
                raise IdsSimError(f"duplicate key {key!r} on line {key_node.start_mark.line + 1}")
            if isinstance(key, (str, int)):
                seen.add(key)
        return super().construct_mapping(node, deep)


def find_scenarios(paths: list[Path]) -> list[Path]:
    """Expand directories to the scenario files directly inside them."""
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            inside = sorted(p for p in path.iterdir() if p.suffix in {".yaml", ".yml", ".json"})
            if not inside:
                raise IdsSimError(f"no scenario files in {path}")
            found += inside
        else:
            found.append(path)
    return found


def load_scenarios(paths: list[Path]) -> list[Scenario]:
    scenarios: dict[str, Scenario] = {}
    for path in find_scenarios(paths):
        scenario = load_scenario(path)
        if scenario.name in scenarios:
            raise IdsSimError(f"{path}: another scenario is already named {scenario.name!r}")
        scenarios[scenario.name] = scenario
    return list(scenarios.values())


def load_scenario(path: Path) -> Scenario:
    try:
        # YAML is a superset of JSON, so one parser covers both formats.
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictLoader)
        return _scenario(data, path.parent)
    except OSError as exc:
        raise IdsSimError(f"cannot read {path}: {exc.strerror}") from exc
    except UnicodeDecodeError as exc:
        raise IdsSimError(f"{path}: not UTF-8 text") from exc
    except yaml.YAMLError as exc:
        raise IdsSimError(f"{path}: invalid YAML or JSON: {exc}") from exc
    except IdsSimError as exc:
        raise IdsSimError(f"{path}: {exc}") from exc


def _scenario(data: Any, base: Path) -> Scenario:
    _check_keys(data, SCENARIO_KEYS, "scenario")
    for key in ("name", "description", "engines", "pcap_path", "expected_alerts"):
        if key not in data:
            raise IdsSimError(f"missing required key {key!r}")

    name = _text(data, "name")
    if not NAME.fullmatch(name):
        raise IdsSimError("name must use only lowercase letters, digits, '-' and '_'")

    engines = tuple(_list(data, "engines"))
    if not engines or len(set(map(str, engines))) != len(engines):
        raise IdsSimError("engines must list at least one engine, without repeats")
    for engine in engines:
        if not isinstance(engine, str) or engine not in ENGINE_LOGS:
            raise IdsSimError(f"unknown engine {engine!r}; use suricata or zeek")

    baseline = _path(data, "baseline_pcap_path", base)
    fixtures = data.get("fixtures", {})
    _check_keys(fixtures, {"simulation", "baseline"}, "fixtures")
    if "baseline" in fixtures and baseline is None:
        raise IdsSimError("fixtures.baseline needs a baseline_pcap_path")

    expected = tuple(
        _expected(item, f"expected_alerts[{i}]", engines)
        for i, item in enumerate(_list(data, "expected_alerts"))
    )
    noise = tuple(
        _noise(item, f"allowed_noise[{i}]", engines)
        for i, item in enumerate(_list(data, "allowed_noise"))
    )
    ids = [entry.id for entry in (*expected, *noise)]
    for entry_id in ids:
        if ids.count(entry_id) > 1:
            raise IdsSimError(f"id {entry_id!r} is used more than once")

    blind_spots = tuple(_list(data, "blind_spots"))
    if not all(isinstance(spot, str) and spot.strip() for spot in blind_spots):
        raise IdsSimError("blind_spots must be a list of text")

    return Scenario(
        name=name,
        description=_text(data, "description"),
        pcap_path=_path(data, "pcap_path", base),
        baseline_pcap_path=baseline,
        engines=engines,
        expected_alerts=expected,
        allowed_noise=noise,
        blind_spots=tuple(" ".join(spot.split()) for spot in blind_spots),
        simulation_fixtures=_fixtures(fixtures, "simulation", engines, base),
        baseline_fixtures=_fixtures(fixtures, "baseline", engines, base),
        suricata_config=_path(data, "suricata_config", base),
        suricata_rules=_path(data, "suricata_rules", base),
        zeek_scripts=_zeek_scripts(data, base),
    )


def _fixtures(data: dict, key: str, engines: tuple, base: Path) -> dict[str, Path]:
    if key not in data:
        return {}
    where = f"fixtures.{key}"
    _check_keys(data[key], set(engines), where)
    missing = [engine for engine in engines if engine not in data[key]]
    if missing:
        raise IdsSimError(f"{where} has no logs for {', '.join(missing)}")
    return {engine: _path(data[key], engine, base) for engine in engines}


def _zeek_scripts(data: dict, base: Path) -> tuple[Path | str, ...]:
    scripts: list[Path | str] = []
    for script in _list(data, "zeek_scripts"):
        if not isinstance(script, str) or not script or script.startswith("-"):
            raise IdsSimError("zeek_scripts must be a list of script names or paths")
        candidate = base / script
        scripts.append(candidate if candidate.is_file() else script)
    return tuple(scripts)


def _expected(item: Any, where: str, engines: tuple) -> ExpectedAlert:
    _check_keys(item, MATCHER_KEYS | {"min_count", "max_count", "description"}, where)
    maximum = _count(item, "max_count", where)
    minimum = _count(item, "min_count", where)
    if minimum is None:
        # "max_count: 0" alone reads as "must not fire".
        minimum = 0 if maximum == 0 else 1
    if maximum is not None and maximum < minimum:
        raise IdsSimError(f"{where}: max_count is lower than min_count")
    if minimum == 0 and maximum is None:
        raise IdsSimError(f"{where}: min_count 0 without max_count can never fail")
    matcher = _matcher(item, where, engines)
    return ExpectedAlert(
        id=_entry_id(item, where),
        matcher=matcher,
        min_count=minimum,
        max_count=maximum,
        description=_text(item, "description", where) if "description" in item else "",
    )


def _noise(item: Any, where: str, engines: tuple) -> AllowedNoise:
    _check_keys(item, MATCHER_KEYS | {"justification", "max_count"}, where)
    if "justification" not in item:
        raise IdsSimError(f"{where}: a justification is required")
    matcher = _matcher(item, where, engines)
    if matcher.log not in DETECTION_LOGS:
        raise IdsSimError(f"{where}: {matcher.log} records are telemetry and never count as noise")
    if not matcher.where:
        raise IdsSimError(f"{where}: would allow every {matcher.log} record; add a condition")
    maximum = _count(item, "max_count", where)
    if maximum == 0:
        raise IdsSimError(f"{where}: max_count 0 allows nothing; remove the entry instead")
    return AllowedNoise(
        id=_entry_id(item, where),
        matcher=matcher,
        justification=_text(item, "justification", where),
        max_count=maximum,
    )


def _entry_id(item: dict, where: str) -> str:
    if "id" not in item:
        raise IdsSimError(f"{where}: missing required key 'id'")
    entry_id = _text(item, "id", where)
    if not NAME.fullmatch(entry_id):
        raise IdsSimError(f"{where}: id must use only lowercase letters, digits, '-' and '_'")
    return entry_id


def _matcher(item: dict, where: str, engines: tuple) -> Matcher:
    engine = item.get("engine", engines[0] if len(engines) == 1 else None)
    if engine not in engines:
        raise IdsSimError(f"{where}: engine must be one of: {', '.join(engines)}")
    logs = ENGINE_LOGS[engine]
    log = item.get("log", logs[0] if len(logs) == 1 else None)
    if log not in logs:
        raise IdsSimError(f"{where}: log must be one of: {', '.join(logs)}")

    conditions: dict[str, tuple] = {}
    for key, (applies_to, field, kind) in SHORTHAND.items():
        if key not in item:
            continue
        if log != applies_to:
            raise IdsSimError(f"{where}: {key!r} works only with the {applies_to} log")
        if type(item[key]) is not kind:
            raise IdsSimError(f"{where}: {key} must be {'a number' if kind is int else 'text'}")
        conditions[field] = (("equals", item[key]),)

    extra = item.get("where", {})
    if not isinstance(extra, dict):
        raise IdsSimError(f"{where}.where must be a mapping")
    for field, condition in extra.items():
        if not isinstance(field, str):
            raise IdsSimError(f"{where}.where: field names must be text")
        if field in conditions:
            raise IdsSimError(f"{where}.where: {field} is already set by a shorthand key")
        conditions[field] = _operators(condition, f"{where}.where.{field}")
    return Matcher(engine, log, tuple(conditions.items()))


def _operators(condition: Any, where: str) -> tuple[tuple[str, Any], ...]:
    if not isinstance(condition, dict):
        condition = {"in" if isinstance(condition, list) else "equals": condition}
    if not condition:
        raise IdsSimError(f"{where}: no condition given")
    operators = []
    for operator, value in condition.items():
        if operator not in OPERATOR_TYPES:
            known = ", ".join(OPERATOR_TYPES)
            raise IdsSimError(f"{where}: unknown operator {operator!r}; use one of: {known}")
        allowed = OPERATOR_TYPES[operator]
        if not isinstance(value, allowed) or (isinstance(value, bool) and bool not in allowed):
            raise IdsSimError(f"{where}: wrong type of value for {operator!r}")
        if operator == "in":
            if not value or not all(isinstance(v, (str, int, float)) for v in value):
                raise IdsSimError(f"{where}: 'in' needs a list of plain values")
            value = tuple(value)
        if operator == "cidr":
            try:
                ipaddress.ip_network(value)
            except ValueError as exc:
                raise IdsSimError(f"{where}: {exc}") from exc
        if operator in {"contains", "startswith", "endswith"} and value == "":
            raise IdsSimError(f"{where}: {operator!r} needs a non-empty value")
        operators.append((operator, value))
    return tuple(operators)


# --- Small typed getters ----------------------------------------------------


def _check_keys(data: Any, allowed: set[str], where: str) -> None:
    if not isinstance(data, dict):
        raise IdsSimError(f"{where} must be a mapping")
    unknown = sorted(str(key) for key in data if key not in allowed)
    if unknown:
        raise IdsSimError(f"{where}: unknown key {', '.join(map(json.dumps, unknown))}")


def _text(data: dict, key: str, where: str = "scenario") -> str:
    value = data[key]
    if not isinstance(value, str) or not value.strip():
        raise IdsSimError(f"{where}: {key} must be non-empty text")
    return " ".join(value.split())


def _list(data: dict, key: str) -> list:
    value = data.get(key, [])
    if not isinstance(value, list):
        raise IdsSimError(f"{key} must be a list")
    return value


def _count(data: dict, key: str, where: str) -> int | None:
    value = data.get(key)
    if value is None:
        return None
    if type(value) is not int or value < 0:
        raise IdsSimError(f"{where}: {key} must be a whole number, 0 or higher")
    return value


def _path(data: dict, key: str, base: Path) -> Path | None:
    if key not in data:
        return None
    value = data[key]
    if not isinstance(value, str) or not value.strip():
        raise IdsSimError(f"{key} must be a file path")
    return base / value
