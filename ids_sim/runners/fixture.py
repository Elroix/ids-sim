"""Reads recorded sensor logs, so scenarios can run without a sensor."""

from __future__ import annotations

from pathlib import Path

from ..models import IdsSimError, Scenario, TelemetryRecord
from .base import Runner
from .suricata import parse_eve
from .zeek import parse_logs


class FixtureRunner(Runner):
    """Uses the same parsers as a live run, on logs named by the scenario."""

    def __init__(self, engine: str):
        self.engine = engine

    def run(self, scenario: Scenario, phase: str, log_dir: Path) -> list[TelemetryRecord]:
        fixtures = (
            scenario.simulation_fixtures if phase == "simulation" else scenario.baseline_fixtures
        )
        if self.engine not in fixtures:
            raise IdsSimError(f"fixture mode needs fixtures.{phase}.{self.engine} in the scenario")
        path = fixtures[self.engine]
        return parse_eve(path) if self.engine == "suricata" else parse_logs(path)
