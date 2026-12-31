"""Data types shared by the loader, runners, assertion engine and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Logs that hold a sensor's verdict. Every record in them has to be explained
# by the scenario. Other logs are telemetry: they count only when asserted on.
DETECTION_LOGS = frozenset({"alert", "notice", "weird"})

ENGINE_LOGS = {
    "suricata": ("alert",),
    "zeek": ("conn", "dns", "weird", "notice"),
}


class IdsSimError(Exception):
    """A problem that stops a run: bad scenario, missing file or tool failure."""


# --- Scenario ---------------------------------------------------------------


@dataclass(frozen=True)
class Matcher:
    """Selects records from one log. Every condition must hold."""

    engine: str
    log: str
    where: tuple[tuple[str, tuple[tuple[str, Any], ...]], ...] = ()

    def describe(self) -> str:
        conditions = []
        for name, operators in self.where:
            for operator, value in operators:
                shown = ", ".join(map(str, value)) if isinstance(value, tuple) else value
                if operator == "equals":
                    conditions.append(f"{name} = {shown}")
                else:
                    conditions.append(f"{name} {operator} {shown}")
        return f"{self.engine}/{self.log}: " + (" and ".join(conditions) or "any record")


@dataclass(frozen=True)
class ExpectedAlert:
    id: str
    matcher: Matcher
    min_count: int = 1
    max_count: int | None = None
    description: str = ""


@dataclass(frozen=True)
class AllowedNoise:
    id: str
    matcher: Matcher
    justification: str
    max_count: int | None = None


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    pcap_path: Path
    engines: tuple[str, ...]
    expected_alerts: tuple[ExpectedAlert, ...]
    baseline_pcap_path: Path | None = None
    allowed_noise: tuple[AllowedNoise, ...] = ()
    blind_spots: tuple[str, ...] = ()
    # Recorded logs per engine, used in fixture mode instead of the captures.
    simulation_fixtures: dict[str, Path] = field(default_factory=dict)
    baseline_fixtures: dict[str, Path] = field(default_factory=dict)
    suricata_config: Path | None = None
    suricata_rules: Path | None = None
    # Existing files are passed as paths, anything else as a Zeek script name.
    zeek_scripts: tuple[Path | str, ...] = ()


# --- Telemetry --------------------------------------------------------------


@dataclass(frozen=True)
class TelemetryRecord:
    """One log line, normalized so both engines can be handled alike."""

    engine: str
    log: str
    timestamp: str  # UTC, ISO 8601 with microseconds
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    proto: str | None = None
    # What fired: a signature ID, notice type or weird name. None for telemetry.
    key: str | None = None
    title: str | None = None
    # The full record as logged. Matched against, but never exported.
    fields: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def is_detection(self) -> bool:
        return self.log in DETECTION_LOGS

    @property
    def sort_key(self) -> tuple:
        return (
            self.timestamp,
            self.engine,
            self.log,
            self.key or "",
            self.src_ip or "",
            self.src_port or 0,
            self.dst_ip or "",
            self.dst_port or 0,
            self.proto or "",
        )


@dataclass(frozen=True)
class Capture:
    """Everything the sensors reported for one capture."""

    records: tuple[TelemetryRecord, ...]
    pcap_sha256: str | None = None  # None when recorded logs were used
    engine_versions: dict[str, str] = field(default_factory=dict)


# --- Results ----------------------------------------------------------------


@dataclass(frozen=True)
class ExpectationResult:
    expected: ExpectedAlert
    status: str  # met, missing or excess
    records: tuple[TelemetryRecord, ...]
    baseline_count: int | None  # None when there is no baseline


@dataclass(frozen=True)
class NoiseResult:
    noise: AllowedNoise
    status: str  # suppressed, exceeded or unused
    count: int
    baseline_count: int | None


@dataclass(frozen=True)
class DiffEntry:
    """How often one detection fired in the baseline and in the simulation."""

    engine: str
    log: str
    key: str
    title: str
    disposition: str  # expected, allowlisted or unexpected
    baseline_count: int
    simulation_count: int
    # The simulation records, or the baseline ones if it fired only there.
    records: tuple[TelemetryRecord, ...]

    @property
    def change(self) -> str:
        if self.baseline_count == self.simulation_count:
            return "unchanged"
        if self.baseline_count == 0:
            return "new"
        if self.simulation_count == 0:
            return "gone"
        return "increased" if self.simulation_count > self.baseline_count else "decreased"

    @property
    def is_regression(self) -> bool:
        return self.disposition == "unexpected" and self.simulation_count > self.baseline_count


@dataclass(frozen=True)
class Counts:
    """Scores per rule, not per event, so one noisy rule cannot dominate."""

    true_positives: int = 0
    false_negatives: int = 0
    false_positives: int = 0
    allowlisted: int = 0

    def __add__(self, other: Counts) -> Counts:
        return Counts(
            self.true_positives + other.true_positives,
            self.false_negatives + other.false_negatives,
            self.false_positives + other.false_positives,
            self.allowlisted + other.allowlisted,
        )

    @property
    def precision(self) -> float | None:
        return _ratio(self.true_positives, self.false_positives)

    @property
    def untuned_precision(self) -> float | None:
        """Precision an analyst would see without the allowlist."""
        return _ratio(self.true_positives, self.false_positives + self.allowlisted)

    @property
    def recall(self) -> float | None:
        return _ratio(self.true_positives, self.false_negatives)


def _ratio(hits: int, misses: int) -> float | None:
    return hits / (hits + misses) if hits + misses else None


@dataclass(frozen=True)
class ScenarioResult:
    scenario: Scenario
    status: str  # passed, failed or error
    simulation: Capture | None = None
    baseline: Capture | None = None
    expectations: tuple[ExpectationResult, ...] = ()
    noise: tuple[NoiseResult, ...] = ()
    diff: tuple[DiffEntry, ...] = ()
    counts: Counts = Counts()
    failures: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    error: str | None = None
