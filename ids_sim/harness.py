"""Run scenarios: collect records for each phase, then evaluate them."""

from __future__ import annotations

import hashlib
import tempfile
from collections.abc import Mapping
from pathlib import Path

from .assertions import evaluate
from .models import Capture, IdsSimError, Scenario, ScenarioResult
from .runners import FixtureRunner, Runner


def run_scenario(
    scenario: Scenario,
    runners: Mapping[str, Runner],
    strict: bool = False,
    keep_logs: Path | None = None,
) -> ScenarioResult:
    """Run one scenario. Problems are returned as an "error" result.

    That way one broken scenario does not hide the results of the others.
    """
    try:
        simulation = _collect(scenario, "simulation", runners, keep_logs)
        baseline = None
        if scenario.baseline_pcap_path:
            baseline = _collect(scenario, "baseline", runners, keep_logs)
        return evaluate(scenario, simulation, baseline, strict)
    except IdsSimError as exc:
        return ScenarioResult(scenario, "error", error=str(exc))


def exit_code(results: list[ScenarioResult]) -> int:
    """0 = all passed, 1 = something could not run, 2 = an assertion failed.

    A failure outranks an error, because it is a definite result.
    """
    statuses = {result.status for result in results}
    if "failed" in statuses:
        return 2
    return 1 if "error" in statuses or not results else 0


def _collect(
    scenario: Scenario, phase: str, runners: Mapping[str, Runner], keep_logs: Path | None
) -> Capture:
    live = any(not isinstance(runners[engine], FixtureRunner) for engine in scenario.engines)
    digest = _pcap_digest(scenario, phase) if live else None
    records = []
    versions = {}
    for engine in scenario.engines:
        runner = runners[engine]
        if live and keep_logs:
            log_dir = keep_logs / scenario.name / phase / engine
            _make_empty(log_dir)
            records += runner.run(scenario, phase, log_dir)
        else:
            # Containers may leave files behind that this user cannot delete.
            with tempfile.TemporaryDirectory(
                prefix="ids-sim-", ignore_cleanup_errors=True
            ) as temporary:
                records += runner.run(scenario, phase, Path(temporary))
        version = runner.version()
        if version:
            versions[engine] = version
    return Capture(tuple(records), digest, versions)


def _pcap_digest(scenario: Scenario, phase: str) -> str:
    path = scenario.pcap_path if phase == "simulation" else scenario.baseline_pcap_path
    assert path is not None
    digest = hashlib.sha256()
    try:
        with path.open("rb") as capture:
            while chunk := capture.read(1 << 20):
                digest.update(chunk)
    except OSError as exc:
        raise IdsSimError(f"cannot read {phase} capture {path.name}: {exc.strerror}") from exc
    return digest.hexdigest()


def _make_empty(directory: Path) -> None:
    """Sensors append to existing logs, which would mix two runs."""
    try:
        directory.mkdir(parents=True, exist_ok=True)
        if any(directory.iterdir()):
            raise IdsSimError(f"{directory} already holds logs; choose another --keep-logs folder")
    except OSError as exc:
        raise IdsSimError(f"cannot create {directory}: {exc.strerror}") from exc
