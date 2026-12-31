"""The runner interface, and the shared logic for calling a sensor offline."""

from __future__ import annotations

import re
import subprocess
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from ..models import IdsSimError, Scenario, TelemetryRecord

# Returns the path a sensor should use for a host path. In Docker mode it also
# mounts the host path at the given target.
PathMapper = Callable[[Path, str], str]


class Runner(ABC):
    """Produces the telemetry records for one phase of a scenario."""

    engine: str

    @abstractmethod
    def run(self, scenario: Scenario, phase: str, log_dir: Path) -> list[TelemetryRecord]:
        """Return the records for the "simulation" or "baseline" phase."""

    def version(self) -> str | None:
        """Return the sensor version, or None if no sensor was involved."""
        return None


class CommandRunner(Runner):
    """Runs a sensor over a capture file, installed locally or in Docker.

    Only offline reads are supported. No interface is ever opened, so neither
    root nor capture privileges are needed.
    """

    # Command to start the sensor, on the host and inside its image.
    local_program: tuple[str, ...]
    image_program: tuple[str, ...]
    version_flag: str

    def __init__(
        self,
        image: str | None = None,
        timeout: float = 300,
        execute: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ):
        self.image = image
        self.timeout = timeout
        self._execute = execute
        self._version: str | None = None

    @abstractmethod
    def arguments(
        self, scenario: Scenario, pcap: str, log_dir: str, map_path: PathMapper
    ) -> list[str]:
        """Return the sensor arguments for reading a capture."""

    @abstractmethod
    def parse(self, log_dir: Path) -> list[TelemetryRecord]:
        """Read the logs the sensor left in log_dir."""

    def command(self, scenario: Scenario, phase: str, log_dir: Path) -> list[str]:
        pcap = scenario.pcap_path if phase == "simulation" else scenario.baseline_pcap_path
        assert pcap is not None
        if not self.image:
            local = self.arguments(
                scenario,
                str(pcap.resolve()),
                str(log_dir.resolve()),
                lambda path, _: str(path.resolve()),
            )
            return [*self.local_program, *local]

        mounts = [f"type=bind,source={log_dir.resolve()},target=/logs"]

        def mount(path: Path, target: str) -> str:
            mounts.append(f"type=bind,source={path.resolve()},target={target},readonly")
            return target

        arguments = self.arguments(scenario, mount(pcap, "/input/capture.pcap"), "/logs", mount)
        return [
            *self._docker_run(),
            *(part for value in mounts for part in ("--mount", value)),
            "--workdir",
            "/logs",
            self.image,
            *self.image_program,
            *arguments,
        ]

    def run(self, scenario: Scenario, phase: str, log_dir: Path) -> list[TelemetryRecord]:
        self._call(self.command(scenario, phase, log_dir), cwd=log_dir)
        return self.parse(log_dir)

    def version(self) -> str | None:
        if self._version is None:
            if self.image:
                command = [*self._docker_run(), self.image, *self.image_program]
            else:
                command = list(self.local_program)
            result = self._call([*command, self.version_flag])
            found = re.search(r"version v?(\d+\.\d+\S*)", f"{result.stdout}\n{result.stderr}")
            self._version = found.group(1) if found else "unknown"
        return self._version

    @staticmethod
    def _docker_run() -> list[str]:
        return [
            "docker", "run", "--rm",
            "--name", f"ids-sim-{uuid.uuid4().hex[:12]}",
            "--network", "none",
            "--security-opt", "no-new-privileges",
        ]  # fmt: skip

    def _call(self, command: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
        try:
            result = self._execute(
                command,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
            )
        except FileNotFoundError as exc:
            raise IdsSimError(f"{command[0]} is not installed or not on PATH") from exc
        except OSError as exc:
            raise IdsSimError(f"cannot start {command[0]}: {exc.strerror}") from exc
        except subprocess.TimeoutExpired as exc:
            if self.image:
                self._remove_container(command[command.index("--name") + 1])
            raise IdsSimError(f"{self.engine} did not finish within {self.timeout:g} s") from exc
        if result.returncode != 0:
            lines = [line.strip() for line in (result.stderr or result.stdout or "").splitlines()]
            detail = " | ".join([line for line in lines if line][-3:])[:500]
            raise IdsSimError(
                f"{self.engine} exited with code {result.returncode}"
                + (f": {detail}" if detail else "")
            )
        return result

    def _remove_container(self, name: str) -> None:
        """Stopping the docker client on a timeout leaves its container running."""
        try:
            self._execute(["docker", "rm", "--force", name], capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            pass  # The timeout is already being reported.


def utc_timestamp(value: object) -> str:
    """Normalize epoch seconds or an ISO 8601 string to UTC with microseconds."""
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            moment = datetime.fromtimestamp(value, timezone.utc)
        elif isinstance(value, str):
            # Python 3.10 accepts neither "Z" nor "+0000".
            text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", value.replace("Z", "+00:00"))
            moment = datetime.fromisoformat(text)
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            moment = moment.astimezone(timezone.utc)
        else:
            raise ValueError
    except (ValueError, OverflowError, OSError) as exc:
        raise IdsSimError("missing or invalid timestamp") from exc
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
