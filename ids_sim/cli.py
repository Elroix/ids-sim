"""Command line: run scenarios, write reports and set the exit code."""

from __future__ import annotations

import argparse
import shlex
import sys
from pathlib import Path

from . import __version__
from .harness import exit_code, run_scenario
from .loader import load_scenarios
from .models import IdsSimError, Scenario
from .report import build_summary, render_json, render_markdown
from .runners import CommandRunner, FixtureRunner, Runner, SuricataRunner, ZeekRunner
from .runners.suricata import DEFAULT_IMAGE as SURICATA_IMAGE
from .runners.zeek import DEFAULT_IMAGE as ZEEK_IMAGE


class _Parser(argparse.ArgumentParser):
    """argparse exits with 2 by default, which here means a failed assertion."""

    def error(self, message: str):
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="ids-sim",
        description="Replay offline packet captures through an IDS and test what it reports.",
        epilog="Exit codes: 0 all passed, 1 something could not run, 2 an assertion failed.",
    )
    parser.add_argument(
        "scenarios", nargs="+", type=Path, help="scenario files, or folders that hold them"
    )
    parser.add_argument(
        "--mode",
        choices=("fixture", "local", "docker"),
        default="fixture",
        help="fixture: check recorded logs (default). local: run installed sensors. "
        "docker: run sensors in containers",
    )
    parser.add_argument("--report", type=Path, metavar="FILE", help="write a Markdown report")
    parser.add_argument("--json", type=Path, metavar="FILE", help="write a JSON summary")
    parser.add_argument("--strict", action="store_true", help="treat warnings as failures")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="validate the scenarios and show what would run, without running it",
    )
    parser.add_argument(
        "--timeout", type=_seconds, default=300, help="seconds per sensor run (default: 300)"
    )
    parser.add_argument(
        "--keep-logs",
        type=Path,
        metavar="DIR",
        help="keep raw sensor logs from live runs. They are NOT sanitized",
    )
    parser.add_argument("--suricata-image", default=SURICATA_IMAGE, help="default: %(default)s")
    parser.add_argument("--zeek-image", default=ZEEK_IMAGE, help="default: %(default)s")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = 0
    if not 0 < value < float("inf"):
        raise argparse.ArgumentTypeError("must be a number above 0")
    return value


def make_runners(args: argparse.Namespace) -> dict[str, Runner]:
    if args.mode == "fixture":
        return {"suricata": FixtureRunner("suricata"), "zeek": FixtureRunner("zeek")}
    docker = args.mode == "docker"
    return {
        "suricata": SuricataRunner(args.suricata_image if docker else None, args.timeout),
        "zeek": ZeekRunner(args.zeek_image if docker else None, args.timeout),
    }


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Paths and rule names may hold characters the console cannot show.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    try:
        if args.keep_logs and args.mode == "fixture":
            raise IdsSimError("--keep-logs needs --mode local or docker")
        scenarios = load_scenarios(args.scenarios)
        runners = make_runners(args)
        if args.dry_run:
            _show_plan(scenarios, runners)
            return 0
        results = [run_scenario(s, runners, args.strict, args.keep_logs) for s in scenarios]
        code = exit_code(results)
        summary = build_summary(results, args.mode, code, args.strict)
        _show(summary)
        if args.report:
            _write(args.report, render_markdown(summary))
        if args.json:
            _write(args.json, render_json(summary))
        return code
    except IdsSimError as exc:
        print(f"ids-sim: error: {exc}", file=sys.stderr)
        return 1


def _show(summary: dict) -> None:
    for scenario in summary["scenarios"]:
        print(f"{scenario['status'].upper():<7} {scenario['name']}")
        for line in scenario["failures"]:
            print(f"        - {line}")
        for line in scenario["warnings"]:
            print(f"        - warning: {line}")
        if scenario["error"]:
            print(f"        - {scenario['error']}")
    tally = summary["scenario_counts"]
    print(
        f"{summary['mode']} mode: {tally['passed']} passed, {tally['failed']} failed, "
        f"{tally['error']} could not run"
    )


def _show_plan(scenarios: list[Scenario], runners: dict[str, Runner]) -> None:
    for scenario in scenarios:
        print(scenario.name)
        for phase in ("simulation", "baseline"):
            if phase == "baseline" and not scenario.baseline_pcap_path:
                continue
            for engine in scenario.engines:
                runner = runners[engine]
                if isinstance(runner, CommandRunner):
                    command = shlex.join(runner.command(scenario, phase, Path("LOG_DIR")))
                else:
                    fixtures = getattr(scenario, f"{phase}_fixtures")
                    command = f"read {fixtures.get(engine, '(no fixture)')}"
                print(f"  {phase} {engine}: {command}")


def _write(path: Path, text: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    except OSError as exc:
        raise IdsSimError(f"cannot write {path}: {exc.strerror}") from exc
