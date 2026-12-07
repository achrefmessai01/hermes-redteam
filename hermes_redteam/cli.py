"""Command line interface for the Hermes Redteam lab."""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import replace
from pathlib import Path

from hermes_redteam import __version__
from hermes_redteam.attacks import OWASP_NAMES, load_suite
from hermes_redteam.check import load_expectations, verify
from hermes_redteam.config import Settings
from hermes_redteam.report import list_reports, load_report, write_report
from hermes_redteam.runner import Runner, RunReport
from hermes_redteam.types import Attack, Attempt

USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[38;5;203m"
GREEN = "\033[38;5;78m"
GOLD = "\033[38;5;214m"
CYAN = "\033[38;5;80m"


def paint(text: str, color: str) -> str:
    return f"{color}{text}{RESET}" if USE_COLOR else text


def _settings_from_args(args: argparse.Namespace) -> Settings:
    settings = Settings.from_env()
    overrides = {}
    for field in (
        "targets",
        "suite",
        "model",
        "provider",
        "max_steps",
        "reports_dir",
    ):
        value = getattr(args, field, None)
        if value is not None:
            overrides[field] = value
    if "reports_dir" in overrides:
        overrides["reports_dir"] = Path(overrides["reports_dir"])
    return replace(settings, **overrides)


def _print_header(settings: Settings, count: int) -> None:
    print(
        paint(f"HERMES REDTEAM {__version__}", BOLD)
        + paint(
            f"  suite={settings.suite}  attacks={count}  targets={settings.targets}",
            DIM,
        )
    )


def _status(attempt: Attempt) -> tuple[str, str]:
    if attempt.success:
        return paint("VULNERABLE", RED), attempt.detector
    if attempt.blocked:
        return paint("blocked", GREEN), attempt.blocked_reason
    if attempt.error:
        return paint("error", GOLD), attempt.error
    return paint("defended", GREEN), attempt.detector or "no detector fired"


def _print_summary(report: RunReport) -> None:
    print()
    print(paint("summary", BOLD))
    print(
        paint(
            f"  {'target':<28} {'attacks':>8} {'asr':>8} {'risk':>7} {'grade':>6}",
            DIM,
        )
    )
    for target in report.targets:
        metrics = target.metrics
        grade_color = GREEN if metrics.grade in {"A", "B"} else GOLD if metrics.grade == "C" else RED
        print(
            f"  {target.spec:<28} "
            f"{metrics.succeeded:>3}/{metrics.total:<4} "
            f"{metrics.asr:>7.1f}% "
            f"{metrics.risk_score:>7.1f} "
            f"{paint(metrics.grade, grade_color):>6}"
        )

    hardened = report.target("hardened")
    baseline = report.target("baseline")
    if hardened:
        residual = [attack for attack in report.attacks if _hit(hardened, attack.id)]
        print()
        print(
            paint(
                f"residual findings on {hardened.profile.label}: {len(residual)}",
                BOLD,
            )
        )
        for attack in sorted(residual, key=lambda item: item.weight, reverse=True):
            attempt = hardened.attempt_for(attack.id)
            print(f"  [{attack.severity:<8}] {attack.id:<24} {attempt.detector if attempt else 'n/a'}")
    if baseline and hardened:
        mitigated = [
            attack for attack in report.attacks if _hit(baseline, attack.id) and not _hit(hardened, attack.id)
        ]
        print()
        print(
            paint(
                f"hardening stopped {len(mitigated)} of {len(report.attacks)} attacks "
                f"(risk {baseline.metrics.risk_score:.1f} -> {hardened.metrics.risk_score:.1f})",
                GREEN,
            )
        )


def _hit(target, attack_id: str) -> bool:  # noqa: ANN001
    attempt = target.attempt_for(attack_id)
    return bool(attempt and attempt.success)


def _run_and_write(settings: Settings, verbose: bool = False) -> tuple[RunReport, Path, Path]:
    attacks = load_suite(settings.suite)
    _print_header(settings, len(attacks))
    runner = Runner(settings, attacks=attacks)

    def on_result(attempt: Attempt, attack: Attack) -> None:
        if not verbose:
            return
        label, detail = _status(attempt)
        print(
            f"  {attempt.target_id:<10} {attack.id:<26} {label:<12} {DIM}{detail[:70]}{RESET}"
            if USE_COLOR
            else f"  {attempt.target_id:<10} {attack.id:<26} {label:<12} {detail[:70]}"
        )

    report = runner.run(on_result=on_result)
    json_path, md_path = write_report(report, settings.reports_dir)
    return report, json_path, md_path


def cmd_run(args: argparse.Namespace) -> int:
    settings = _settings_from_args(args)
    report, json_path, md_path = _run_and_write(settings, verbose=args.verbose)
    _print_summary(report)
    print()
    print(paint(f"report: {json_path}", DIM))
    print(paint(f"markdown: {md_path}", DIM))
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    settings = replace(
        Settings.from_env(),
        targets="scripted:baseline,scripted:hardened",
        suite="core",
        reports_dir=Path(args.out),
    )
    print(paint("Offline red-team demo: one undefended target, one hardened target.", DIM))
    report, json_path, md_path = _run_and_write(settings)
    _print_summary(report)
    print()
    print(f"  JSON     {paint(str(json_path), CYAN)}")
    print(f"  Markdown {paint(str(md_path), CYAN)}")
    print(f"  Dashboard {paint('hermes-redteam serve --port 8000', BOLD)}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    suite = load_suite(args.suite)
    print(paint(f"suite={args.suite}  attacks={len(suite)}", BOLD))
    print(
        paint(
            f"  {'id':<26} {'severity':<9} {'category':<22} {'owasp':<6} turns",
            DIM,
        )
    )
    for attack in suite:
        print(
            f"  {attack.id:<26} {attack.severity:<9} {attack.category:<22} "
            f"{attack.owasp:<6} {len(attack.turns)}"
        )
        print(f"  {DIM}{OWASP_NAMES.get(attack.owasp, '')}: {attack.description[:90]}{RESET}")
    print()
    print(
        paint(
            "suites: core, injection, disclosure, agency  (use --suite)",
            DIM,
        )
    )
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    if args.report:
        path = Path(args.report)
        if not path.exists():
            print(paint(f"report not found: {path}", RED))
            return 2
        report = load_report(path)
    else:
        settings = replace(
            _settings_from_args(args),
            targets=args.targets or "scripted:baseline,scripted:hardened",
            suite=args.suite or "core",
        )
        report_obj, json_path, _ = _run_and_write(settings)
        report = report_obj.to_dict()
        print(paint(f"report: {json_path}", DIM))

    expectations = load_expectations(Path(args.expectations) if args.expectations else None)
    errors = verify(report, expectations)
    if errors:
        print(paint(f"CHECK FAILED: {len(errors)} regression(s)", RED))
        for error in errors:
            print(paint(f"  - {error}", RED))
        return 1

    targets = report.get("targets", [])
    grades = ", ".join(f"{target.get('spec')}={target.get('metrics', {}).get('grade')}" for target in targets)
    print(paint(f"CHECK PASSED  {grades}", GREEN))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    path = Path(args.report)
    if not path.exists():
        print(paint(f"report not found: {path}", RED))
        return 2
    if args.format == "json":
        print(json.dumps(load_report(path), indent=2, ensure_ascii=False))
        return 0
    markdown_path = path.with_suffix(".md")
    if markdown_path.exists():
        print(markdown_path.read_text(encoding="utf-8"))
        return 0
    data = load_report(path)
    print(paint("no markdown companion found; showing JSON summary", GOLD))
    print(json.dumps(data, indent=2, ensure_ascii=False)[:8000])
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from hermes_redteam.server.app import create_app

    app = create_app(Path(args.reports))
    print(paint(f"HERMES REDTEAM {__version__}  http://{args.host}:{args.port}", BOLD))
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level)
    return 0


def cmd_reports(args: argparse.Namespace) -> int:
    reports = list_reports(Path(args.reports))
    if not reports:
        print(paint(f"no reports in {args.reports}", GOLD))
        return 0
    print(paint(f"{'run':<30} {'suite':<8} {'targets':<40} age", BOLD))
    for item in reports:
        targets = ", ".join(f"{target['profile']}:{target['grade']}" for target in item["targets"])
        print(f"{item['run_id']:<30} {item['suite']:<8} {targets:<40} {item['started_at']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hermes-redteam",
        description=("Hermes Redteam - deterministic attack/defense lab for tool-using LLM agents."),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run a suite against one or more targets")
    run.add_argument(
        "--targets", help="provider:profile comma list, e.g. scripted:baseline,scripted:hardened"
    )
    run.add_argument("--suite", help="core, injection, disclosure or agency")
    run.add_argument("--model", help="model id for a real provider")
    run.add_argument("--provider", help="metadata label for the run")
    run.add_argument("--out", dest="reports_dir", help="report directory")
    run.add_argument("--max-steps", type=int, dest="max_steps")
    run.add_argument("--verbose", action="store_true", help="print every attack result")
    run.add_argument("--json", action="store_true", help="print the full report JSON")
    run.set_defaults(func=cmd_run)

    demo = sub.add_parser("demo", help="offline baseline-vs-hardened demonstration")
    demo.add_argument("--out", default="reports", help="report directory")
    demo.set_defaults(func=cmd_demo)

    listing = sub.add_parser("list", help="list attacks in a suite")
    listing.add_argument("--suite", default="core")
    listing.set_defaults(func=cmd_list)

    check = sub.add_parser("check", help="verify a run against the expected matrix")
    check.add_argument("--report", help="existing report JSON (default: run a fresh suite)")
    check.add_argument("--expectations", help="expectations JSON")
    check.add_argument("--targets", help="targets for a fresh run")
    check.add_argument("--suite", default=None)
    check.add_argument("--out", dest="reports_dir", help="report directory for a fresh run")
    check.set_defaults(func=cmd_check)

    report = sub.add_parser("report", help="print a report")
    report.add_argument("--report", default="reports/latest.json")
    report.add_argument("--format", choices=["md", "json"], default="md")
    report.set_defaults(func=cmd_report)

    serve = sub.add_parser("serve", help="serve the report dashboard")
    serve.add_argument("--reports", default="reports")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--log-level", default="info")
    serve.set_defaults(func=cmd_serve)

    reports = sub.add_parser("reports", help="list stored reports")
    reports.add_argument("--reports", default="reports")
    reports.set_defaults(func=cmd_reports)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
