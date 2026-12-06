"""CLI điểm vào — điều phối pipeline."""

from __future__ import annotations

import argparse
import logging
import sys

import config
from analyzer import detector
from checks import boolean_check, error_check, timing_check, union_check
from core import baseline as baseline_mod
from core import parser, scope
from core.requester import BudgetExhausted, Requester
from reports import report as report_mod


def _setup_logging(verbose: bool) -> None:
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    handlers: list[logging.Handler] = [
        logging.FileHandler(config.LOG_DIR / "scanner.log", encoding="utf-8")
    ]
    if verbose:
        handlers.append(logging.StreamHandler(sys.stderr))
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
    )


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Lab-scoped SQLi scanner (V1). GET only, budgeted, non-exploiting."
    )
    p.add_argument("--url", required=True, help="target URL with query string")
    p.add_argument(
        "--params",
        required=True,
        help="comma-separated allowlist of parameters (e.g. id,Submit)",
    )
    p.add_argument("--cookie-file", help="path to a 0600 file with cookie string")
    p.add_argument("--delay", type=float, help="seconds between requests")
    p.add_argument("--timeout", type=float, help="per-request timeout")
    p.add_argument("--max-requests", type=int, help="request budget")
    p.add_argument("--output-dir", help="report output directory")
    p.add_argument("--dry-run", action="store_true", help="baseline only, stop")
    p.add_argument("--verbose", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    _setup_logging(args.verbose)
    log = logging.getLogger("main")

    allowlist = [p.strip() for p in args.params.split(",") if p.strip()]
    if not allowlist:
        log.error("no parameters in allowlist")
        return 2

    try:
        scope.validate_url(args.url)
        _, pairs = parser.split_params(args.url)
        parser.validate_allowlist(pairs, allowlist)
    except (scope.ScopeError, parser.ParserError) as exc:
        log.error("intake rejected: %s", exc)
        return 2

    requester = Requester(
        cookie_file=args.cookie_file,
        timeout=args.timeout,
        delay=args.delay,
        budget=args.max_requests,
    )

    reflect_values = [parser.get_param(args.url, p) or "" for p in allowlist]
    reflect_values = [v for v in reflect_values if v]

    try:
        baseline = baseline_mod.collect(
            args.url, requester, reflect_values=reflect_values
        )
    except Exception as exc:
        log.error("baseline failed: %s", exc)
        return 3

    log.info(
        "baseline: stable=%s dynamic=%s median_t=%.3fs mad_t=%.3fs samples=%d "
        "budget_used=%d/%d",
        baseline.is_stable,
        baseline.is_dynamic,
        baseline.median_time,
        baseline.mad_time,
        len(baseline.samples),
        requester.stats.sent,
        requester.budget,
    )

    if args.dry_run:
        print(
            f"dry-run: stable={baseline.is_stable} "
            f"median_time={baseline.median_time:.3f}s "
            f"mad_time={baseline.mad_time:.3f}s "
            f"requests={requester.stats.sent}/{requester.budget}"
        )
        return 0

    all_observations = []
    budget_hit = False
    checks = (
        (error_check, "error"),
        (boolean_check, "boolean"),
        (union_check, "union"),
        (timing_check, "timing"),
    )
    for parameter in allowlist:
        for module, label in checks:
            try:
                obs = module.run(args.url, parameter, allowlist, baseline, requester)
                log.info("%s/%s: %d observations", parameter, label, len(obs))
                all_observations.extend(obs)
            except BudgetExhausted:
                budget_hit = True
                log.warning("budget exhausted during %s/%s", parameter, label)
                break
        if budget_hit:
            break

    summaries = [
        detector.analyze(
            parameter,
            baseline,
            [o for o in all_observations if o.parameter == parameter],
        )
        for parameter in allowlist
    ]

    json_path, csv_path = report_mod.write(baseline, summaries, args.output_dir)
    log.info("report written: %s , %s", json_path, csv_path)

    for s in summaries:
        print(f"{s.parameter}: {s.status}")
        for note in s.confidence_notes:
            print(f"  - {note}")
    if budget_hit:
        print("note: request budget exhausted before all checks completed")
    return 0


if __name__ == "__main__":
    sys.exit(main())