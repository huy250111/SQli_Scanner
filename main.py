from __future__ import annotations

import argparse
import base64
import json
import logging
import sys
from pathlib import Path

import config
from analyzer import detector
from checks import (
    boolean_check,
    custom_check,
    error_check,
    probe_check,
    timing_check,
    union_check,
)
from core import baseline as baseline_mod
from core import batch as batch_mod
from core import parser, scope
from core.body import BodyError, parse_json_body
from core.http_import import preview_template
from core.intake import build_template, parse_form_input, parse_headers_input
from core.payloads import PayloadError, load_payload_file
from core.redaction import scrub
from core.requester import BudgetExhausted, Requester
from core.target import (
    RequestTemplate,
    TargetError,
    normalize_points,
    validate_template_for_points,
)
from reports import diff as diff_mod
from reports import report as report_mod


def _setup_logging(verbose: bool) -> None:
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    handlers: list[logging.Handler] = [
        logging.FileHandler(config.LOG_DIR / "scanner.log", encoding="utf-8")
    ]
    if verbose:
        handlers.append(logging.StreamHandler(sys.stderr))
    # urllib3 debug messages contain full request targets, including credentials.
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
    )


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Lab-scoped SQLi scanner (V2). GET/POST, budgeted, non-exploiting."
    )
    p.add_argument("--url", help="target URL (with query string for query points)")
    p.add_argument(
        "--params",
        help="comma-separated allowlist; supports query:id, form:id, json:id, jsonptr:/items/0/id, header:X-Name",
    )
    p.add_argument("--cookie-file", help="path to a 0600 file with cookie string, or '-' for stdin")
    p.add_argument("--delay", type=float, help="seconds between requests")
    p.add_argument("--timeout", type=float, help="per-request timeout")
    p.add_argument("--max-requests", type=int, help="request budget")
    p.add_argument("--output-dir", help="report output directory")
    p.add_argument("--dry-run", action="store_true", help="baseline only, stop")
    p.add_argument("--verbose", action="store_true")
    # --- V2 injection options ---
    p.add_argument(
        "--method",
        choices=list(config.ALLOWED_METHODS),
        default=None,
        help="HTTP method (default GET)",
    )
    p.add_argument(
        "--location",
        choices=list(config.INJECTION_LOCATIONS),
        default=config.DEFAULT_INJECTION_LOCATION,
        help="default injection location for bare parameter names",
    )
    p.add_argument(
        "--content-type",
        choices=list(config.POST_CONTENT_TYPES),
        default=None,
        help="POST body encoding: form, json or multipart (text fields)",
    )
    p.add_argument("--data", help="POST form body, e.g. 'id=1&Submit=Submit' or JSON object")
    p.add_argument("--json-data", help="POST JSON object/array, including nested values")
    p.add_argument(
        "--header",
        action="append",
        default=None,
        metavar="NAME: VALUE",
        help="extra request header (repeatable)",
    )
    p.add_argument("--request-file", help="bounded HTTP/1.x request file (maximum 32 KiB)")
    p.add_argument("--request-scheme", choices=("http", "https"), help="scheme for origin-form requests")
    p.add_argument(
        "--include-request-credentials", action="store_true", default=None,
        help="explicitly retain imported origin credentials",
    )
    p.add_argument("--preview-request", action="store_true", help="show sanitized request structure without network")
    p.add_argument("--csrf-field", help="hidden input name to auto-read token before scan")
    p.add_argument(
        "--csrf-rotate",
        action="store_true",
        default=False,
        help="fetch a fresh CSRF token before each POST request",
    )
    p.add_argument(
        "--batch-file",
        help="JSON manifest or URL|params text file for sequential multi-target batch scan",
    )
    p.add_argument(
        "--batch-max-requests",
        type=int,
        default=None,
        help="total request budget across all targets in a batch scan",
    )
    p.add_argument(
        "--diff",
        nargs=2,
        metavar=("BASE", "TARGET"),
        help="compare two JSON scan reports offline and print parameter transitions",
    )
    p.add_argument(
        "--payload-file",
        help="JSON file with custom payloads (list of strings or {\"payloads\": [...]})",
    )
    p.add_argument(
        "--dbms",
        choices=list(config.PAYLOAD_PROFILES),
        default="auto",
        help="payload profile (default auto)",
    )
    p.add_argument(
        "--context",
        choices=list(config.PAYLOAD_CONTEXTS),
        default="auto",
        help="payload syntax context (default auto)",
    )
    return p.parse_args(argv)


def _parse_headers(items: list[str] | None) -> dict[str, str]:
    return parse_headers_input(items)


def _parse_form_data(raw: str | None) -> dict[str, str]:
    return parse_form_input(raw)


def _parse_json_data(raw: str | None) -> dict | list:
    try:
        return parse_json_body(raw if raw not in (None, "") else {})
    except BodyError as exc:
        raise TargetError("invalid JSON body") from exc


def _build_template(args: argparse.Namespace) -> RequestTemplate:
    """Translate explicit CLI flags into the same offline intake as the Web UI."""
    payload = {
        key: value for key, value in {
            "url": args.url, "method": args.method, "content_type": args.content_type,
            "data": args.data, "json_data": args.json_data, "headers": args.header,
            "csrf_field": args.csrf_field, "cookie_file": args.cookie_file,
            "request_scheme": args.request_scheme,
            "include_request_credentials": args.include_request_credentials,
        }.items() if value is not None
    }
    if getattr(args, "csrf_rotate", False):
        payload["csrf_rotate"] = True
    if args.request_file is not None:
        try:
            with open(args.request_file, "rb") as source:
                raw = source.read(config.MAX_HTTP_REQUEST_BYTES + 1)
        except OSError as exc:
            raise TargetError("could not read request file") from exc
        if len(raw) > config.MAX_HTTP_REQUEST_BYTES:
            raise TargetError("request file exceeds 32 KiB limit")
        payload["request_base64"] = base64.b64encode(raw).decode("ascii")
    return build_template(payload)


def _run_diff(base_path: str, target_path: str, log: logging.Logger) -> int:
    try:
        base_data = json.loads(Path(base_path).read_text(encoding="utf-8"))
        target_data = json.loads(Path(target_path).read_text(encoding="utf-8"))
        result = diff_mod.compare_reports(base_data, target_data)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        log.error("diff failed: %s", exc)
        return 2
    print(diff_mod.format_diff_table(result))
    return 0


def _run_batch(args: argparse.Namespace, log: logging.Logger) -> int:
    try:
        specs = batch_mod.load_batch_file(args.batch_file)
        max_total = (
            args.batch_max_requests
            if args.batch_max_requests is not None
            else int(getattr(config, "MAX_BATCH_TOTAL_REQUESTS", 2000))
        )
        result = batch_mod.run_batch(
            specs,
            output_dir=args.output_dir,
            max_total_requests=max_total,
            project_root=Path(args.batch_file).resolve().parent,
        )
    except batch_mod.BatchError as exc:
        log.error("batch rejected: %s", exc)
        return 2
    except Exception as exc:
        log.error("batch failed: %s", exc)
        return 3

    print(
        f"batch {result['batch_id']}: state={result['state']} "
        f"completed={result['completed_targets']}/{result['total_targets']} "
        f"rejected={result['rejected_targets']} failed={result['failed_targets']} "
        f"requests={result['requests_used']}/{result['max_total_requests']}"
    )
    for item in result["targets"]:
        detail = item.get("report_json") or item.get("error") or ""
        print(
            f"  [{item['index']}] {item['status']} ({item['overall_status']}) "
            f"{item['label']} {detail}".rstrip()
        )
    print(f"batch report: {result['batch_report_path']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    _setup_logging(args.verbose)
    log = logging.getLogger("main")

    if args.diff:
        return _run_diff(args.diff[0], args.diff[1], log)

    if args.batch_file:
        return _run_batch(args, log)

    template: RequestTemplate | None = None
    try:
        template = _build_template(args)
        if not template.url:
            raise TargetError("--url or --request-file is required")
        if args.preview_request:
            print(json.dumps({"preview": preview_template(template)}, ensure_ascii=False))
            return 0
        if not args.params or not args.params.strip():
            raise TargetError("--params requires an explicit allowlist")
        custom_payloads = load_payload_file(args.payload_file) if args.payload_file else []
        points = normalize_points(args.params, args.location)
        validate_template_for_points(template.url, points, template)
        reflect_values = [template.original_value(p) for p in points]
        reflect_values = [v for v in reflect_values if v]
        template.seed_points(points)
        allowlist = [p.label for p in points]
        scope.validate_url(template.url)
    except (scope.ScopeError, parser.ParserError, TargetError, PayloadError) as exc:
        secrets = template.sensitive_values if template is not None else ()
        log.error("intake rejected: %s", scrub(str(exc), secrets))
        return 2

    args.url = template.url
    try:
        return _run_scan(args, template, reflect_values, allowlist, custom_payloads, log)
    except Exception as exc:
        log.error("scan failed: %s", scrub(str(exc), template.sensitive_values))
        return 3


def _run_scan(
    args: argparse.Namespace,
    template: RequestTemplate,
    reflect_values: list[str],
    allowlist: list[str],
    custom_payloads: list[str],
    log: logging.Logger,
) -> int:
    requester = Requester(
        cookie_file=args.cookie_file,
        timeout=args.timeout,
        delay=args.delay,
        budget=args.max_requests,
    )

    requester.sensitive_values = template.sensitive_values
    completed_phases: list[str] = []
    try:
        try:
            if template.csrf_field:
                ok = template.fetch_csrf_token(requester)
                completed_phases.append("csrf")
                log.info(
                    "csrf token refresh: field=%s found=%s",
                    scrub(template.csrf_field, template.sensitive_values), ok,
                )
            baseline = baseline_mod.collect(
                args.url, requester, reflect_values=reflect_values, template=template
            )
            completed_phases.append("baseline")
        except Exception as exc:
            log.error("baseline failed: %s", scrub(str(exc), template.sensitive_values))
            return 3

        log.info(
            "baseline: method=%s stable=%s dynamic=%s median_t=%.3fs mad_t=%.3fs samples=%d "
            "budget_used=%d/%d dbms=%s context=%s",
            template.method,
            baseline.is_stable,
            baseline.is_dynamic,
            baseline.median_time,
            baseline.mad_time,
            len(baseline.samples),
            requester.stats.sent,
            requester.budget,
            args.dbms,
            args.context,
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
            (error_check, "error", {}),
            (probe_check, "probe", {}),
            (custom_check, "custom", {"payloads": custom_payloads}),
            (boolean_check, "boolean", {}),
            (union_check, "union", {}),
            (timing_check, "timing", {}),
        )
        for parameter in allowlist:
            for module, label, extra in checks:
                if label == "custom" and not custom_payloads:
                    continue
                try:
                    obs = module.run(
                        args.url,
                        parameter,
                        allowlist,
                        baseline,
                        requester,
                        template=template,
                        profile=args.dbms,
                        context=args.context,
                        **extra,
                    )
                    log.info(
                        "%s/%s: %d observations",
                        scrub(parameter, template.sensitive_values), label, len(obs),
                    )
                    all_observations.extend(obs)
                    if label not in completed_phases:
                        completed_phases.append(label)
                except BudgetExhausted as exc:
                    budget_hit = True
                    partial = getattr(exc, "partial", None) or []
                    if partial:
                        all_observations.extend(partial)
                    log.warning(
                        "budget exhausted during %s/%s (kept %d partial)",
                        scrub(parameter, template.sensitive_values), label, len(partial),
                    )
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

        waf_suspected = any(
            isinstance((s.evidence_summary or {}).get("waf"), dict)
            and (s.evidence_summary or {})["waf"].get("detected")
            for s in summaries
        )
        scan_meta = {
            "target_url": template.url,
            "method": template.method,
            "content_type": template.content_type,
            "dbms": args.dbms,
            "context": args.context,
            "requests_sent": requester.stats.sent,
            "request_budget": requester.budget,
            "budget_hit": budget_hit,
            "completed_phases": completed_phases,
            "waf_suspected": waf_suspected,
            "batch_id": None,
        }

        json_path, csv_path = report_mod.write(
            baseline, summaries, args.output_dir,
            sensitive_values=template.sensitive_values,
            scan_meta=scan_meta,
        )
        log.info("report written: %s , %s", json_path, csv_path)

        for s in summaries:
            print(scrub(f"{s.parameter}: {s.status}", template.sensitive_values))
            for note in s.confidence_notes:
                print(scrub(f"  - {note}", template.sensitive_values))
        if budget_hit:
            print("note: request budget exhausted before all checks completed")
        return 0

    finally:
        requester.session.close()


if __name__ == "__main__":
    sys.exit(main())
