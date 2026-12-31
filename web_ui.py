#!/usr/bin/env python3
"""Launch the local SQli_Scanner visual report and scan workbench."""

from __future__ import annotations

import argparse
import logging
import sys
import webbrowser
from pathlib import Path

import config
from web.server import create_server


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SQli_Scanner Web UI — local visual report viewer and lab scan runner."
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host (default: 127.0.0.1, loopback only)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Bind port (default: 8765)",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Report directory to read/write (default: results/)",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help="Do not automatically open the browser",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging to stderr",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    handlers: list[logging.Handler] = [
        logging.FileHandler(config.LOG_DIR / "scanner.log", encoding="utf-8")
    ]
    if args.verbose:
        handlers.append(logging.StreamHandler(sys.stderr))
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
    )
    # Transport debug messages can include raw query credentials.
    logging.getLogger("urllib3").setLevel(logging.WARNING)

    out_dir = Path(args.output_dir) if args.output_dir else config.OUTPUT_DIR
    server = create_server(
        host=args.host,
        port=args.port,
        output_dir=out_dir,
        project_root=config.PROJECT_ROOT,
    )
    bound_host, bound_port = server.server_address
    url = f"http://{bound_host}:{bound_port}"
    print(f"SQli_Scanner Web UI đang chạy tại: {url}")
    print(f"Thư mục báo cáo: {out_dir.resolve()}")
    print("Nhấn Ctrl+C để dừng máy chủ.")
    sys.stdout.flush()

    if not args.no_open:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nĐã dừng máy chủ SQli_Scanner Web UI.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
