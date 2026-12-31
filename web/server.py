"""Local HTTP server for SQli_Scanner Visual Report & Scanner UI."""

from __future__ import annotations

import json
import logging
import mimetypes
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from web.service import (
    BatchScanRunner,
    ReportError,
    ReportStore,
    ScanConflictError,
    ScanRunner,
    ScanValidationError,
    get_scope_policy_snapshot,
    preview_request,
)

log = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_POST_BYTES = 65536

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".ico": "image/x-icon",
}


class ScannerWebServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        report_store: ReportStore,
        scan_runner: ScanRunner,
        batch_runner: BatchScanRunner | None = None,
        project_root: Path | None = None,
    ) -> None:
        self.report_store = report_store
        self.scan_runner = scan_runner
        self.batch_runner = batch_runner or BatchScanRunner(
            output_dir=report_store.output_dir, project_root=project_root
        )
        self.project_root = project_root
        super().__init__(server_address, handler_class)


class ScannerRequestHandler(BaseHTTPRequestHandler):
    server: ScannerWebServer

    def log_message(self, format: str, *args: Any) -> None:
        log.debug("http %s - " + format, self.address_string(), *args)

    def _send_security_headers(self, *, is_api: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
            "base-uri 'self'; frame-ancestors 'none'",
        )
        if is_api:
            self.send_header("Cache-Control", "no-store")

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_security_headers(is_api=True)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(
        self,
        path: Path,
        content_type: str,
        *,
        download_name: str | None = None,
    ) -> None:
        data = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self._send_security_headers(is_api=download_name is not None)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if download_name:
            safe_name = download_name.replace('"', "")
            self.send_header(
                "Content-Disposition", f'attachment; filename="{safe_name}"'
            )
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ScanValidationError("Header Content-Length không hợp lệ.") from exc
        if length < 0 or length > MAX_POST_BYTES:
            raise ScanValidationError("Kích thước yêu cầu vượt quá giới hạn cho phép.")
        raw = self.rfile.read(length)
        if not raw:
            return {}
        def unique_fields(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate JSON key")
                result[key] = value
            return result

        def reject_nonfinite(_value):
            raise ValueError("non-finite JSON number")

        try:
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields,
                              parse_constant=reject_nonfinite)
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise ScanValidationError("Nội dung JSON gửi lên không hợp lệ.") from exc
        if not isinstance(data, dict):
            raise ScanValidationError("Thân yêu cầu phải là đối tượng JSON.")
        return data

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/api/meta":
            self._send_json(
                HTTPStatus.OK, get_scope_policy_snapshot(self.server.project_root)
            )
            return

        if path == "/api/reports":
            reports = self.server.report_store.list_reports()
            self._send_json(
                HTTPStatus.OK,
                {
                    "reports": reports,
                    "output_dir": str(self.server.report_store.output_dir),
                },
            )
            return

        if path == "/api/scan/status":
            self._send_json(HTTPStatus.OK, self.server.scan_runner.get_status())
            return

        if path == "/api/batch/status":
            self._send_json(HTTPStatus.OK, self.server.batch_runner.get_status())
            return

        if path == "/api/reports/diff":
            base_name = (query.get("base") or [""])[0]
            target_name = (query.get("target") or [""])[0]
            try:
                diff = self.server.report_store.diff_reports(base_name, target_name)
                self._send_json(HTTPStatus.OK, diff)
            except ReportError as exc:
                self._send_json(
                    exc.status_code, {"error": str(exc), "code": exc.code}
                )
            return

        if path.startswith("/api/reports/"):
            rest = path[len("/api/reports/") :]
            if rest.endswith("/download"):
                filename = unquote(rest[: -len("/download")])
                fmt = (query.get("format") or ["json"])[0]
                try:
                    file_path, ctype = self.server.report_store.get_download_path(
                        filename, fmt
                    )
                    self._send_file(file_path, ctype, download_name=file_path.name)
                except ReportError as exc:
                    self._send_json(
                        exc.status_code, {"error": str(exc), "code": exc.code}
                    )
                return

            filename = unquote(rest)
            try:
                detail = self.server.report_store.get_report(filename)
                self._send_json(HTTPStatus.OK, detail)
            except ReportError as exc:
                self._send_json(
                    exc.status_code, {"error": str(exc), "code": exc.code}
                )
            return

        if path in ("/", "/index.html"):
            index_file = STATIC_DIR / "index.html"
            self._send_file(index_file, "text/html; charset=utf-8")
            return

        if path.startswith("/static/"):
            rel = unquote(path[len("/static/") :])
            if not rel or "/" in rel or "\\" in rel or ".." in rel:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Đường dẫn tài nguyên tĩnh không hợp lệ.", "code": "bad_path"},
                )
                return
            static_root = STATIC_DIR.resolve()
            target = (static_root / rel).resolve()
            if target.parent != static_root or not target.is_file():
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "Không tìm thấy tài nguyên tĩnh.", "code": "not_found"},
                )
                return
            ctype = _CONTENT_TYPES.get(
                target.suffix.lower(),
                mimetypes.guess_type(str(target))[0] or "application/octet-stream",
            )
            self._send_file(target, ctype)
            return

        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"error": "Không tìm thấy đường dẫn yêu cầu.", "code": "not_found"},
        )

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/request/preview":
            try:
                body = self._read_json_body()
                self._send_json(HTTPStatus.OK, preview_request(body))
            except ScanValidationError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST, {"error": str(exc), "code": exc.code}
                )
            return

        if path == "/api/scan":
            try:
                body = self._read_json_body()
                job = self.server.scan_runner.start(body)
                self._send_json(HTTPStatus.ACCEPTED, job)
            except ScanValidationError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST, {"error": str(exc), "code": exc.code}
                )
            except ScanConflictError as exc:
                self._send_json(
                    HTTPStatus.CONFLICT, {"error": str(exc), "code": "scan_busy"}
                )
            return

        if path == "/api/scan/cancel":
            try:
                job = self.server.scan_runner.cancel()
                self._send_json(HTTPStatus.OK, job)
            except ScanConflictError as exc:
                self._send_json(
                    HTTPStatus.CONFLICT, {"error": str(exc), "code": "no_active_scan"}
                )
            return

        if path == "/api/batch":
            try:
                body = self._read_json_body()
                job = self.server.batch_runner.start(body)
                self._send_json(HTTPStatus.ACCEPTED, job)
            except ScanValidationError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST, {"error": str(exc), "code": exc.code}
                )
            except ScanConflictError as exc:
                self._send_json(
                    HTTPStatus.CONFLICT, {"error": str(exc), "code": "batch_busy"}
                )
            return

        if path == "/api/batch/cancel":
            try:
                job = self.server.batch_runner.cancel()
                self._send_json(HTTPStatus.OK, job)
            except ScanConflictError as exc:
                self._send_json(
                    HTTPStatus.CONFLICT, {"error": str(exc), "code": "no_active_batch"}
                )
            return

        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"error": "Không tìm thấy đường dẫn yêu cầu.", "code": "not_found"},
        )


def create_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    output_dir: Path | str | None = None,
    project_root: Path | str | None = None,
) -> ScannerWebServer:
    store = ReportStore(output_dir=output_dir)
    runner = ScanRunner(output_dir=output_dir, project_root=project_root)
    batch_runner = BatchScanRunner(output_dir=output_dir, project_root=project_root)
    return ScannerWebServer(
        (host, port),
        ScannerRequestHandler,
        report_store=store,
        scan_runner=runner,
        batch_runner=batch_runner,
        project_root=Path(project_root) if project_root else None,
    )
