"""Endpoint dispatch helpers for the local SQLi_Scanner lab server."""

from __future__ import annotations

import hashlib
import json
from email import policy
from email.parser import BytesParser
from typing import Any
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit

from lab.db import LabDatabase

CSRF_TOKEN = "lab_csrf_token_01"
FORM_HTML = (
    '<!doctype html><html><body><form method="POST" action="/lab/form">'
    f'<input type="hidden" name="user_token" value="{CSRF_TOKEN}">'
    '<input name="id" value="1"><button type="submit">Check</button>'
    "</form></body></html>"
)


def _csrf_rotate_html(token: str) -> bytes:
    return (
        '<!doctype html><html><body><form method="POST" action="/lab/csrf-rotate">'
        f'<input type="hidden" name="user_token" value="{token}">'
        '<input name="id" value="1"><button type="submit">Check</button>'
        "</form></body></html>"
    ).encode("utf-8")


def _parse_cookie_header(raw_cookie: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in raw_cookie.split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        key = name.strip()
        if key:
            cookies[key] = value.strip()
    return cookies


def dispatch_get(db: LabDatabase, path_query: str, headers: Any) -> tuple[int, str, bytes]:
    parsed = urlsplit(path_query)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    if parsed.path == "/":
        body = json.dumps({"lab": "SQLi_Scanner local lab", "endpoints": [
            "GET /lab/query?id=1", "GET /lab/safe?id=1", "GET /lab/juiceshop?q=apple",
            "GET /lab/header", "GET/POST /lab/form", "POST /lab/json/nested",
            "POST /lab/json/array", "POST /lab/multipart",
            "GET/POST /lab/csrf-rotate", "GET /lab/cookie",
            "GET /lab/users/<id>/profile", "GET /lab/timing?id=1",
        ]}).encode()
        return 200, "application/json", body
    if parsed.path == "/lab/query":
        return _json_result(*db.query_user_vuln((qs.get("id") or ["1"])[0]))
    if parsed.path == "/lab/safe":
        return _json_result(*db.query_user_safe((qs.get("id") or ["1"])[0]))
    if parsed.path == "/lab/juiceshop":
        return _json_result(*db.query_product_paren2((qs.get("q") or ["apple"])[0]))
    if parsed.path == "/lab/header":
        return _json_result(*db.query_user_vuln(headers.get("X-Client-Id", "1")))
    if parsed.path == "/lab/form":
        return 200, "text/html; charset=utf-8", FORM_HTML.encode()
    if parsed.path == "/lab/csrf-rotate":
        return 200, "text/html; charset=utf-8", _csrf_rotate_html(db.issue_csrf_token())
    if parsed.path == "/lab/cookie":
        cookies = _parse_cookie_header(headers.get("Cookie", ""))
        return _json_result(*db.query_user_vuln(cookies.get("pref_id", "1")))
    if parsed.path == "/lab/timing":
        db.query_timing_blind((qs.get("id") or ["1"])[0])
        return 200, "application/json", b'{"status":"ok"}'
    segments = [seg for seg in parsed.path.split("/") if seg]
    if (
        len(segments) == 4
        and segments[0] == "lab"
        and segments[1] == "users"
        and segments[3] == "profile"
    ):
        return _json_result(*db.query_user_vuln(unquote(segments[2])))
    return 404, "application/json", b'{"error":"not_found"}'


def dispatch_post(
    db: LabDatabase, path: str, content_type: str, body: bytes
) -> tuple[int, str, bytes]:
    if path == "/lab/form":
        fields = dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))
        if fields.get("user_token") != CSRF_TOKEN:
            return 403, "application/json", b'{"error":"invalid_csrf"}'
        return _json_result(*db.query_user_vuln(fields.get("id", "1")))
    if path == "/lab/csrf-rotate":
        fields = dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))
        if not db.consume_csrf_token(fields.get("user_token", "")):
            return 403, "application/json", b'{"error":"invalid_csrf"}'
        return _json_result(*db.query_user_vuln(fields.get("id", "1")))
    if path == "/lab/json/nested":
        data = json.loads(body.decode("utf-8"))
        raw_id = str(data["users"][0]["id"])
        return _json_result(*db.query_user_vuln(raw_id))
    if path == "/lab/json/array":
        data = json.loads(body.decode("utf-8"))
        raw_id = str(data[0]["id"])
        return _json_result(*db.query_user_vuln(raw_id))
    if path == "/lab/multipart":
        return _handle_multipart(db, content_type, body)
    return 404, "application/json", b'{"error":"not_found"}'


def _handle_multipart(db: LabDatabase, content_type: str, body: bytes) -> tuple[int, str, bytes]:
    wire = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode() + body
    msg = BytesParser(policy=policy.default).parsebytes(wire)
    raw_id = "1"
    file_hashes: dict[str, str] = {}
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition") or ""
        payload = part.get_payload(decode=True) or b""
        if part.get_filename() is not None:
            file_hashes[name] = hashlib.sha256(payload).hexdigest()
        elif name == "id":
            raw_id = payload.decode("utf-8", "replace")
    rows, err = db.query_user_vuln(raw_id)
    if err:
        return 500, "application/json", json.dumps({"error": err, "files": file_hashes}).encode()
    return 200, "application/json", json.dumps({"data": rows, "files": file_hashes}).encode()


def _json_result(rows: list[dict[str, Any]], err: str | None) -> tuple[int, str, bytes]:
    if err:
        return 500, "application/json", json.dumps({"error": err}).encode()
    return 200, "application/json", json.dumps({"data": rows}).encode()
