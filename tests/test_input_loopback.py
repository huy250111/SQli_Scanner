"""Real HTTP transport checks against a self-created loopback fixture only."""
from __future__ import annotations

import hashlib
import json
import threading
import unittest
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import config
from checks import error_check
from core import baseline as baseline_mod
from core.http_import import parse_http_request
from core.intake import build_template
from core.requester import BudgetExhausted, Requester
from core.target import parse_point, send_built, validate_template_for_points


class TestInputLoopback(unittest.TestCase):
    def setUp(self):
        self.received = []
        captured = self.received

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
                captured.append((self.headers.get('Content-Type', ''), body))
                response = b'{"ok":true}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(response)))
                self.end_headers()
                self.wfile.write(response)

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.allow_loopback = mock.patch.object(config, 'ALLOW_LOOPBACK', True)
        self.allow_ports = mock.patch.object(config, 'ALLOWED_PORTS', (*config.ALLOWED_PORTS, self.port))
        self.allow_loopback.start()
        self.allow_ports.start()
        self.addCleanup(self.allow_loopback.stop)
        self.addCleanup(self.allow_ports.stop)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join, 2)
        self.addCleanup(self.server.shutdown)
        self.url = f'http://127.0.0.1:{self.port}/fixture'

    def test_nested_root_array_is_sent_as_json_without_source_mutation(self):
        source = [{'id': 7, 'active': False, 'empty': None}]
        template = build_template({'url': self.url, 'method': 'POST', 'json_data': source})
        point = parse_point('jsonptr:/0/id')
        validate_template_for_points(self.url, [point], template)
        requester = Requester(delay=0, timeout=1, budget=2)
        self.addCleanup(requester.session.close)
        send_built(requester, template.build())
        send_built(requester, template.build(point, 'changed'))
        with self.assertRaises(BudgetExhausted):
            send_built(requester, template.build(point, 'not-sent'))
        self.assertEqual(len(self.received), 2)
        self.assertEqual(json.loads(self.received[0][1]), source)
        self.assertEqual(json.loads(self.received[1][1]), [{'id': 'changed', 'active': False, 'empty': None}])
        self.assertEqual(template.json_body, source)
        self.assertEqual(source[0]['id'], 7)

    def test_import_baseline_and_check_preserve_interleaved_binary_file(self):
        binary = b'\x00\xfffixture\r\nline\x80'
        boundary = b'fixture-boundary'
        body = (b'--' + boundary + b'\r\nContent-Disposition: form-data; name="id"\r\n\r\n1\r\n'
                b'--' + boundary + b'\r\nContent-Disposition: form-data; name="attachment"; filename="fixture.bin"\r\n'
                b'Content-Type: application/octet-stream\r\n\r\n' + binary + b'\r\n'
                b'--' + boundary + b'\r\nContent-Disposition: form-data; name="after"\r\n\r\n\r\n'
                b'--' + boundary + b'--\r\n')
        raw = (f'POST /fixture HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n'
               f'Content-Type: multipart/form-data; boundary={boundary.decode()}\r\n'
               f'Content-Length: {len(body)}\r\n\r\n').encode() + body
        template = parse_http_request(raw, scheme='http')
        point = parse_point('multipart:id')
        validate_template_for_points(self.url, [point], template)
        requester = Requester(delay=0, timeout=1, budget=40)
        self.addCleanup(requester.session.close)
        baseline = baseline_mod.collect(self.url, requester, template=template)
        observations = error_check.run(self.url, point.label, [point.label], baseline,
                                       requester, template=template, context='single_quote')
        self.assertGreater(len(observations), 0)
        self.assertEqual(len(self.received), config.BASELINE_SAMPLES + len(observations))
        expected_hash = hashlib.sha256(binary).digest()
        values = []
        for content_type, encoded in self.received:
            message = BytesParser(policy=policy.default).parsebytes(
                f'Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n'.encode() + encoded)
            parts = list(message.iter_parts())
            self.assertEqual([p.get_param('name', header='content-disposition') for p in parts],
                             ['id', 'attachment', 'after'])
            self.assertEqual(hashlib.sha256(parts[1].get_payload(decode=True)).digest(), expected_hash)
            self.assertEqual(parts[1].get_filename(), 'fixture.bin')
            self.assertEqual(parts[2].get_payload(decode=True), b'')
            values.append(parts[0].get_payload(decode=True))
        self.assertEqual(values[:config.BASELINE_SAMPLES], [b'1'] * config.BASELINE_SAMPLES)
        self.assertTrue(any(value != b'1' for value in values[config.BASELINE_SAMPLES:]))
        self.assertEqual(template.multipart_parts[0].content, b'1')
        self.assertEqual(template.multipart_parts[1].content, binary)


if __name__ == '__main__':
    unittest.main()
