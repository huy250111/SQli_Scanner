"""API envelope parsing errors remain structured before any target operation."""
from __future__ import annotations

import io
import unittest
from unittest import mock

from web.server import ScannerRequestHandler
from web.service import ScanValidationError


class TestApiEnvelopeErrors(unittest.TestCase):
    def handler(self, raw):
        handler = ScannerRequestHandler.__new__(ScannerRequestHandler)
        handler.headers = {'Content-Length': str(len(raw))}
        handler.rfile = io.BytesIO(raw)
        return handler

    def test_json_runtime_depth_and_integer_limit_errors_are_validation_errors(self):
        # Python versions differ in JSON recursion handling. Model both documented
        # parser failure types without allocating a huge user-controlled tree.
        for error in (RecursionError('depth sentinel'), ValueError('integer sentinel')):
            with self.subTest(kind=type(error).__name__):
                with mock.patch('web.server.json.loads', side_effect=error), \
                        self.assertRaises(ScanValidationError) as caught:
                    self.handler(b'{}')._read_json_body()
                self.assertNotIn('sentinel', str(caught.exception))

    def test_preview_target_errors_are_translated_to_validation(self):
        from core.target import TargetError
        from web.service import preview_request
        with mock.patch('web.service.preview_template', side_effect=TargetError('invalid preview URL')):
            with self.assertRaises(ScanValidationError):
                preview_request({'url': 'http://127.0.0.1/x?id=1'})

    def test_api_rejects_duplicate_json_keys_instead_of_dropping_body_values(self):
        with self.assertRaises(ScanValidationError):
            self.handler(b'{"json_data":{"id":1,"id":2}}')._read_json_body()


if __name__ == '__main__':
    unittest.main()
