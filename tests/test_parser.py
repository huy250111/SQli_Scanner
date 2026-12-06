import unittest

import config
from core import parser


class TestParser(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_policy = config.DUPLICATE_PARAM_POLICY
        config.DUPLICATE_PARAM_POLICY = "reject"

    def tearDown(self) -> None:
        config.DUPLICATE_PARAM_POLICY = self._orig_policy

    def test_order_preserved(self) -> None:
        url = "http://10.0.0.1/x?a=1&b=2&c=3"
        _, pairs = parser.split_params(url)
        self.assertEqual(pairs, [("a", "1"), ("b", "2"), ("c", "3")])

    def test_blank_values(self) -> None:
        url = "http://10.0.0.1/x?a=&b=2"
        _, pairs = parser.split_params(url)
        self.assertEqual(pairs, [("a", ""), ("b", "2")])

    def test_allowlist_missing(self) -> None:
        _, pairs = parser.split_params("http://10.0.0.1/x?a=1")
        with self.assertRaises(parser.ParserError):
            parser.validate_allowlist(pairs, ["id"])

    def test_duplicate_reject(self) -> None:
        url = "http://10.0.0.1/x?id=1&name=a&id=2"
        _, pairs = parser.split_params(url)
        with self.assertRaises(parser.ParserError):
            parser.validate_allowlist(pairs, ["id"])

    def test_duplicate_all(self) -> None:
        config.DUPLICATE_PARAM_POLICY = "all"
        url = "http://10.0.0.1/x?id=1&id=2"
        _, pairs = parser.split_params(url)
        parser.validate_allowlist(pairs, ["id"])  # không raise

    def test_set_param_only_allowlisted(self) -> None:
        url = "http://10.0.0.1/x?id=1&Submit=Submit"
        new = parser.set_param(url, "id", "2", ["id"])
        self.assertIn("id=2", new)
        self.assertIn("Submit=Submit", new)
        with self.assertRaises(parser.ParserError):
            parser.set_param(url, "Submit", "HACK", ["id"])

    def test_set_param_rebuild_preserves_extra(self) -> None:
        url = "http://10.0.0.1/x?id=1&name=admin&Submit=Submit"
        new = parser.set_param(url, "id", "9", ["id"])
        self.assertIn("name=admin", new)
        self.assertIn("id=9", new)


if __name__ == "__main__":
    unittest.main()