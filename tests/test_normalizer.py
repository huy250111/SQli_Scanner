import unittest

from analyzer import normalizer


class TestNormalizer(unittest.TestCase):
    def test_csrf_token_stripped(self) -> None:
        html = '<input name="csrf_token" value="abcdef0123456789">'
        out = normalizer.normalize(html)
        self.assertIn("<TOKEN>", out)
        self.assertNotIn("abcdef0123456789", out)

    def test_timestamp_stripped(self) -> None:
        text = "Generated 2024-03-11T14:22:03Z"
        out = normalizer.normalize(text)
        self.assertIn("<TS>", out)

    def test_reflection_stripped(self) -> None:
        body = "You searched for: 1' AND '1'='1"
        out = normalizer.normalize(body, ["1' AND '1'='1"])
        self.assertNotIn("1' AND '1'='1", out)
        self.assertIn("<REFLECT>", out)

    def test_reflection_html_encoded(self) -> None:
        body = "You searched for: 1&#39; AND &#39;1&#39;=&#39;1"
        out = normalizer.normalize(body, ["1' AND '1'='1"])
        self.assertIn("<REFLECT>", out)

    def test_whitespace_collapsed(self) -> None:
        out = normalizer.normalize("a\n\n   b\t\tc")
        self.assertEqual(out, "a b c")


if __name__ == "__main__":
    unittest.main()