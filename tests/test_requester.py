import unittest
from unittest import mock

import config
from core.requester import BudgetExhausted, Requester


class TestRequester(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_cidrs = config.ALLOWED_CIDRS
        self._orig_loop = config.ALLOW_LOOPBACK
        config.ALLOWED_CIDRS = ("10.0.0.0/8",)
        config.ALLOW_LOOPBACK = False
        from core import scope
        import ipaddress
        scope._NETWORKS = [ipaddress.ip_network(c, strict=False) for c in config.ALLOWED_CIDRS]

    def tearDown(self) -> None:
        config.ALLOWED_CIDRS = self._orig_cidrs
        config.ALLOW_LOOPBACK = self._orig_loop
        from core import scope
        import ipaddress
        scope._NETWORKS = [ipaddress.ip_network(c, strict=False) for c in config.ALLOWED_CIDRS]

    def _fake_response(self, status=200, text="ok", headers=None):
        resp = mock.Mock()
        resp.status_code = status
        resp.text = text
        resp.headers = headers or {}
        return resp

    def test_budget_exhaustion(self) -> None:
        r = Requester(delay=0.0, timeout=1.0, budget=2)
        fake = self._fake_response()
        with mock.patch.object(r.session, "get", return_value=fake):
            r.get("http://10.0.0.1/")
            r.get("http://10.0.0.1/")
            with self.assertRaises(BudgetExhausted):
                r.get("http://10.0.0.1/")

    def test_out_of_scope_url_rejected(self) -> None:
        r = Requester(delay=0.0, timeout=1.0, budget=5)
        with self.assertRaises(Exception):
            r.get("http://8.8.8.8/")

    def test_login_redirect_detected(self) -> None:
        resp = self._fake_response(
            status=302, headers={"Location": "http://10.0.0.1/login.php"}
        )
        from core.models import HttpResponse
        from unittest import mock as m
        http_resp = HttpResponse(
            url="http://10.0.0.1/x",
            status_code=302,
            headers=resp.headers,
            body="",
            response_length=0,
            response_time=0.01,
            redirect_location="http://10.0.0.1/login.php",
        )
        self.assertTrue(Requester.detect_login_redirect(http_resp))

    def test_retry_disabled(self) -> None:
        r = Requester(delay=0.0, timeout=1.0, budget=5)
        import requests
        with mock.patch.object(
            r.session, "get", side_effect=requests.ConnectionError("boom")
        ) as m:
            resp = r.get("http://10.0.0.1/", retry=False)
            self.assertIsNotNone(resp.error)
            self.assertEqual(m.call_count, 1)

    def test_relative_redirect_location_joined_and_scoped(self) -> None:
        r = Requester(delay=0.0, timeout=1.0, budget=5)
        fake = self._fake_response(
            status=302, text="", headers={"Location": "/login.php"}
        )
        with mock.patch.object(r.session, "get", return_value=fake):
            resp = r.get("http://10.0.0.1/app/index.php")
        self.assertEqual(resp.redirect_location, "http://10.0.0.1/login.php")
        self.assertTrue(Requester.detect_login_redirect(resp))

    def test_redirect_without_location_not_treated_as_login_loss(self) -> None:
        from core.models import HttpResponse

        resp = HttpResponse(
            url="http://10.0.0.1/x",
            status_code=302,
            headers={},
            body="",
            response_length=0,
            response_time=0.01,
            redirect_location=None,
        )
        self.assertFalse(Requester.detect_login_redirect(resp))


if __name__ == "__main__":
    unittest.main()