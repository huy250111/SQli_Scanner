import ipaddress
import socket
import unittest
from unittest import mock

import config
from core import scope


def _restore_networks() -> None:
    scope._NETWORKS = [ipaddress.ip_network(c, strict=False) for c in config.ALLOWED_CIDRS]


class TestScope(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_cidrs = config.ALLOWED_CIDRS
        self._orig_loop = config.ALLOW_LOOPBACK
        config.ALLOWED_CIDRS = ("10.0.0.0/8",)
        config.ALLOW_LOOPBACK = False
        _restore_networks()

    def tearDown(self) -> None:
        config.ALLOWED_CIDRS = self._orig_cidrs
        config.ALLOW_LOOPBACK = self._orig_loop
        _restore_networks()

    def test_literal_ip_in_range(self) -> None:
        scope.validate_url("http://10.1.2.3:8080/")

    def test_literal_ip_out_of_range(self) -> None:
        with self.assertRaises(scope.ScopeError):
            scope.validate_url("http://8.8.8.8/")

    def test_bad_scheme(self) -> None:
        with self.assertRaises(scope.ScopeError):
            scope.validate_url("ftp://10.1.2.3/")

    def test_bad_port(self) -> None:
        with self.assertRaises(scope.ScopeError):
            scope.validate_url("http://10.1.2.3:22/")

    def test_loopback_denied(self) -> None:
        with self.assertRaises(scope.ScopeError):
            scope.validate_url("http://127.0.0.1/")

    def test_loopback_allowed(self) -> None:
        config.ALLOW_LOOPBACK = True
        scope.validate_url("http://127.0.0.1/")

    def test_hostname_resolution_in_range(self) -> None:
        mock_infos = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.5", 0))
        ]
        with mock.patch("socket.getaddrinfo", return_value=mock_infos):
            scope.validate_url("http://dvwa.local/")

    def test_hostname_resolution_out_of_range(self) -> None:
        mock_infos = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 0))
        ]
        with mock.patch("socket.getaddrinfo", return_value=mock_infos):
            with self.assertRaises(scope.ScopeError):
                scope.validate_url("http://evil.local/")

    def test_redirect_out_of_scope(self) -> None:
        with self.assertRaises(scope.ScopeError):
            scope.validate_redirect("http://8.8.8.8/")

    def test_relative_redirect_validated_with_base_url(self) -> None:
        scope.validate_redirect("/login.php", base_url="http://10.0.0.1/app/")
        with self.assertRaises(scope.ScopeError):
            scope.validate_redirect("//8.8.8.8/x", base_url="http://10.0.0.1/app/")

    def test_allowed_hosts_enforced_for_literal_ip(self) -> None:
        original = config.ALLOWED_HOSTS
        config.ALLOWED_HOSTS = ("10.0.0.5",)
        try:
            scope.validate_url("http://10.0.0.5/")
            with self.assertRaises(scope.ScopeError):
                scope.validate_url("http://10.0.0.6/")
        finally:
            config.ALLOWED_HOSTS = original


if __name__ == "__main__":
    unittest.main()