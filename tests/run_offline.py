"""Run unittest with outbound sockets/DNS disabled except self-created loopback.

Usage: python3 -B -m tests.run_offline [test.module ...]
The full suite uses loopback sockets; this runner guarantees no external DNS
or non-loopback TCP connection is made by the tests it executes.
"""
from __future__ import annotations

import ipaddress
import socket
import sys
import unittest
from unittest.mock import patch


def main() -> int:
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_dns = socket.getaddrinfo

    def local(host):
        if host in (None, 'localhost', b'localhost'):
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except (ValueError, TypeError):
            return False

    def connect(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6) and not local(address[0]):
            raise RuntimeError('Offline test guard blocked a non-loopback connection')
        return original_connect(sock, address)

    def connect_ex(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6) and not local(address[0]):
            raise RuntimeError('Offline test guard blocked a non-loopback connection')
        return original_connect_ex(sock, address)

    def dns(host, *args, **kwargs):
        if not local(host):
            raise socket.gaierror(socket.EAI_NONAME, 'External DNS disabled by offline test runner')
        return original_dns(host, *args, **kwargs)

    names = sys.argv[1:]
    suite = (unittest.defaultTestLoader.loadTestsFromNames(names) if names
             else unittest.defaultTestLoader.discover('tests'))
    with patch.object(socket.socket, 'connect', connect), \
         patch.object(socket.socket, 'connect_ex', connect_ex), \
         patch.object(socket, 'getaddrinfo', dns):
        print('Network guard: loopback only, external DNS disabled', flush=True)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(main())
