"""The bot fetches any URL a Discord user gives it, so it must only reach public addresses."""

from __future__ import annotations

import errno
import gzip
import socket
import tracemalloc
import unittest
from unittest.mock import AsyncMock, Mock, patch

from aiohttp import web

import monitor


def answers(*addresses):
    """Stand in for socket.getaddrinfo and resolve every name to these addresses."""

    def getaddrinfo(host, port, *args, **kwargs):
        return [
            (
                socket.AF_INET6 if ":" in address else socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                (address, port, 0, 0) if ":" in address else (address, port),
            )
            for address in addresses
        ]

    return patch("socket.getaddrinfo", getaddrinfo)


class PublicAddressTests(unittest.TestCase):
    def test_public_addresses_are_accepted(self):
        for address in ("1.1.1.1", "2606:4700:4700::1111", "::ffff:1.1.1.1"):
            with self.subTest(address):
                self.assertTrue(monitor.is_public_address(address))

    def test_other_addresses_are_rejected(self):
        for address in (
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "168.63.129.16",  # Azure platform endpoint
            "169.254.169.254",  # cloud metadata
            "172.16.0.1",
            "192.168.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::127.0.0.1",
            "2002:7f00:1::",
            "fc00::1",
            "fe80::1",
            "fe80::1%eth0",
            "fec0::1",
            "ff02::1",
            # Not addresses as Python writes them, but the system accepts some of them.
            "127.1",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "",
        ):
            with self.subTest(address):
                self.assertFalse(monitor.is_public_address(address))


class PrivateNetworkTests(unittest.IsolatedAsyncioTestCase):
    """Each test runs a server on this computer and checks that nothing reaches it."""

    async def asyncSetUp(self):
        self.requests = []
        self.redirect_to = None

        async def handle(request):
            self.requests.append(request.path)
            if request.path == "/redirect":
                return web.Response(status=302, headers={"Location": self.redirect_to})
            return web.Response(text="internal")

        app = web.Application()
        app.router.add_get("/{path:.*}", handle)
        runner = web.AppRunner(app)
        await runner.setup()
        self.addAsyncCleanup(runner.cleanup)
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        try:
            await web.TCPSite(runner, "::1", self.port).start()
        except OSError:
            pass  # no IPv6 on this computer

    async def assert_blocked(self, url):
        result = await monitor.check_http(url)
        self.assertFalse(result["reachable"], result)
        # aiohttp itself refuses short and decimal forms such as 127.1.
        self.assertRegex(
            result["detail"], "not a public network address|not a canonical IPv4 address"
        )

    async def test_server_is_reachable_without_the_check(self):
        with patch("monitor.is_public_address", return_value=True):
            result = await monitor.check_http(f"http://127.0.0.1:{self.port}/")
        self.assertEqual(result["status"], 200)
        self.assertEqual(self.requests, ["/"])

    async def test_addresses_in_the_url_are_blocked(self):
        for host in (
            "127.0.0.1",
            "127.1",
            "2130706433",
            "017700000001",
            "0",
            "0.0.0.0",
            "[::1]",
            "[::1%25lo]",
            "[::ffff:127.0.0.1]",
            "[::ffff:7f00:1]",
            "127。0。0。1",
            "①②⑦.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
        ):
            with self.subTest(host):
                await self.assert_blocked(f"http://{host}:{self.port}/")
        self.assertEqual(self.requests, [])

    async def test_hostname_that_resolves_to_a_private_address_is_blocked(self):
        for address in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            with self.subTest(address), answers(address):
                await self.assert_blocked(f"http://site.example:{self.port}/")
        self.assertEqual(self.requests, [])

    async def test_redirect_to_a_private_address_is_blocked(self):
        check = monitor.is_public_address
        for target in ("127.0.0.1", "2130706433", "[::1]", "other.example"):
            self.requests.clear()
            self.redirect_to = f"http://{target}:{self.port}/secret"
            # Let the first connection through, so this server can play the public site.
            first = iter([True])
            with (
                self.subTest(target),
                answers("127.0.0.1"),
                patch(
                    "monitor.is_public_address",
                    lambda value: next(first, False) or check(value),
                ),
            ):
                await self.assert_blocked(f"http://site.example:{self.port}/redirect")
                self.assertEqual(self.requests, ["/redirect"])

    async def test_certificate_check_is_blocked_too(self):
        for host in ("127.0.0.1", "127.1", "::1", "169.254.169.254"):
            with self.subTest(host):
                result = await monitor.check_tls(host, self.port)
                self.assertEqual(result["error"], "PermissionError", result)
        with answers("1.1.1.1", "127.0.0.1"):
            result = await monitor.check_tls("site.example", self.port)
        self.assertEqual(result["error"], "PermissionError", result)


class PageSizeTests(unittest.IsolatedAsyncioTestCase):
    async def test_small_download_that_expands_a_lot_does_not_fill_memory(self):
        megabyte = 1024 * 1024
        page = gzip.compress(bytes(200 * megabyte))

        async def handle(request):
            return web.Response(body=page, headers={"Content-Encoding": "gzip"})

        app = web.Application()
        app.router.add_get("/", handle)
        runner = web.AppRunner(app)
        await runner.setup()
        self.addAsyncCleanup(runner.cleanup)
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]

        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        with patch("monitor.is_public_address", return_value=True):
            result = await monitor.check_http(f"http://127.0.0.1:{port}/")
        _, peak = tracemalloc.get_traced_memory()
        self.assertEqual(result["body_bytes_sampled"], 5 * megabyte, result)
        self.assertTrue(result["body_truncated"])
        self.assertLess(peak, 50 * megabyte)


class CertificateCheckTests(unittest.IsolatedAsyncioTestCase):
    async def test_next_address_is_tried_when_the_first_has_no_route(self):
        tried = []

        async def open_connection(address, *args, **kwargs):
            tried.append(address)
            if ":" in address:
                raise OSError(errno.ENETUNREACH, "Network is unreachable")
            return Mock(), Mock(wait_closed=AsyncMock())

        with (
            answers("2606:4700::1", "93.184.215.14"),
            patch("asyncio.open_connection", open_connection),
            patch("monitor.certificate_details", return_value={}),
        ):
            result = await monitor.check_tls("site.example")
        self.assertEqual(result, {"valid": True})
        self.assertEqual(tried, ["2606:4700::1", "93.184.215.14"])


if __name__ == "__main__":
    unittest.main()
