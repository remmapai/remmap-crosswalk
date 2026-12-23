"""Unit tests for SSRF protection in net.py."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from remmap_crosswalk.net import UnsafeURLError, validate_and_resolve_url


class TestNetSSRF(unittest.TestCase):
    def test_rejects_http_scheme(self) -> None:
        with self.assertRaises(UnsafeURLError):
            validate_and_resolve_url("http://remmap.com/threats.json")

    def test_rejects_unlisted_host(self) -> None:
        with self.assertRaises(UnsafeURLError):
            validate_and_resolve_url("https://evil.example.com/data.json")

    def test_rejects_embedded_credentials(self) -> None:
        with self.assertRaises(UnsafeURLError):
            validate_and_resolve_url("https://user:pass@remmap.com/threats.json")

    @patch("remmap_crosswalk.net.socket.getaddrinfo")
    def test_blocks_private_loopback_and_metadata_ips(self, mock_gai) -> None:
        for ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"):
            mock_gai.return_value = [(2, 1, 6, "", (ip, 443))]
            with self.assertRaises(UnsafeURLError):
                validate_and_resolve_url("https://remmap.com/threats.json")

    @patch("remmap_crosswalk.net.socket.getaddrinfo")
    def test_allows_public_ip(self, mock_gai) -> None:
        mock_gai.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]
        host, port, path, pinned = validate_and_resolve_url("https://remmap.com/threats.json")
        self.assertEqual((host, port, path, pinned), ("remmap.com", 443, "/threats.json", "93.184.216.34"))


if __name__ == "__main__":
    unittest.main()
