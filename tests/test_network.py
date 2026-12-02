"""Tests for network checks.

These tests are CONTROLLED: they use a small HTTP server that runs on
this computer (127.0.0.1) and reserved names/addresses that never belong
to a real system:
- "netwatch-test.invalid": the .invalid domain never exists (RFC 6761)
- 192.0.2.1: documentation address (RFC 5737), nobody answers there
"""

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from netwatch import network


class FakeServiceHandler(BaseHTTPRequestHandler):
    """Local test server: /ok -> 200, /error -> 500, /slow -> waits 3 s."""

    def do_GET(self):
        if self.path == "/slow":
            time.sleep(3)
        code = 500 if self.path == "/error" else 200
        self.send_response(code)
        self.end_headers()
        self.wfile.write(b"test")

    def log_message(self, *args):  # keep test output clean
        pass


@pytest.fixture(scope="module")
def local_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeServiceHandler)  # port 0 = any free port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", server.server_port
    server.shutdown()


@pytest.fixture(autouse=True)
def no_proxy_for_localhost(monkeypatch):
    # If the computer uses an HTTP proxy, do not send local requests to it
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")


def free_port():
    """Return a port where nothing is listening."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# --- HTTP --------------------------------------------------------------------

def test_http_success(local_server):
    url, _ = local_server
    result = network.check_http(f"{url}/ok", timeout=2)
    assert result["status"] == "UP"
    assert result["detail"] == "HTTP 200"
    assert result["latency_ms"] >= 0


def test_http_server_error_is_down(local_server):
    url, _ = local_server
    result = network.check_http(f"{url}/error", timeout=2)
    assert result["status"] == "DOWN"
    assert result["detail"] == "HTTP 500"


def test_http_timeout(local_server):
    url, _ = local_server
    result = network.check_http(f"{url}/slow", timeout=1)
    assert result["status"] == "DOWN"
    assert "timeout" in result["detail"]


def test_http_service_unavailable():
    result = network.check_http(f"http://127.0.0.1:{free_port()}/", timeout=2)
    assert result["status"] == "DOWN"
    assert "connection error" in result["detail"]


def test_http_dns_failure():
    result = network.check_http("http://netwatch-test.invalid/", timeout=2)
    assert result["status"] == "DOWN"


# --- DNS ---------------------------------------------------------------------

def test_dns_success_localhost():
    result = network.check_dns("localhost")
    assert result["status"] == "UP"
    assert "127.0.0.1" in result["detail"] or "::1" in result["detail"]


def test_dns_failure_invalid_domain():
    result = network.check_dns("netwatch-test.invalid")
    assert result["status"] == "DOWN"
    assert "DNS error" in result["detail"]


# --- TCP connectivity ----------------------------------------------------------

def test_tcp_success(local_server):
    _, port = local_server
    result = network.check_tcp("127.0.0.1", port, timeout=2)
    assert result["status"] == "UP"
    assert result["target"] == f"127.0.0.1:{port}"


def test_tcp_connection_refused():
    result = network.check_tcp("127.0.0.1", free_port(), timeout=2)
    assert result["status"] == "DOWN"
    assert result["detail"] == "connection refused"


def test_tcp_unreachable_or_timeout():
    # 192.0.2.1 is reserved for documentation: we expect a timeout, but some
    # networks answer "unreachable" immediately. Both mean DOWN.
    result = network.check_tcp("192.0.2.1", 9, timeout=1)
    assert result["status"] == "DOWN"
    assert result["latency_ms"] < 3000
