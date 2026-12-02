"""Network checks: TCP connectivity, DNS resolution and HTTP/HTTPS availability.

Every function returns a dict like this:
    {
        "check_type": "DNS",
        "target": "google.com",
        "status": "UP",            # or "DOWN"
        "latency_ms": 12.3,        # time to get the answer
        "detail": "142.250.0.1",   # extra info or the error message
        "checked_at": "2026-11-27T19:05:00-03:00",
    }
"""

import socket
import time

import requests

from netwatch import config
from netwatch.database import now_iso


def _result(check_type, target, status, latency_ms, detail):
    return {
        "check_type": check_type,
        "target": target,
        "status": status,
        "latency_ms": round(latency_ms, 1) if latency_ms is not None else None,
        "detail": detail[:200],  # keep messages short and readable
        "checked_at": now_iso(),
    }


def _elapsed_ms(start):
    # perf_counter is a precise clock made for measuring short durations
    return (time.perf_counter() - start) * 1000


def check_tcp(host, port, timeout=config.TIMEOUT_SECONDS):
    """Try to open a TCP connection (three-way handshake) to host:port."""
    target = f"{host}:{port}"
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return _result("TCP", target, "UP", _elapsed_ms(start), "connection accepted")
    except socket.timeout:
        return _result("TCP", target, "DOWN", _elapsed_ms(start), f"timeout after {timeout}s")
    except ConnectionRefusedError:
        # The host answered, but no program is listening on this port
        return _result("TCP", target, "DOWN", _elapsed_ms(start), "connection refused")
    except OSError as error:
        # e.g. network unreachable, no route to host
        return _result("TCP", target, "DOWN", _elapsed_ms(start), f"error: {error}")


def check_dns(hostname, timeout=config.TIMEOUT_SECONDS):
    """Resolve a hostname to IP addresses using the system resolver.

    Note: getaddrinfo() has no timeout parameter. The system resolver
    (systemd-resolved on Ubuntu) uses its own timeout. We keep the
    argument so all check functions look the same.
    """
    start = time.perf_counter()
    try:
        answers = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        ips = sorted({answer[4][0] for answer in answers})
        return _result("DNS", hostname, "UP", _elapsed_ms(start), ", ".join(ips))
    except socket.gaierror as error:
        # gaierror = "get address info error", e.g. the name does not exist
        return _result("DNS", hostname, "DOWN", _elapsed_ms(start), f"DNS error: {error}")


def check_http(url, timeout=config.TIMEOUT_SECONDS):
    """Send an HTTP GET request and check the status code."""
    start = time.perf_counter()
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=True)
        latency = _elapsed_ms(start)
        if response.status_code < config.HTTP_OK_BELOW:
            return _result("HTTP", url, "UP", latency, f"HTTP {response.status_code}")
        return _result("HTTP", url, "DOWN", latency, f"HTTP {response.status_code}")
    except requests.exceptions.Timeout:
        return _result("HTTP", url, "DOWN", _elapsed_ms(start), f"timeout after {timeout}s")
    except requests.exceptions.SSLError as error:
        return _result("HTTP", url, "DOWN", _elapsed_ms(start), f"SSL error: {error}")
    except requests.exceptions.ConnectionError as error:
        # DNS failure, connection refused, network down...
        return _result("HTTP", url, "DOWN", _elapsed_ms(start), f"connection error: {error}")
    except requests.exceptions.RequestException as error:
        return _result("HTTP", url, "DOWN", _elapsed_ms(start), f"request error: {error}")


def run_all_checks(timeout=config.TIMEOUT_SECONDS):
    """Run every check listed in config.py and return a list of results."""
    results = []
    for item in config.TCP_TARGETS:
        results.append(check_tcp(item["host"], item["port"], timeout))
    for hostname in config.DNS_TARGETS:
        results.append(check_dns(hostname, timeout))
    for url in config.HTTP_TARGETS:
        results.append(check_http(url, timeout))
    return results
