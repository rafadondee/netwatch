"""Tests for SSH log parsing and alerts.

All log data used here is FICTIONAL (see tests/sample_auth.log).
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from netwatch import database, security

SAMPLE_LOG = Path(__file__).parent / "sample_auth.log"
BRT = timezone(timedelta(hours=-3))
NOW = datetime(2026, 11, 27, 12, 0, tzinfo=BRT)


def test_parse_iso_failed_password():
    line = ("2026-11-27T10:00:01.100000-03:00 lab sshd[1]: "
            "Failed password for root from 203.0.113.10 port 40001 ssh2")
    event = security.parse_line(line, NOW)
    assert event["event_type"] == "FAILED_PASSWORD"
    assert event["username"] == "root"
    assert event["source_ip"] == "203.0.113.10"
    assert event["source_port"] == 40001
    assert datetime.fromisoformat(event["event_time"]) == datetime(2026, 11, 27, 10, 0, 1, tzinfo=BRT)


def test_parse_classic_syslog_format():
    line = "Nov 27 11:15:01 lab sshd[3001]: Failed password for root from 198.51.100.7 port 41001 ssh2"
    event = security.parse_line(line, NOW)
    assert event["source_ip"] == "198.51.100.7"
    assert event["event_time"].startswith("2026-11-27T11:15:01")


def test_classic_format_from_last_year():
    # A December line read on 2 January belongs to the previous year
    line = "Dec 31 23:59:00 lab sshd[1]: Failed password for root from 198.51.100.7 port 1 ssh2"
    january = datetime(2027, 1, 2, 9, 0, tzinfo=BRT)
    assert security.parse_line(line, january)["event_time"].startswith("2026-12-31")


def test_parse_invalid_user_and_ipv6():
    line = "2026-11-27T10:07:00-03:00 lab sshd[1]: Invalid user oracle from 2001:db8::5 port 60001"
    event = security.parse_line(line, NOW)
    assert event["event_type"] == "INVALID_USER"
    assert event["username"] == "oracle"
    assert event["source_ip"] == "2001:db8::5"


def test_parse_journalctl_offset_without_colon():
    line = "2026-11-27T10:00:01-0300 lab sshd-session[9]: Failed password for root from 203.0.113.9 port 1 ssh2"
    assert security.parse_line(line, NOW)["source_ip"] == "203.0.113.9"


def test_ignores_other_lines():
    assert security.parse_line("2026-11-27T10:06:12-03:00 lab sshd[1]: Accepted password for rafa "
                               "from 192.0.2.20 port 50100 ssh2", NOW) is None
    assert security.parse_line("# comment", NOW) is None
    assert security.parse_line("", NOW) is None


def test_read_sample_file_and_count(tmp_path):
    conn = database.connect(tmp_path / "test.db")
    lines, source = security.read_auth_lines(str(SAMPLE_LOG), use_journal=False)
    assert source == str(SAMPLE_LOG)
    found, new = security.collect_events(conn, lines)
    assert found == 13  # 11 FAILED_PASSWORD + 2 INVALID_USER
    assert new == 13
    counts = dict(conn.execute(
        "SELECT event_type, COUNT(*) FROM security_events GROUP BY event_type").fetchall())
    assert counts == {"FAILED_PASSWORD": 11, "INVALID_USER": 2}


def test_reading_twice_does_not_duplicate(tmp_path):
    conn = database.connect(tmp_path / "test.db")
    lines, _ = security.read_auth_lines(str(SAMPLE_LOG), use_journal=False)
    security.collect_events(conn, lines)
    found, new = security.collect_events(conn, lines)
    assert (found, new) == (13, 0)


def test_brute_force_alert_only_for_concentrated_failures(tmp_path):
    conn = database.connect(tmp_path / "test.db")
    summary = security.run_security_scan(conn, str(SAMPLE_LOG), use_journal=False)
    assert summary["alerts"] == 1
    alert = conn.execute("SELECT * FROM alerts").fetchone()
    assert alert["alert_type"] == "SSH_BRUTE_FORCE"
    assert alert["source"] == "203.0.113.10"  # 6 failures in 3 minutes
    # 198.51.100.7 has 3 failures (below threshold) -> no alert
    # Running again must not create the same alert twice
    assert security.run_security_scan(conn, str(SAMPLE_LOG), use_journal=False)["alerts"] == 0


def test_failures_spread_in_time_do_not_alert(tmp_path):
    conn = database.connect(tmp_path / "test.db")
    start = datetime(2026, 11, 27, 8, 0, tzinfo=BRT)
    lines = [
        f"{(start + timedelta(minutes=15 * i)).isoformat()} lab sshd[{i}]: "
        f"Failed password for root from 198.51.100.99 port {i} ssh2"
        for i in range(10)  # 10 failures, one every 15 minutes
    ]
    security.collect_events(conn, lines)
    assert security.detect_brute_force(conn, threshold=5, window_minutes=10) == 0


def test_missing_log_file(tmp_path):
    lines, source = security.read_auth_lines(str(tmp_path / "nope.log"), use_journal=False)
    assert lines == []
    assert "does not exist" in source
