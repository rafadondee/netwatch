"""Tests for SQLite storage and service alerts. Uses a temporary database."""

from netwatch import database, monitor


def fake_check(status, target="https://example.test", detail="HTTP 200"):
    # FICTIONAL result (no real request is made)
    return {"check_type": "HTTP", "target": target, "status": status,
            "latency_ms": 42.0, "detail": detail, "checked_at": database.now_iso()}


def test_tables_are_created(tmp_path):
    conn = database.connect(tmp_path / "test.db")
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"checks", "security_events", "alerts"} <= tables


def test_save_and_read_check(tmp_path):
    conn = database.connect(tmp_path / "test.db")
    database.save_check(conn, fake_check("UP"))
    row = conn.execute("SELECT * FROM checks").fetchone()
    assert row["status"] == "UP"
    assert row["latency_ms"] == 42.0
    assert database.last_status(conn, "https://example.test", "HTTP") == "UP"


def test_data_survives_reconnect(tmp_path):
    path = tmp_path / "test.db"
    conn = database.connect(path)
    database.save_check(conn, fake_check("DOWN", detail="HTTP 503"))
    conn.close()
    conn = database.connect(path)
    assert conn.execute("SELECT COUNT(*) FROM checks").fetchone()[0] == 1


def test_duplicate_alert_is_ignored(tmp_path):
    conn = database.connect(tmp_path / "test.db")
    assert database.save_alert(conn, "TEST", "WARNING", "x", "msg", "key-1") is True
    assert database.save_alert(conn, "TEST", "WARNING", "x", "msg", "key-1") is False


def test_service_down_alert_only_on_state_change(tmp_path):
    conn = database.connect(tmp_path / "test.db")
    assert monitor.check_and_alert(conn, fake_check("UP")) is False
    assert monitor.check_and_alert(conn, fake_check("DOWN", detail="HTTP 503")) is True
    # Still down: no new alert (avoids one alert per minute)
    assert monitor.check_and_alert(conn, fake_check("DOWN", detail="HTTP 503")) is False
    assert monitor.check_and_alert(conn, fake_check("UP")) is False
    # Down again after recovery: new alert
    assert monitor.check_and_alert(conn, fake_check("DOWN", detail="timeout")) is True
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 2
