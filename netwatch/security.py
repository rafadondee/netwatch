"""Basic SSH security monitoring (READ-ONLY).

NetWatch only READS authentication logs. It never changes system
settings, never blocks IP addresses and never runs security actions.

Log lines that NetWatch understands (examples with fictional IPs):

  Classic syslog format:
  Nov 27 10:15:01 server sshd[1234]: Failed password for root from 203.0.113.10 port 51234 ssh2

  ISO format (rsyslog on recent Ubuntu versions):
  2026-11-27T10:15:01.123456-03:00 server sshd[1234]: Invalid user admin from 203.0.113.10 port 51234
"""

import re
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

from netwatch import config, database

# --- Regular expressions --------------------------------------------------
# A regular expression (regex) is a pattern used to find text.
# (?P<name>...) gives a name to a part of the match, so we can read it later.

ISO_TIME = r"(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)"
SYSLOG_TIME = r"(?P<syslog>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})"
HEADER = rf"^(?:{ISO_TIME}|{SYSLOG_TIME})\s+\S+\s+sshd(?:-session)?\[\d+\]:\s+"

FAILED_PASSWORD = re.compile(
    HEADER + r"Failed password for (?:invalid user )?(?P<user>\S*) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)"
)
INVALID_USER = re.compile(
    HEADER + r"Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F.:]+)(?: port (?P<port>\d+))?"
)

PATTERNS = [("FAILED_PASSWORD", FAILED_PASSWORD), ("INVALID_USER", INVALID_USER)]


def parse_time(match, now=None):
    """Convert the time found in the log to an ISO string with timezone."""
    now = now or datetime.now().astimezone()
    if match.group("iso"):
        value = datetime.fromisoformat(match.group("iso").replace("Z", "+00:00"))
        if value.tzinfo is None:
            value = value.astimezone()  # assume local time
        return value.astimezone().isoformat(timespec="seconds")

    # Classic syslog has no year. We use the current year; if the date is in
    # the future (e.g. a December log read in January), it is from last year.
    text = " ".join(match.group("syslog").split())  # "Nov  7" -> "Nov 7"
    value = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
    value = value.replace(tzinfo=now.tzinfo)
    if value > now + timedelta(days=1):
        value = value.replace(year=now.year - 1)
    return value.isoformat(timespec="seconds")


def parse_line(line, now=None):
    """Return an event dict if the line is an SSH failure, otherwise None."""
    line = line.strip()
    for event_type, pattern in PATTERNS:
        match = pattern.search(line)
        if match:
            port = match.group("port")
            return {
                "event_time": parse_time(match, now),
                "event_type": event_type,
                "username": match.group("user") or None,
                "source_ip": match.group("ip"),
                "source_port": int(port) if port else None,
                "raw_line": line,
            }
    return None


def read_auth_lines(log_path=config.AUTH_LOG_PATH, use_journal=True):
    """Read authentication log lines.

    Returns (lines, source_description). Raises PermissionError when the
    user cannot read the log (on Ubuntu the user must be in the 'adm' group).
    """
    path = Path(log_path)
    if path.exists():
        with path.open(encoding="utf-8", errors="replace") as log_file:
            return log_file.readlines(), str(path)

    if use_journal:
        # Fallback for systems without rsyslog: read SSH messages from the
        # systemd journal. "-o short-iso" prints ISO times. Read-only command.
        command = [
            "journalctl", "--no-pager", "-q", "-o", "short-iso",
            "_COMM=sshd", "+", "_COMM=sshd-session",
            "--since", config.JOURNAL_SINCE,
        ]
        try:
            output = subprocess.run(
                command, capture_output=True, text=True, timeout=30, check=False
            )
            return output.stdout.splitlines(), "journalctl (sshd)"
        except FileNotFoundError:
            pass

    return [], f"no log found ({log_path} does not exist)"


def collect_events(conn, lines):
    """Parse log lines and save new events. Returns (found, new)."""
    found = new = 0
    for line in lines:
        event = parse_line(line)
        if event:
            found += 1
            if database.save_security_event(conn, event):
                new += 1
    return found, new


def detect_brute_force(
    conn,
    threshold=config.FAILED_LOGIN_THRESHOLD,
    window_minutes=config.FAILED_LOGIN_WINDOW_MINUTES,
):
    """Create an alert when one IP has >= threshold failed passwords
    inside a time window. Returns the number of NEW alerts."""
    window = timedelta(minutes=window_minutes)

    # Group event times by IP address
    times_by_ip = {}
    for row in database.failed_password_events(conn):
        moment = datetime.fromisoformat(row["event_time"])
        times_by_ip.setdefault(row["source_ip"], []).append(moment)

    new_alerts = 0
    for ip, times in times_by_ip.items():
        times.sort()
        start = 0
        # Sliding window: for each event, look at the events after it
        while start < len(times):
            end = start
            while end < len(times) and times[end] - times[start] <= window:
                end += 1
            count = end - start
            if count >= threshold:
                first = times[start].isoformat(timespec="seconds")
                message = (
                    f"{count} failed SSH passwords from {ip} in {window_minutes} min "
                    f"(starting {first})"
                )
                key = f"SSH_BRUTE_FORCE|{ip}|{first}"
                if database.save_alert(conn, "SSH_BRUTE_FORCE", "HIGH", ip, message, key):
                    new_alerts += 1
                start = end  # skip events already covered by this alert
            else:
                start += 1
    return new_alerts


def run_security_scan(conn, log_path=config.AUTH_LOG_PATH, use_journal=True):
    """Read logs, save events and create alerts. Returns a summary dict."""
    try:
        lines, source = read_auth_lines(log_path, use_journal)
    except PermissionError:
        return {
            "source": log_path,
            "error": "permission denied: add your user to the 'adm' group to read this log",
            "lines": 0, "found": 0, "new": 0, "alerts": 0,
        }
    found, new = collect_events(conn, lines)
    alerts = detect_brute_force(conn)
    return {"source": source, "error": None, "lines": len(lines),
            "found": found, "new": new, "alerts": alerts}
