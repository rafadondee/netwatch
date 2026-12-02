"""NetWatch settings.

Edit this file to choose what NetWatch monitors.
Only monitor systems that you own or public services that are meant
to be used (like public DNS servers). Do not scan third-party systems.
"""

from pathlib import Path

# Project root folder (the folder that contains dashboard.py)
BASE_DIR = Path(__file__).resolve().parent.parent

# SQLite database file
DB_PATH = BASE_DIR / "data" / "netwatch.db"

# --- Network checks -------------------------------------------------------

# Connectivity: NetWatch opens a TCP connection to IP:port.
# (ICMP ping needs root privileges, a TCP connection does not.)
TCP_TARGETS = [
    {"name": "Google DNS", "host": "8.8.8.8", "port": 53},
    {"name": "Cloudflare DNS", "host": "1.1.1.1", "port": 53},
]

# DNS: NetWatch asks the system resolver to translate these names to IPs.
DNS_TARGETS = [
    "google.com",
    "github.com",
    "ima.sc.gov.br",
]

# HTTP/HTTPS: NetWatch sends a GET request and checks the status code.
HTTP_TARGETS = [
    "https://www.google.com",
    "https://github.com",
    "https://www.ima.sc.gov.br",
]

# Seconds to wait before a check is marked as DOWN (timeout)
TIMEOUT_SECONDS = 5

# HTTP status codes below this value are considered UP (2xx and 3xx)
HTTP_OK_BELOW = 400

# --- Security (SSH authentication logs) ----------------------------------

# Main log file on Ubuntu/Debian (exists when rsyslog is installed).
# If it does not exist, NetWatch tries `journalctl` (read-only).
AUTH_LOG_PATH = "/var/log/auth.log"

# Alert rule: N failed SSH passwords from the same IP inside a time window
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_MINUTES = 10

# How many days of journal history to read when auth.log is missing
JOURNAL_SINCE = "7 days ago"

# --- Monitor loop ---------------------------------------------------------

# Seconds between two monitoring cycles (when running in loop mode)
INTERVAL_SECONDS = 60
