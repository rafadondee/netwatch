# NetWatch — Lightweight Infrastructure & Security Monitoring

## Project Overview

NetWatch is a small monitoring tool written in Python. It checks if network
services are working, saves the results in a SQLite database and reads Linux
authentication logs to find failed SSH logins. A Streamlit dashboard shows
everything on one page.

This is a portfolio and study project. It is simple on purpose, so every part
is easy to read and understand.

## Problem Statement

Small teams often find out that a service is down only when a user complains.
Failed SSH logins (for example, password-guessing attacks) also stay hidden
inside log files that nobody reads.

NetWatch answers simple questions:

- Can I reach this IP address?
- Does this domain name resolve (DNS)?
- Does this website answer (HTTP/HTTPS)? How fast?
- When did a service fail?
- Is someone trying many wrong SSH passwords on my server?

## Features

**Network monitoring**

- TCP connectivity test to an IP address and port (for example `8.8.8.8:53`)
- DNS resolution test (domain name → IP addresses)
- HTTP/HTTPS availability test (status code 2xx/3xx = UP)
- Response time (latency) in milliseconds for every check
- Failures are saved with the error message (timeout, DNS error, HTTP 500...)
- `SERVICE_DOWN` alert when a service changes from UP to DOWN

**Basic security monitoring (read-only)**

- Reads `/var/log/auth.log`. If the file does not exist, it reads the
  systemd journal with `journalctl` (SSH messages only)
- Finds `Failed password` and `Invalid user` SSH messages
- Saves date and time, user name, source IP and port
- Counts events by IP address
- `SSH_BRUTE_FORCE` alert when one IP has **5 or more failed passwords in
  10 minutes** (you can change this in `netwatch/config.py`)
- NetWatch **never** blocks IPs or changes system settings. It only reads.

**Storage:** SQLite database with three tables: `checks`, `security_events`, `alerts`.

**Dashboard:** general status, UP/DOWN services, latency chart, incident
history, SSH events and alerts. It has a "Run checks now" button.

## Technologies

| Technology | Use |
|---|---|
| Python 3.12 | Main language |
| `socket` (standard library) | TCP connection test and DNS resolution |
| `requests` | HTTP/HTTPS checks |
| `re` (standard library) | Regular expressions to read log lines |
| `sqlite3` (standard library) | Database |
| Streamlit | Web dashboard |
| pytest | Automated tests |

## Architecture

```
               netwatch/config.py  (targets and limits)
                        │
  python -m netwatch.monitor  (command line runner)
        │                         │
        ▼                         ▼
 netwatch/network.py       netwatch/security.py
 TCP · DNS · HTTP          auth.log / journalctl → SSH events → alerts
        │                         │
        └──────────┬──────────────┘
                   ▼
          netwatch/database.py  →  data/netwatch.db (SQLite)
                   ▲
          dashboard.py (Streamlit, reads the database)
```

Project files:

```
netwatch/
├── netwatch/
│   ├── config.py      # what to monitor, timeouts, alert rules
│   ├── database.py    # SQLite tables and queries
│   ├── network.py     # TCP, DNS and HTTP checks
│   ├── security.py    # SSH log parser and brute-force alerts
│   └── monitor.py     # command line runner
├── dashboard.py       # Streamlit dashboard
├── tests/             # pytest tests + FICTIONAL sample log
├── data/              # netwatch.db is created here
├── requirements.txt
└── README.md
```

**Some technical decisions**

- **TCP instead of ping.** Ping uses ICMP and needs root privileges
  (raw sockets) in Python. A TCP connection works as a normal user. If
  `8.8.8.8:53` accepts the connection, the network path to that IP works.
- **Alerts only on state change.** If a site is down for one hour, you get
  one `SERVICE_DOWN` alert, not sixty.
- **No duplicated log events.** The log is read again in every cycle, so each
  log line is saved only once (`UNIQUE` column + `INSERT OR IGNORE`).

## Installation

Tested on Ubuntu with Python 3.12.

```bash
# 1. Check Python and install venv support (only if missing - asks for sudo)
python3 --version
sudo apt install python3-venv

# 2. Enter the project folder and create a virtual environment
cd netwatch
python3 -m venv .venv
source .venv/bin/activate

# 3. Install the dependencies
pip install -r requirements.txt
```

**Permission to read logs.** On Ubuntu, `/var/log/auth.log` can be read by the
`adm` group. Check your groups with `groups`. If `adm` is not in the list, an
administrator can add you with `sudo usermod -aG adm $USER` (log out and in
again after this). NetWatch works without it, but it will not see SSH events.

On some new Ubuntu versions `auth.log` does not exist because `rsyslog` is not
installed. NetWatch then uses `journalctl`.

## How to Run

```bash
source .venv/bin/activate

# Run one monitoring cycle and print the results
python -m netwatch.monitor --once

# Run every 60 seconds (stop with Ctrl+C)
python -m netwatch.monitor

# Use another log file (for example the FICTIONAL sample)
python -m netwatch.monitor --once --auth-log tests/sample_auth.log

# Open the dashboard (in another terminal) at http://localhost:8501
streamlit run dashboard.py
```

Edit `netwatch/config.py` to change the targets, the timeout and the alert rule.

> Note: if you run the sample log, its FICTIONAL events are saved in the
> database. To start clean, delete `data/netwatch.db`.

## Tests

```bash
python -m pytest -v
```

26 tests check:

| Area | What is tested |
|---|---|
| HTTP | success (200), server error (500 = DOWN), timeout, closed port, DNS failure |
| DNS | success (`localhost`), failure (`netwatch-test.invalid`) |
| TCP | success, connection refused, unreachable address |
| Logs | ISO and classic syslog formats, IPv6, journalctl format, ignored lines, missing file |
| Alerts | alert with 6 failures in 3 minutes, no alert below the limit, no duplicates |
| Database | tables created, data saved and read, data kept after reconnect |

The tests are controlled: they use a small HTTP server on `127.0.0.1`, the
reserved `.invalid` domain and documentation IP addresses. They do not touch
third-party systems.

**Test data is fictional.** `tests/sample_auth.log` is an invented log. Its IPs
come from documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`) and do not belong to real attackers.

## Limitations

- Connectivity uses TCP, not ICMP ping. A host can block a port but still be online.
- DNS checks use the system resolver; the timeout is controlled by the system.
- Only two SSH messages are detected (`Failed password`, `Invalid user`). Public
  key failures and other services (FTP, web login) are not analysed.
- The brute-force alert counts only `Failed password` events.
- Alerts appear only in the dashboard and the terminal (no e-mail or chat).
- Classic syslog lines have no year, so NetWatch guesses the year.
- One computer, one SQLite file. Not made for many servers.
- The dashboard has no login. Run it only on a trusted network.

## Future Improvements

- Targets in a YAML/JSON file instead of Python code
- E-mail or Telegram notifications
- Old data cleanup (for example, keep 30 days)
- Run as a `systemd` service
- Detect more log messages (sudo failures, web server errors)
- Uptime percentage per service
