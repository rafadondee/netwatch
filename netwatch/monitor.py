"""NetWatch command line runner.

Examples:
    python -m netwatch.monitor --once          # run one cycle and exit
    python -m netwatch.monitor                 # run every 60 seconds (Ctrl+C to stop)
    python -m netwatch.monitor --once --auth-log tests/sample_auth.log
"""

import argparse
import time

from netwatch import config, database, network, security


def check_and_alert(conn, result):
    """Save a check and create a SERVICE_DOWN alert when a target goes down.

    To avoid one alert per minute, we only alert on a CHANGE of state:
    the previous check was UP (or there was none) and now it is DOWN.
    """
    previous = database.last_status(conn, result["target"], result["check_type"])
    check_id = database.save_check(conn, result)
    if result["status"] == "DOWN" and previous != "DOWN":
        message = f"{result['check_type']} check failed for {result['target']}: {result['detail']}"
        key = f"SERVICE_DOWN|check-{check_id}"  # one alert per failed check row
        return database.save_alert(conn, "SERVICE_DOWN", "WARNING", result["target"], message, key)
    return False


def run_cycle(conn, auth_log=config.AUTH_LOG_PATH, use_journal=True, quiet=False):
    """Run all network checks and one security scan. Returns a summary dict."""
    results = network.run_all_checks()
    new_alerts = sum(check_and_alert(conn, result) for result in results)
    scan = security.run_security_scan(conn, auth_log, use_journal)

    if not quiet:
        print(f"\n=== NetWatch cycle {database.now_iso()} ===")
        for r in results:
            latency = f"{r['latency_ms']:.1f} ms" if r["latency_ms"] is not None else "-"
            print(f"[{r['status']:4}] {r['check_type']:4} {r['target']:35} {latency:>10}  {r['detail']}")
        print(f"Security source: {scan['source']}")
        if scan["error"]:
            print(f"Security error: {scan['error']}")
        print(f"Log lines read: {scan['lines']} | SSH failures found: {scan['found']} "
              f"| new events: {scan['new']} | new SSH alerts: {scan['alerts']}")
        print(f"New service alerts: {new_alerts}")

    return {"results": results, "scan": scan, "service_alerts": new_alerts}


def main():
    parser = argparse.ArgumentParser(description="NetWatch - infrastructure and security monitor")
    parser.add_argument("--once", action="store_true", help="run one cycle and exit")
    parser.add_argument("--interval", type=int, default=config.INTERVAL_SECONDS,
                        help="seconds between cycles (default: %(default)s)")
    parser.add_argument("--auth-log", default=config.AUTH_LOG_PATH,
                        help="authentication log file (default: %(default)s)")
    parser.add_argument("--no-journal", action="store_true",
                        help="do not use journalctl when the log file is missing")
    parser.add_argument("--db", default=str(config.DB_PATH), help="SQLite database file")
    args = parser.parse_args()

    conn = database.connect(args.db)
    try:
        while True:
            run_cycle(conn, args.auth_log, not args.no_journal)
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nNetWatch stopped.")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
