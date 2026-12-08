"""Summarize failed OpenSSH logins from an exported authentication log."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import re
import sys


FAILURE = re.compile(
    r"\bsshd(?:-session|-auth)?(?:\[\d+\])?: Failed "
    r".+? for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+\b"
)
LEGACY = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}) "
)
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def timestamp(line, year):
    match = LEGACY.match(line)
    if match:
        if year is None:
            raise ValueError("traditional syslog timestamps require --year")
        hour, minute, second = map(int, match["time"].split(":"))
        return datetime(
            year, MONTHS.index(match["month"]) + 1, int(match["day"]),
            hour, minute, second, tzinfo=timezone.utc,
        )

    value = datetime.fromisoformat(line.split(maxsplit=1)[0].replace("Z", "+00:00"))
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def analyze(lines, year, threshold, window_minutes):
    by_ip = defaultdict(list)
    by_user = Counter()
    skipped = 0

    for number, line in enumerate(lines, 1):
        match = FAILURE.search(line)
        if not match:
            continue
        if year is None and LEGACY.match(line):
            raise ValueError(f"line {number}: traditional syslog timestamps require --year")
        try:
            address = str(ipaddress.ip_address(match["ip"]))
            when = timestamp(line, year)
        except ValueError:
            skipped += 1
            continue
        by_ip[address].append(when)
        by_user[match["user"]] += 1

    window = timedelta(minutes=window_minutes)
    alerts = []
    for address, times in sorted(by_ip.items()):
        times.sort()
        start = 0
        peak = 0
        for end, when in enumerate(times):
            while when - times[start] > window:
                start += 1
            count = end - start + 1
            if count > peak:
                peak = count
                peak_start, peak_end = times[start], when
        if peak >= threshold:
            alerts.append({
                "ip": address,
                "failures": peak,
                "first_failure_utc": peak_start.isoformat(),
                "last_failure_utc": peak_end.isoformat(),
            })

    alerts.sort(key=lambda alert: (-alert["failures"], alert["ip"]))
    return {
        "total_failures": sum(by_user.values()),
        "skipped_failure_records": skipped,
        "threshold": threshold,
        "window_minutes": window_minutes,
        "failures_by_ip": {address: len(times) for address, times in sorted(by_ip.items())},
        "failures_by_user": dict(sorted(by_user.items())),
        "alerts": alerts,
    }


def print_report(report):
    print(f"Failed SSH logins: {report['total_failures']}")
    print(f"Skipped failure records: {report['skipped_failure_records']}")
    for title, key in (("By IP", "failures_by_ip"), ("By username", "failures_by_user")):
        print(f"\n{title}")
        for name, count in sorted(report[key].items(), key=lambda item: (-item[1], item[0])):
            print(f"  {count:>5}  {name!r}")

    print(f"\nAlerts ({report['threshold']}+ failures in {report['window_minutes']} min)")
    for alert in report["alerts"]:
        print(
            f"  {alert['ip']}  {alert['failures']} failures  "
            f"{alert['first_failure_utc']} to {alert['last_failure_utc']}"
        )
    if not report["alerts"]:
        print("  No IP met the threshold.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, help="path to a plain-text authentication log")
    parser.add_argument("--year", type=int, help="year for timestamps without a year")
    parser.add_argument("--threshold", type=int, default=5, help="failures per IP (default: 5)")
    parser.add_argument("--window", type=int, default=10, help="rolling minutes (default: 10)")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = parser.parse_args()
    if args.year is not None and not 1 <= args.year <= 9999:
        parser.error("--year must be between 1 and 9999")
    if args.threshold < 1 or args.window < 1:
        parser.error("--threshold and --window must be positive")

    try:
        with args.log.open(encoding="utf-8", errors="replace") as lines:
            report = analyze(lines, args.year, args.threshold, args.window)
    except (OSError, ValueError, OverflowError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
