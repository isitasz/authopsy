"""Command line entry point for the authopsy SSH authentication log analyzer."""

import argparse
import ipaddress
import re
import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


def positive_int(value):
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive integer") from error
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def parse_log_line(line, year=None):
    """Return (event, error); ignore log lines that aren't failed SSH passwords."""
    if "Failed password" not in line:
        return None, None

    timestamp_match = re.match(
        r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+", line
    )
    if timestamp_match is None:
        return None, "missing_timestamp"
    try:
        local_timestamp = datetime.strptime(
            f"{year or datetime.now().year} {timestamp_match.group(1)}",
            "%Y %b %d %H:%M:%S",
        ).astimezone()
    except ValueError:
        return None, "invalid_timestamp"

    match = re.search(
        r"Failed password for (?:invalid user )?(?!from\b)(\S+)(?: from (\S+))?",
        line,
    )
    username, source_ip = match.groups() if match else (None, None)
    if username is None:
        return None, "missing_user"
    if source_ip is None:
        return None, "missing_ip"
    try:
        source_ip = str(ipaddress.ip_address(source_ip))
    except ValueError:
        return None, "invalid_ip"

    port_match = re.search(r"from \S+ port (\d+)", line)
    port = int(port_match.group(1)) if port_match else None
    if port is not None and not 1 <= port <= 65535:
        port = None
    remaining = line[timestamp_match.end():].split()
    hostname = process = None
    pid = None
    if len(remaining) >= 2:
        process_match = re.fullmatch(r"(\w+)(?:\[(\d+)\])?:", remaining[1])
        if process_match:
            hostname = remaining[0]
            process = process_match.group(1)
            pid = int(process_match.group(2)) if process_match.group(2) else None

    return {
        "timestamp": local_timestamp,
        "username": username,
        "ip": source_ip,
        "port": port,
        "hostname": hostname,
        "process": process,
        "pid": pid,
        "raw_line": line.rstrip("\r\n"),
    }, None


def read_log(path, year=None):
    events = []
    malformed = Counter()
    with path.open(encoding="utf-8", errors="replace") as log_file:
        for line_number, line in enumerate(log_file, 1):
            event, error = parse_log_line(line, year=year)
            if error:
                malformed[error] += 1
                continue
            if event:
                event["source_file"] = str(path.resolve())
                event["line_number"] = line_number
                events.append(event)
    return events, malformed


def analyze(events, brute_force_threshold=5, multiple_user_threshold=3):
    attempts = Counter()
    users = defaultdict(set)
    hourly = Counter()
    for event in events:
        attempts[event["ip"]] += 1
        users[event["ip"]].add(event["username"])
        hour = event["timestamp"].astimezone(timezone.utc).replace(
            minute=0, second=0, microsecond=0
        )
        hourly[hour] += 1
    suspicious = {
        "brute_force": sorted(ip for ip, count in attempts.items()
                              if count >= brute_force_threshold),
        "multiple_users": {
            ip: sorted(names) for ip, names in users.items()
            if len(names) >= multiple_user_threshold
        },
    }
    if hourly:
        first_hour, last_hour = min(hourly), max(hourly)
        elapsed_hours = int((last_hour - first_hour).total_seconds() // 3600) + 1
        # Include quiet hours in the baseline. A Poisson-style upper bound is
        # more useful for sparse log streams than a standard deviation over
        # only the hours that happened to contain events.
        average = sum(hourly.values()) / elapsed_hours
        anomaly_limit = max(3, math.ceil(average + 3 * math.sqrt(average)))
        if elapsed_hours <= 168:
            cursor = first_hour
            while cursor <= last_hour:
                hourly.setdefault(cursor, 0)
                cursor += timedelta(hours=1)
        anomalies = sorted(
            hour for hour, count in hourly.items()
            if elapsed_hours >= 3 and count > anomaly_limit
        )
    else:
        elapsed_hours = 0
        anomaly_limit = 3
        anomalies = []
    return {"attempts": attempts, "users": users, "hourly": hourly,
            "suspicious": suspicious, "anomaly_limit": anomaly_limit,
            "anomalies": anomalies, "elapsed_hours": elapsed_hours}


def print_report(events, malformed, results):
    print(f"Parsed failed attempts: {len(events)}")
    for ip, count in sorted(results["attempts"].items()):
        print(f"{ip}: {count} failed attempts")
    for ip in results["suspicious"]["brute_force"]:
        print(f"WARNING: {ip} reached the brute-force threshold")
    for ip, usernames in sorted(results["suspicious"]["multiple_users"].items()):
        print(f"WARNING: {ip} tried multiple usernames: {', '.join(usernames)}")
    print("\nHourly activity (UTC):")
    print(f"Anomaly threshold: > {results['anomaly_limit']} failures/hour")
    for hour, count in sorted(results["hourly"].items()):
        suffix = " [anomaly]" if hour in results["anomalies"] else ""
        print(f"{hour.isoformat()}: {count}{suffix}")
    print("\nMalformed entries:")
    for reason in ("invalid_ip", "missing_ip", "missing_timestamp",
                   "invalid_timestamp", "missing_user"):
        print(f"{reason}: {malformed[reason]}")


def write_html_report(path, results):
    """Write a self-contained SVG/HTML activity report without extra dependencies."""
    hourly = sorted(results["hourly"].items())
    max_count = max((count for _, count in hourly), default=1)
    width, chart_height, bar_width = 900, 300, 48
    bars = []
    for index, (hour, count) in enumerate(hourly):
        height = max(2, count / max_count * (chart_height - 35))
        x = 55 + index * (bar_width + 12)
        y = chart_height - height - 25
        title = f"{hour.isoformat()} — {count} falhas"
        color = "#dc2626" if hour in results["anomalies"] else "#2563eb"
        bars.append(f'<g><title>{title}</title><rect x="{x}" y="{y:.1f}" '
                    f'width="{bar_width}" height="{height:.1f}" fill="{color}"/>'
                    f'<text x="{x + bar_width/2}" y="{chart_height - 7}" '
                    f'text-anchor="middle" font-size="10">{hour:%m-%d %Hh}</text></g>')
    svg_width = max(width, 70 + len(hourly) * (bar_width + 12))
    body = "".join(bars) or '<text x="30" y="50">Sem eventos com falha.</text>'
    html = ("<!doctype html><html lang='pt-BR'><meta charset='utf-8'>"
            "<title>Authopsy — atividade</title><style>body{font:16px system-ui;"
            "margin:2rem;color:#172033}svg{max-width:100%;height:auto}"
            ".note{color:#64748b}</style><h1>Falhas de autenticação por hora</h1>"
            "<p class='note'>Barras vermelhas excedem o limite Poisson (média + 3√média, mínimo 3). "
            " Horários apresentados em UTC.</p>"
            f"<svg viewBox='0 0 {svg_width} {chart_height}' role='img'>{body}</svg>"
            "</html>")
    path.write_text(html, encoding="utf-8")


def make_parser():
    parser = argparse.ArgumentParser(description="Analyze Linux SSH authentication logs.")
    parser.add_argument("--log-file", type=Path, default=Path("data/auth.log"),
                        help="log to read (default: data/auth.log)")
    parser.add_argument("--year", type=int, default=None,
                        help="year for traditional syslog timestamps (default: current year)")
    parser.add_argument("--database", type=Path, default=Path("data/authopsy.sqlite3"),
                        help="SQLite database file (default: data/authopsy.sqlite3)")
    parser.add_argument("--no-store", action="store_true",
                        help="analyze this file without saving parsed events")
    parser.add_argument("--report", type=Path, help="write a standalone HTML chart")
    parser.add_argument("--brute-force-threshold", type=positive_int, default=5)
    parser.add_argument("--multiple-user-threshold", type=positive_int, default=3)
    return parser


def main(argv=None):
    parser = make_parser()
    args = parser.parse_args(argv)
    if args.year is not None and not 1 <= args.year <= 9999:
        parser.error("--year must be between 1 and 9999")
    if not args.log_file.is_file():
        parser.error(f"log file does not exist: {args.log_file}")

    events, malformed = read_log(args.log_file, year=args.year)
    if not args.no_store:
        try:
            try:
                from .storage import store_events
            except ImportError:
                from storage import store_events
            stored = store_events(args.database, events)
        except (RuntimeError, OSError) as error:
            parser.error(str(error))
        print(f"Stored {stored} new events in SQLite ({args.database}).")
    results = analyze(events, args.brute_force_threshold, args.multiple_user_threshold)
    print_report(events, malformed, results)
    if args.report:
        write_html_report(args.report, results)
        print(f"HTML report written to {args.report}")


if __name__ == "__main__":
    main()
