# authopsy

Authopsy parses Linux SSH authentication logs, summarizes failed password attempts, highlights suspicious sources, and saves events in a local SQLite database. It supports traditional syslog timestamps such as `Oct 10 10:01:02`.

## Requirements

- Python 3.10 or newer
- No third-party packages or database server are required. SQLite is included with Python.

## Run an analysis

From the repository root:

```bash
python src/main.py
```

The default input is `data/auth.log`. Choose another file and tune thresholds with:

```bash
python src/main.py --log-file /var/log/auth.log \
  --brute-force-threshold 5 --multiple-user-threshold 3
```

Traditional syslog timestamps omit the year and timezone. Authopsy assigns the current year and interprets the time in the analyzer machine's local timezone. Use `--year YEAR` when analyzing a file from a different year. Hourly output and reports use UTC so events can be compared consistently.

## HTML report

Create a self-contained chart of failed attempts per hour:

```bash
python src/main.py --log-file /var/log/auth.log --report authopsy-report.html
```

The analyzer estimates a per-hour Poisson baseline across the full period between the first and last event, including quiet hours. A bucket is marked when it exceeds `max(3, ceil(mean + 3 × sqrt(mean)))`; a period of at least three hours is required. This simple rule works on sparse activity better than calculating a standard deviation from only busy hours. It is a signal for review, not a conclusion that an attack occurred.

## Local storage and repeatable ingestion

Parsed events are saved automatically to `data/authopsy.sqlite3`; the schema is created on first run. The database file is ignored by Git. To select another location:

```bash
python src/main.py --log-file /var/log/auth.log --database ~/authopsy.sqlite3
```

Use `--no-store` to analyze a log without saving it. Each stored event includes its timestamp, username, validated IP, optional connection/process metadata, original log line, source file, and line number. A unique constraint on `(source_file, line_number)` makes it safe to run the same file again: already imported rows are skipped. Re-run the command to ingest appended log data. Authopsy does not run as a background service or follow a live log file.

## Event rules

Only `Failed password` records are analyzed. Timestamp, username, and valid source IP are required. Source port, hostname, process name, and PID are optional. Other log lines are ignored. Malformed authentication lines are counted by reason.

## Development

Run the parser test suite with:

```bash
python -m unittest discover -s tests
```

For a quick demo, run `python src/main.py --report /tmp/authopsy-demo.html` and open the generated report. The sample file is synthetic and includes ordinary failures, a burst, ignored successful logins, and a malformed record. The burst should trigger the source-IP alert and the red hourly anomaly bar.

## Project layout

```text
data/auth.log       synthetic sample input
data/authopsy.sqlite3 local event database (created on first run)
src/main.py         parsing, analysis, CLI, and HTML report
src/schema.sql      SQLite event schema and indexes
src/storage.py      idempotent SQLite persistence
tests/              parser tests
```

## Roadmap status

- [x] reusable parsing and malformed record handling
- [x] configurable alert thresholds
- [x] normalized timestamps and required/optional event fields
- [x] local SQLite schema and structured event storage
- [x] repeatable, idempotent batch ingestion suitable for a cron or systemd timer
- [x] hourly activity analysis and simple anomaly signals
- [x] standalone HTML visualization
