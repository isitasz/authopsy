"""SQLite persistence using only the Python standard library."""

import sqlite3
from pathlib import Path


def store_events(database_path, events):
    database_path = Path(database_path)
    database_path.parent.mkdir(parents=True, exist_ok=True)
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")

    try:
        with sqlite3.connect(database_path) as connection:
            connection.executescript(schema)
            before = connection.total_changes
            connection.executemany(
                """INSERT INTO authentication_events
                (occurred_at, username, source_ip, source_port, hostname,
                 process, process_id, raw_line, source_file, line_number)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (source_file, line_number) DO NOTHING""",
                [
                    (event["timestamp"].isoformat(), event["username"], event["ip"],
                     event["port"], event["hostname"], event["process"],
                     event["pid"], event["raw_line"], event["source_file"],
                     event["line_number"])
                    for event in events
                ],
            )
            return connection.total_changes - before
    except sqlite3.Error as error:
        raise RuntimeError(f"SQLite error: {error}") from error
