import json
from datetime import datetime


def parse_time(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def load(path):
    """Read JSON lines. Returns (events sorted by time, number of bad lines)."""
    events, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
                e["_t"] = parse_time(e["time"])
                e["event_id"] = int(e["event_id"])
                events.append(e)
            except (ValueError, KeyError, TypeError):
                bad += 1
    events.sort(key=lambda e: e["_t"])
    return events, bad
