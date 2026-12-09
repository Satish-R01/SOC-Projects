import json
from datetime import datetime, timezone


def parse_ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def load_events(path):
    """Read JSON lines. Returns (events sorted by time, number of bad lines)."""
    events, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
                e["_t"] = parse_ts(e["time"])
                e["user"] = e["user"].lower()
                e.setdefault("params", {})
            except (ValueError, KeyError, TypeError):
                bad += 1
                continue
            events.append(e)
    events.sort(key=lambda x: x["_t"])
    return events, bad
