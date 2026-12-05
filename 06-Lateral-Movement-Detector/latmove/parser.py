import json
from datetime import datetime, timezone


def parse_ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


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
                e["_t"] = parse_ts(e["ts"])
                e["host"] = e["host"]
                events.append(e)
            except (ValueError, KeyError):
                bad += 1
    events.sort(key=lambda e: e["_t"])
    return events, bad
