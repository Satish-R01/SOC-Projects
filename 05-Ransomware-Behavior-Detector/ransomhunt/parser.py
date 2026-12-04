import json
from datetime import datetime, timezone


def parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)


def load_events(path):
    """Read JSON lines. Bad lines are counted, not fatal."""
    events, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
                e["_t"] = parse_ts(e["ts"])
                e["host"] = e["host"].upper()
                events.append(e)
            except (ValueError, KeyError):
                bad += 1
    events.sort(key=lambda e: e["_t"])
    return events, bad
