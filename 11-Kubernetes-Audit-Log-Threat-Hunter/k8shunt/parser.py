import json
from datetime import datetime, timezone


def parse_ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def load_events(path):
    """Read JSON-lines audit events. Returns (events sorted by time, bad line count)."""
    events, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
                e["_t"] = parse_ts(e["time"])
                e.setdefault("user", "unknown")
                e.setdefault("namespace", "")
                e.setdefault("subresource", "")
                e.setdefault("code", 200)
                e.setdefault("ip", "")
                e.setdefault("object", {})
                events.append(e)
            except (ValueError, KeyError, TypeError):
                bad += 1
    events.sort(key=lambda e: e["_t"])
    return events, bad
