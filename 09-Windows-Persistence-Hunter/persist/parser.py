"""Reads saved host events (JSON lines). Bad lines are counted, never fatal."""
import json
from datetime import datetime

REQUIRED = ("ts", "host", "type")


def parse_ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def load_events(path):
    events, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
                if not all(k in e for k in REQUIRED):
                    raise ValueError("missing field")
                e["_t"] = parse_ts(e["ts"])
            except (ValueError, TypeError):
                bad += 1
                continue
            events.append(e)
    events.sort(key=lambda e: e["_t"])
    return events, bad
