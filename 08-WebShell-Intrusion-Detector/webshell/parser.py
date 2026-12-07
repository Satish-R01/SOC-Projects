import json
import re
from datetime import datetime

LINE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) (?P<size>\S+) "[^"]*" "(?P<ua>[^"]*)"(?: host=(?P<host>\S+))?')


def load_access(path):
    """Combined log format plus optional host=NAME at the end. Returns (requests, bad_lines)."""
    out, bad = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.strip():
                continue
            m = LINE.match(line)
            if not m:
                bad += 1
                continue
            d = m.groupdict()
            try:
                d["_t"] = datetime.strptime(d["time"], "%d/%b/%Y:%H:%M:%S %z")
            except ValueError:
                bad += 1
                continue
            d["status"] = int(d["status"])
            d["host"] = d["host"] or "web"
            d["url"], _, d["query"] = d["path"].partition("?")
            out.append(d)
    return out, bad


def load_events(path):
    """JSON lines: event = file_create | process. Returns (events, bad_lines)."""
    out, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                d = json.loads(line)
                d["_t"] = datetime.fromisoformat(d["time"])
                d["host"]
                d["event"]
            except (ValueError, KeyError):
                bad += 1
                continue
            out.append(d)
    return out, bad
