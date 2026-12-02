"""Reads Windows Security events (JSON lines or a JSON array) into simple Event objects."""
import json
import os
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Event:
    ts: datetime
    eid: int
    computer: str
    data: dict = field(default_factory=dict)
    source: str = ""

    def get(self, key, default=""):
        v = self.data.get(key, default)
        return default if v is None else str(v)


def parse_time(s):
    s = str(s).replace("Z", "").replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    raise ValueError("bad time: %s" % s)


def clean_ip(ip):
    ip = (ip or "").strip()
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    return "" if ip in ("-", "::1", "127.0.0.1") else ip


def to_event(obj, source=""):
    ts = parse_time(obj["TimeCreated"])
    data = dict(obj.get("EventData") or {})
    if "IpAddress" in data:
        data["IpAddress"] = clean_ip(data["IpAddress"])
    return Event(ts, int(obj["EventID"]), obj.get("Computer", ""), data, source)


def load_file(path):
    events, bad = [], 0
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if text.lstrip().startswith("["):
        rows = json.loads(text)
    else:
        rows = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                bad += 1
    for r in rows:
        try:
            events.append(to_event(r, os.path.basename(path)))
        except (KeyError, ValueError):
            bad += 1
    return events, bad


def load(path):
    """path can be a file or a folder with .jsonl/.json files. Returns (events sorted by time, bad line count)."""
    files = [path]
    if os.path.isdir(path):
        files = sorted(os.path.join(path, n) for n in os.listdir(path) if n.endswith((".jsonl", ".json")))
    events, bad = [], 0
    for p in files:
        ev, b = load_file(p)
        events += ev
        bad += b
    events.sort(key=lambda e: e.ts)
    return events, bad
