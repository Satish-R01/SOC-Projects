import json
from datetime import datetime, timezone


def parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)


def read_jsonl(path):
    """Read JSON lines; bad lines are skipped and counted."""
    rows, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
                r["_ts"] = parse_ts(r["ts"])
                rows.append(r)
            except (ValueError, KeyError):
                bad += 1
    return rows, bad
