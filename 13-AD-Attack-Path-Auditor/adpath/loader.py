"""Load an offline AD snapshot (users, groups, computers, acls, gpos, sessions)."""
import json
from pathlib import Path

FILES = ("users", "groups", "computers", "acls", "gpos", "sessions")


def load_snapshot(d):
    d = Path(d)
    snap, bad = {}, []
    for name in FILES:
        p = d / f"{name}.json"
        if not p.exists():
            snap[name] = []
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            snap[name] = data if isinstance(data, list) else []
        except json.JSONDecodeError:
            snap[name] = []
            bad.append(p.name)
    snap["_bad_files"] = bad
    return snap
