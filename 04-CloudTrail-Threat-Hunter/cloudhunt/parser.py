"""Reads CloudTrail logs. Accepts the normal {"Records": [...]} files, JSON arrays and JSON lines,
one file or a whole folder (also .json.gz like the files AWS writes to S3)."""
import gzip
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class Event:
    time: datetime
    name: str
    source: str
    region: str
    ip: str
    principal: str
    ptype: str
    user_agent: str = ""
    error: str = ""
    params: dict = field(default_factory=dict)
    extra: dict = field(default_factory=dict)
    response: dict = field(default_factory=dict)
    raw: dict = field(default_factory=dict)

    @property
    def denied(self):
        return self.error in ("AccessDenied", "UnauthorizedOperation", "Client.UnauthorizedOperation") or \
            self.error.endswith("AccessDenied") or self.error.endswith("AccessDeniedException")


def parse_time(value):
    value = value.replace("Z", "+00:00")
    t = datetime.fromisoformat(value)
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc)


def principal_of(ui):
    """Gives one stable name for who made the call. Assumed roles keep the session name."""
    ui = ui or {}
    ptype = ui.get("type", "Unknown")
    if ptype == "Root":
        return "root:%s" % ui.get("accountId", "?"), ptype
    if ptype == "AssumedRole":
        return ui.get("arn") or ui.get("sessionContext", {}).get("sessionIssuer", {}).get("arn", "?"), ptype
    if ptype == "AWSService":
        return "service:%s" % ui.get("invokedBy", "?"), ptype
    return ui.get("arn") or ui.get("userName") or "?", ptype


def to_event(rec):
    principal, ptype = principal_of(rec.get("userIdentity"))
    return Event(
        time=parse_time(rec["eventTime"]),
        name=rec.get("eventName", ""),
        source=rec.get("eventSource", ""),
        region=rec.get("awsRegion", ""),
        ip=rec.get("sourceIPAddress", ""),
        principal=principal,
        ptype=ptype,
        user_agent=rec.get("userAgent", ""),
        error=rec.get("errorCode") or "",
        params=rec.get("requestParameters") or {},
        extra=rec.get("additionalEventData") or {},
        response=rec.get("responseElements") or {},
        raw=rec,
    )


def _records(text):
    text = text.strip()
    if not text:
        return []
    if text[0] in "[{":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                return data.get("Records", [data])
            return data
        except json.JSONDecodeError:
            pass
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _read(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as f:
        return f.read()


def files_in(path):
    if os.path.isfile(path):
        return [path]
    out = []
    for root, _, names in os.walk(path):
        for n in sorted(names):
            if n.endswith((".json", ".jsonl", ".json.gz")):
                out.append(os.path.join(root, n))
    return sorted(out)


def load(path):
    """Returns (events sorted by time, number of bad records)."""
    events, bad = [], 0
    for fp in files_in(path):
        try:
            recs = _records(_read(fp))
        except (json.JSONDecodeError, OSError, UnicodeDecodeError):
            bad += 1
            continue
        for rec in recs:
            try:
                events.append(to_event(rec))
            except (KeyError, ValueError, TypeError, AttributeError):
                bad += 1
    events.sort(key=lambda e: e.time)
    return events, bad
