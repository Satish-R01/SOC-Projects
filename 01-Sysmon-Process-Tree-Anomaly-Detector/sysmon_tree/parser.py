"""Read Sysmon events saved as JSON lines and turn them into Event objects."""
import json
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Event:
    event_id: int
    time: datetime
    host: str
    guid: str = ""
    pid: int = 0
    image: str = ""
    cmdline: str = ""
    user: str = ""
    parent_guid: str = ""
    parent_image: str = ""
    parent_cmdline: str = ""
    integrity: str = ""
    dest_ip: str = ""
    dest_port: int = 0
    target_file: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def name(self):
        return basename(self.image)


def basename(path):
    return path.replace("/", "\\").split("\\")[-1].lower()


def parse_time(text):
    text = text.replace("Z", "").replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    raise ValueError("bad time: " + text)


def parse_line(line):
    """Return an Event or None. Raises ValueError for broken lines."""
    raw = json.loads(line)
    eid = int(raw.get("EventID", 0))
    if eid not in (1, 3, 11):
        return None
    return Event(
        event_id=eid,
        time=parse_time(raw["UtcTime"]),
        host=raw.get("Computer", "unknown"),
        guid=raw.get("ProcessGuid", ""),
        pid=int(raw.get("ProcessId", 0)),
        image=raw.get("Image", ""),
        cmdline=raw.get("CommandLine", ""),
        user=raw.get("User", ""),
        parent_guid=raw.get("ParentProcessGuid", ""),
        parent_image=raw.get("ParentImage", ""),
        parent_cmdline=raw.get("ParentCommandLine", ""),
        integrity=raw.get("IntegrityLevel", ""),
        dest_ip=raw.get("DestinationIp", ""),
        dest_port=int(raw.get("DestinationPort", 0) or 0),
        target_file=raw.get("TargetFilename", ""),
    )


def load_events(path):
    """Read a file. Returns (events, bad_line_count)."""
    events, bad = [], 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                ev = parse_line(line)
            except (ValueError, KeyError, TypeError):
                bad += 1
                continue
            if ev:
                events.append(ev)
    events.sort(key=lambda e: e.time)
    return events, bad
