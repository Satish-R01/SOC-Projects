"""Walks a saved host folder (a copy of /etc, /home, /root, /var/spool) and returns Artifact objects."""
import fnmatch
import json
import os
from dataclasses import dataclass, field
from typing import Optional

# (kind, glob pattern relative to the host root)
SOURCES = [
    ("cron", "etc/crontab"),
    ("cron", "etc/cron.d/*"),
    ("cron", "etc/cron.hourly/*"),
    ("cron", "etc/cron.daily/*"),
    ("cron", "var/spool/cron/crontabs/*"),
    ("systemd", "etc/systemd/system/*.service"),
    ("systemd", "etc/systemd/system/*.timer"),
    ("systemd", "home/*/.config/systemd/user/*.service"),
    ("ssh_keys", "home/*/.ssh/authorized_keys"),
    ("ssh_keys", "root/.ssh/authorized_keys"),
    ("shell_profile", "home/*/.bashrc"),
    ("shell_profile", "home/*/.profile"),
    ("shell_profile", "home/*/.bash_profile"),
    ("shell_profile", "root/.bashrc"),
    ("shell_profile", "root/.profile"),
    ("shell_profile", "etc/profile"),
    ("shell_profile", "etc/profile.d/*"),
    ("shell_profile", "etc/bash.bashrc"),
    ("rc_local", "etc/rc.local"),
    ("ld_preload", "etc/ld.so.preload"),
    ("passwd", "etc/passwd"),
    ("sudoers", "etc/sudoers"),
    ("sudoers", "etc/sudoers.d/*"),
]


@dataclass
class Artifact:
    host: str
    kind: str
    path: str                 # path inside the host, like /etc/cron.d/backup
    content: str
    user: str = ""            # owner guessed from the path
    modified: Optional[str] = None   # date from manifest.json, if there is one
    lines: list = field(default_factory=list)


def guess_user(rel):
    parts = rel.split("/")
    if parts[0] == "home" and len(parts) > 2:
        return parts[1]
    if parts[0] == "root":
        return "root"
    if rel.startswith("var/spool/cron/crontabs/"):
        return parts[-1]
    return ""


def is_host_dir(path):
    return os.path.isdir(os.path.join(path, "etc")) or os.path.isdir(os.path.join(path, "home"))


def find_hosts(root):
    """A folder is one host if it has etc/ or home/, otherwise each subfolder is a host."""
    root = os.path.abspath(root)
    if is_host_dir(root):
        return [(os.path.basename(root), root)]
    hosts = []
    for name in sorted(os.listdir(root)):
        full = os.path.join(root, name)
        if os.path.isdir(full) and is_host_dir(full):
            hosts.append((name, full))
    return hosts


def load_manifest(host_dir):
    p = os.path.join(host_dir, "manifest.json")
    if not os.path.isfile(p):
        return {}
    try:
        with open(p, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def collect_host(name, host_dir):
    manifest = load_manifest(host_dir)
    found = {}
    for kind, pattern in SOURCES:
        for dirpath, _dirs, files in os.walk(host_dir):
            for fn in files:
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, host_dir).replace(os.sep, "/")
                if fnmatch.fnmatch(rel, pattern) and rel not in found:
                    found[rel] = kind
    artifacts = []
    for rel in sorted(found):
        try:
            with open(os.path.join(host_dir, rel), "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        artifacts.append(Artifact(
            host=name, kind=found[rel], path="/" + rel, content=text,
            user=guess_user(rel), modified=manifest.get("/" + rel),
            lines=text.splitlines()))
    return artifacts


def collect(root):
    out = []
    for name, d in find_hosts(root):
        out.extend(collect_host(name, d))
    return out
