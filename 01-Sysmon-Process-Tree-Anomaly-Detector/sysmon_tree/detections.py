"""Detections that run on the process tree. Every detection returns Finding objects."""
import re
from dataclasses import dataclass, field

from .parser import basename


@dataclass
class Finding:
    rule: str
    severity: str
    mitre: str
    host: str
    time: object
    guid: str
    process: str
    detail: str
    chain: list = field(default_factory=list)

    def to_dict(self):
        d = dict(self.__dict__)
        d["time"] = self.time.strftime("%Y-%m-%d %H:%M:%S")
        return d


def _finding(node, rule, severity, mitre, detail):
    ev = node.event
    return Finding(rule, severity, mitre, ev.host, ev.time, ev.guid, ev.name, detail, node.chain())


def parent_child(nodes, cfg):
    """Parent and child pairs that normal users do not produce (Word starting cmd, etc)."""
    out = []
    for node in nodes:
        if not node.parent:
            continue
        parent, child = node.parent.event.name, node.event.name
        for rule in cfg["parent_child_rules"]:
            if parent in rule["parents"] and child in rule["children"]:
                detail = "{} started {}".format(parent, child)
                out.append(_finding(node, rule["name"], rule["severity"], rule["mitre"], detail))
    return out


def cmdline(nodes, cfg):
    """Regex checks on the command line."""
    out = []
    for rule in cfg["cmdline_rules"]:
        rx = re.compile(rule["pattern"], re.I)
        only = rule.get("image")
        for node in nodes:
            ev = node.event
            if only and ev.name != only:
                continue
            if rx.search(ev.cmdline):
                out.append(_finding(node, rule["name"], rule["severity"], rule["mitre"], ev.cmdline[:110]))
    return out


def odd_path(nodes, cfg):
    """System binary names running from a user writable folder, or any exe from temp."""
    out = []
    names = set(cfg["thresholds"]["system_binary_names"])
    bad_dirs = [d.lower() for d in cfg["thresholds"]["user_writable_dirs"]]
    for node in nodes:
        ev = node.event
        path = ev.image.lower().replace("/", "\\")
        in_bad = any(d in path for d in bad_dirs)
        if ev.name in names and in_bad:
            out.append(_finding(node, "System binary name in user folder", "HIGH", "T1036.005 Masquerading", ev.image))
        elif in_bad and ev.parent_image and node.parent and node.parent.event.name in cfg["thresholds"]["office_apps"]:
            out.append(_finding(node, "Office app launched file from user folder", "HIGH", "T1204.002 User Execution", ev.image))
    return out


def unexpected_parent(nodes, cfg):
    """Some processes must have one specific parent (smss, lsass and so on)."""
    out = []
    for node in nodes:
        want = cfg["thresholds"]["expected_parents"].get(node.event.name)
        if want and node.parent and node.parent.event.name not in want:
            detail = "{} parent was {}, expected {}".format(node.event.name, node.parent.event.name, "/".join(want))
            out.append(_finding(node, "Unexpected parent process", "HIGH", "T1036 Masquerading", detail))
    return out


def network_from_risky(nodes, cfg):
    """Outbound connection by a process whose chain started in an office app or script host."""
    out = []
    risky = set(cfg["thresholds"]["office_apps"]) | set(cfg["thresholds"]["script_hosts"])
    ports_ok = set(cfg["thresholds"]["normal_ports"])
    for node in nodes:
        chain = node.chain()
        if not (set(chain[:-1]) & risky or node.event.name in cfg["thresholds"]["script_hosts"]):
            continue
        for ev in node.network:
            if ev.dest_ip.startswith(("10.", "192.168.", "127.")):
                continue
            sev = "HIGH" if ev.dest_port not in ports_ok else "MEDIUM"
            detail = "{} -> {}:{}".format(node.event.name, ev.dest_ip, ev.dest_port)
            out.append(_finding(node, "Network connection from suspicious chain", sev, "T1071 Application Layer Protocol", detail))
    return out


def deep_or_wide(nodes, cfg):
    """Very deep chains and processes that start many children quickly."""
    out = []
    t = cfg["thresholds"]
    for node in nodes:
        if node.depth() >= t["max_depth"] and node.event.name in t["script_hosts"] + ["cmd.exe"]:
            out.append(_finding(node, "Deep process chain", "MEDIUM", "T1059 Command and Scripting Interpreter",
                                "depth {}: {}".format(node.depth(), " > ".join(node.chain()[-5:]))))
        kids = node.children
        if len(kids) >= t["fanout_count"]:
            span = (kids[-1].event.time - kids[0].event.time).total_seconds()
            if span <= t["fanout_seconds"] and node.event.name not in t["fanout_ignore"]:
                out.append(_finding(node, "Process spawned many children fast", "MEDIUM", "T1059 Command and Scripting Interpreter",
                                    "{} children in {:.0f}s".format(len(kids), span)))
    return out


def dropped_exec(nodes, cfg):
    """A process writes an executable file and a child later runs the same file."""
    out = []
    exts = tuple(cfg["thresholds"]["exec_extensions"])
    for node in nodes:
        written = {f.target_file.lower() for f in node.files if f.target_file.lower().endswith(exts)}
        for child in node.children:
            if child.event.image.lower() in written:
                out.append(_finding(child, "Dropped file executed", "HIGH", "T1204.002 User Execution",
                                    "{} wrote and ran {}".format(node.event.name, basename(child.event.image))))
    return out


ALL = [parent_child, cmdline, odd_path, unexpected_parent, network_from_risky, deep_or_wide, dropped_exec]


def run_all(nodes, cfg):
    findings = []
    for fn in ALL:
        findings += fn(nodes, cfg)
    findings.sort(key=lambda f: f.time)
    return findings
