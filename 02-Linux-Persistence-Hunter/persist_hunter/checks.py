"""One check function per persistence place. Each returns a list of Finding objects."""
import re
from dataclasses import dataclass, field

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://([A-Za-z0-9.\-]+)")
PATH_RE = re.compile(r"(/(?:tmp|var/tmp|dev/shm)/[^\s;|&'\"]+|/[^\s;|&'\"]*/\.[A-Za-z0-9_-][^\s;|&'\"]*)")


@dataclass
class Finding:
    host: str
    kind: str
    path: str
    line_no: int
    rule: str
    title: str
    severity: str
    mitre: str
    evidence: str
    modified: str = None
    indicators: list = field(default_factory=list)


def extract_indicators(text):
    found = set()
    for ip in IP_RE.findall(text):
        if all(0 <= int(p) <= 255 for p in ip.split(".")) and not ip.startswith(("127.", "0.")):
            found.add(ip)
    for dom in URL_RE.findall(text):
        if not IP_RE.fullmatch(dom):
            found.add(dom.lower())
    for p in PATH_RE.findall(text):
        found.add(p.rstrip(".,"))
    return sorted(found)


def mk(art, line_no, rule, title, sev, mitre, evidence):
    return Finding(host=art.host, kind=art.kind, path=art.path, line_no=line_no, rule=rule,
                   title=title, severity=sev, mitre=mitre, evidence=evidence.strip()[:200],
                   modified=art.modified, indicators=extract_indicators(evidence))


def active_lines(art):
    """Yields (line number, text) without comments and blank lines."""
    for i, line in enumerate(art.lines, 1):
        s = line.strip()
        if s and not s.startswith("#"):
            yield i, s


def match_patterns(art, text, i, patterns, seen):
    out = []
    for p in patterns:
        if re.search(p["regex"], text) and (i, p["id"]) not in seen:
            seen.add((i, p["id"]))
            out.append(mk(art, i, p["id"], p["title"], p["severity"], p.get("mitre"), text))
    return out


def check_commands(art, cfg, extra=None, skip=None):
    patterns = list(cfg["command_patterns"]) + list(extra or [])
    out, seen = [], set()
    for i, text in active_lines(art):
        if skip and skip(text):
            continue
        out.extend(match_patterns(art, text, i, patterns, seen))
    return out


def check_cron(art, cfg):
    # skip plain VAR=value lines like SHELL=/bin/sh
    return check_commands(art, cfg, skip=lambda t: re.match(r"^[A-Z_]+=", t) is not None)


def check_systemd(art, cfg):
    out = []
    unit = art.path.split("/")[-1]
    exec_lines = [(i, t) for i, t in active_lines(art) if re.match(r"Exec(Start|StartPre|StartPost|Stop)\s*=", t)]
    seen = set()
    for i, t in exec_lines:
        out.extend(match_patterns(art, t, i, cfg["command_patterns"], seen))
    if art.path.startswith("/home/"):
        out.append(mk(art, 1, "SYS-USER-UNIT", "systemd user unit (runs without root, easy to miss)", "MEDIUM",
                      cfg["mitre_by_kind"]["systemd"], unit))
    elif unit not in cfg.get("known_units", []):
        ev = exec_lines[0][1] if exec_lines else unit
        out.append(mk(art, exec_lines[0][0] if exec_lines else 1, "SYS-UNKNOWN-UNIT",
                      "Service unit is not in the known list", "LOW", cfg["mitre_by_kind"]["systemd"], ev))
    return out


def check_ssh_keys(art, cfg):
    out = []
    allowed = set(cfg.get("allowed_key_comments", []))
    mitre = cfg["mitre_by_kind"]["ssh_keys"]
    for i, text in active_lines(art):
        m = re.search(r"(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+)\s+(\S+)\s*(.*)$", text)
        if not m:
            continue
        prefix = text[:m.start()].strip()
        comment = m.group(3).strip()
        short = "%s ...%s %s" % (m.group(1), m.group(2)[-8:], comment)
        if prefix and "command=" in prefix:
            out.append(mk(art, i, "KEY-FORCED-CMD", "Key has a forced command option", "HIGH", mitre, prefix + " " + short))
        if comment not in allowed:
            sev = "HIGH" if art.user == "root" else "MEDIUM"
            title = "Unknown key in root authorized_keys" if art.user == "root" else "Key comment is not in the allowed list"
            out.append(mk(art, i, "KEY-UNKNOWN", title, sev, mitre, short))
    return out


def check_profile(art, cfg):
    return check_commands(art, cfg, extra=cfg.get("profile_patterns", []))


def check_rc_local(art, cfg):
    return check_commands(art, cfg, skip=lambda t: t.startswith("#!") or t == "exit 0")


def check_ld_preload(art, cfg):
    out = []
    for i, text in active_lines(art):
        out.append(mk(art, i, "PRELOAD-ENTRY", "Library listed in ld.so.preload (loaded into every process)",
                      "CRITICAL", cfg["mitre_by_kind"]["ld_preload"], text))
    return out


def check_passwd(art, cfg):
    out = []
    mitre = cfg["mitre_by_kind"]["passwd"]
    login_users = set(cfg.get("login_users", []))
    nologin = set(cfg.get("nologin_shells", []))
    for i, text in active_lines(art):
        f = text.split(":")
        if len(f) < 7:
            continue
        name, uid, home, shell = f[0], f[2], f[5], f[6]
        try:
            uid = int(uid)
        except ValueError:
            continue
        if uid == 0 and name != "root":
            out.append(mk(art, i, "PW-UID0", "Second account with UID 0", "CRITICAL", mitre, text))
        elif shell not in nologin and name not in login_users:
            if uid < 1000:
                out.append(mk(art, i, "PW-SYSTEM-SHELL", "System account has a login shell", "MEDIUM", mitre, text))
            else:
                out.append(mk(art, i, "PW-UNKNOWN-USER", "User with a login shell is not in the login list", "LOW", mitre, text))
        if any(home.startswith(d.rstrip("/")) for d in cfg.get("suspicious_dirs", [])):
            out.append(mk(art, i, "PW-HOME-TMP", "Home directory is in a temp folder", "HIGH", mitre, text))
    return out


def check_sudoers(art, cfg):
    out = []
    ok = set(cfg.get("sudo_nopasswd_ok", []))
    mitre = cfg["mitre_by_kind"]["sudoers"]
    for i, text in active_lines(art):
        if text.startswith("Defaults"):
            continue
        if re.search(r"NOPASSWD\s*:\s*ALL", text):
            who = text.split()[0]
            if who in ok:
                continue
            sev = "MEDIUM" if who.startswith("%") else "HIGH"
            out.append(mk(art, i, "SUDO-NOPASSWD", "NOPASSWD ALL for %s" % who, sev, mitre, text))
    return out


CHECKS = {
    "cron": check_cron, "systemd": check_systemd, "ssh_keys": check_ssh_keys,
    "shell_profile": check_profile, "rc_local": check_rc_local,
    "ld_preload": check_ld_preload, "passwd": check_passwd, "sudoers": check_sudoers,
}


def run_checks(artifacts, cfg):
    findings = []
    for art in artifacts:
        fn = CHECKS.get(art.kind)
        if fn:
            findings.extend(fn(art, cfg))
    return findings
