"""Persistence detectors. Each returns findings: dict(host, ts, _t, mechanism, technique, severity, why, detail)."""


def _low(s):
    return (s or "").lower()


def command_flags(cmd, cfg):
    c = _low(cmd)
    flags = []
    if any(p in c for p in cfg["user_writable"]):
        flags.append("user-writable path")
    if any(a in c for a in cfg["suspicious_args"]):
        flags.append("suspicious arguments")
    first = c.replace('"', "").split(" ")[0].split("\\")[-1]
    if first in cfg["lolbins"] or any(l in c for l in cfg["lolbins"]):
        flags.append("script/LOLBin launcher")
    return flags


def _trusted(cmd, cfg):
    c = _low(cmd).replace('"', "")
    return any(c.startswith(p) for p in cfg["trusted_publishers_paths"])


def _sev(flags, trusted):
    if trusted and not flags:
        return None
    n = len(flags)
    if n >= 3:
        return "critical"
    if n == 2:
        return "high"
    if n == 1:
        return "medium"
    return "low"


def _f(e, mech, tech, sev, why, detail):
    return {"host": e["host"], "ts": e["ts"], "_t": e["_t"], "mechanism": mech, "technique": tech,
            "severity": sev, "why": why, "detail": detail, "user": e.get("user", "-")}


def run_keys(events, cfg):
    out = []
    for e in events:
        if e["type"] != "registry_set":
            continue
        key = _low(e.get("key"))
        if any(k in key for k in cfg["run_keys"]):
            name, cmd = e.get("name", ""), e.get("data", "")
            if name in cfg["allowlist_values"] and _trusted(cmd, cfg):
                continue
            flags = command_flags(cmd, cfg)
            sev = _sev(flags, _trusted(cmd, cfg))
            if sev:
                out.append(_f(e, "run_key", "T1547.001", sev, "Run key value: " + ", ".join(flags or ["unknown program"]),
                              "%s = %s" % (name, cmd)))
    return out


def tasks(events, cfg):
    out = []
    for e in events:
        if e["type"] != "schtask_create":
            continue
        cmd = e.get("command", "")
        flags = command_flags(cmd, cfg)
        if _low(e.get("run_as")) == "system" and flags:
            flags.append("runs as SYSTEM")
        sev = _sev(flags, _trusted(cmd, cfg))
        if sev:
            out.append(_f(e, "scheduled_task", "T1053.005", sev, "Scheduled task: " + ", ".join(flags or ["new task"]),
                          "%s -> %s" % (e.get("task"), cmd)))
    return out


def services(events, cfg):
    out = []
    for e in events:
        if e["type"] != "service_install":
            continue
        cmd = e.get("path", "")
        flags = command_flags(cmd, cfg)
        sev = _sev(flags, _trusted(cmd, cfg))
        if sev:
            out.append(_f(e, "service", "T1543.003", sev, "New service: " + ", ".join(flags or ["unsigned path"]),
                          "%s -> %s" % (e.get("name"), cmd)))
    return out


def wmi(events, cfg):
    out = []
    for e in events:
        if e["type"] == "wmi_subscription":
            flags = command_flags(e.get("command", ""), cfg) or ["permanent event consumer"]
            out.append(_f(e, "wmi_subscription", "T1546.003", "high" if len(flags) > 1 else "medium",
                          "WMI event subscription: " + ", ".join(flags), "%s -> %s" % (e.get("consumer"), e.get("command"))))
    return out


def hijacks(events, cfg):
    """Image File Execution Options debugger and Winlogon Shell/Userinit changes."""
    out = []
    for e in events:
        if e["type"] != "registry_set":
            continue
        key, name, data = _low(e.get("key")), _low(e.get("name")), e.get("data", "")
        if cfg["ifeo_key"] in key and name == "debugger":
            out.append(_f(e, "ifeo_debugger", "T1546.012", "critical", "IFEO Debugger set: program replaced when the target starts",
                          "%s -> %s" % (e.get("key").split("\\")[-1], data)))
        elif cfg["winlogon_key"] in key and name in ("shell", "userinit"):
            d = _low(data).replace(" ", "")
            if d not in ("explorer.exe", "c:\\windows\\system32\\userinit.exe,"):
                out.append(_f(e, "winlogon", "T1547.004", "critical", "Winlogon %s changed from the default" % e.get("name"), data))
    return out


def startup_files(events, cfg):
    out = []
    for e in events:
        if e["type"] == "file_create" and "start menu\\programs\\startup" in _low(e.get("path")):
            if _low(e["path"]).endswith((".lnk", ".bat", ".vbs", ".js", ".ps1", ".cmd", ".exe")):
                out.append(_f(e, "startup_folder", "T1547.001", "medium", "Script or program dropped in Startup folder", e["path"]))
    return out


ALL = [run_keys, tasks, services, wmi, hijacks, startup_files]


def run_all(events, cfg):
    out = []
    for d in ALL:
        out.extend(d(events, cfg))
    return sorted(out, key=lambda f: f["_t"])
