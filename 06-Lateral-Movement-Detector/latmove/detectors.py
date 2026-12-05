"""Detections. Each finding: dict(rule, technique, severity, ts, _t, src, dst, user, detail)."""


def _f(rule, tech, sev, e, src, dst, detail):
    return {"rule": rule, "technique": tech, "severity": sev, "ts": e["ts"], "_t": e["_t"],
            "src": src, "dst": dst, "user": e.get("user", ""), "detail": detail}


def detect_remote_logons(events, cfg):
    """Network (3) and RDP (10) logons from a non-approved source with a privileged account."""
    out = []
    for e in events:
        if e.get("event") != "logon" or e.get("logon_type") not in cfg["remote_logon_types"]:
            continue
        src = e.get("src_host") or e.get("src_ip", "")
        if not src or src in cfg["admin_workstations"] or e["user"].lower().endswith("$"):
            continue
        priv = e["user"].lower() in cfg["_priv"]
        if e["logon_type"] == 10:
            out.append(_f("rdp_logon", "T1021.001", "high" if priv else "medium", e, src, e["host"],
                          "RDP logon as %s from %s" % (e["user"], src)))
        elif priv and (e["user"].lower(), e["host"].lower()) not in cfg["_baseline"]:
            out.append(_f("smb_admin_logon", "T1021.002", "medium", e, src, e["host"],
                          "Network logon as privileged %s from %s" % (e["user"], src)))
    return out


def detect_share_access(events, cfg):
    out = []
    for e in events:
        if e.get("event") == "share_access" and e.get("share", "").lower().strip("\\") in cfg["admin_shares"]:
            if e.get("src_host", "") in cfg["admin_workstations"]:
                continue
            out.append(_f("admin_share", "T1021.002", "medium", e, e.get("src_host", "?"), e["host"],
                          "Admin share %s used by %s" % (e["share"], e.get("user", "?"))))
    return out


def detect_psexec(events, cfg):
    out = []
    for e in events:
        if e.get("event") != "service_install":
            continue
        name = e.get("service", "").lower()
        path = e.get("path", "").lower()
        if "psexesvc" in name or "admin$" in path or (path.startswith("\\\\") and path.endswith(".exe")):
            out.append(_f("remote_service", "T1569.002", "high", e, e.get("src_host", "?"), e["host"],
                          "Service %s installed from %s" % (e.get("service"), e.get("path"))))
    return out


def detect_remote_schtask(events, cfg):
    out = []
    for e in events:
        if e.get("event") == "sched_task" and e.get("src_host"):
            out.append(_f("remote_schtask", "T1053.005", "high", e, e["src_host"], e["host"],
                          "Task %s created remotely: %s" % (e.get("task"), e.get("cmd", ""))))
    return out


def detect_wmi_exec(events, cfg):
    out = []
    for e in events:
        if e.get("event") == "process_create" and e.get("parent", "").lower().endswith("wmiprvse.exe"):
            out.append(_f("wmi_exec", "T1047", "high", e, e.get("src_host", "?"), e["host"],
                          "WMI spawned %s" % e.get("cmd", "")))
    return out


def detect_fanout(events, cfg):
    """One account/source reaching many hosts quickly is a spreading pattern."""
    fc = cfg["fanout"]
    by_src = {}
    for e in events:
        if e.get("event") == "logon" and e.get("logon_type") in cfg["remote_logon_types"] and e.get("src_host"):
            by_src.setdefault((e["src_host"], e["user"].lower()), []).append(e)
    out = []
    for (src, user), evs in by_src.items():
        i = 0
        for j, e in enumerate(evs):
            while e["_t"] - evs[i]["_t"] > fc["window_seconds"]:
                i += 1
            hosts = {x["host"] for x in evs[i:j + 1]}
            if len(hosts) >= fc["min_hosts"]:
                out.append(_f("fanout", "T1021", "high", e, src, e["host"],
                              "%s reached %d hosts in %ds from %s" % (user, len(hosts), fc["window_seconds"], src)))
                break
    return out


def detect_new_edges(events, cfg):
    out, seen = [], set()
    for e in events:
        if e.get("event") == "logon" and e.get("logon_type") in cfg["remote_logon_types"] and e["user"].lower() in cfg["_priv"]:
            key = (e["user"].lower(), e["host"].lower())
            if key in cfg["_baseline"] or key in seen or e.get("src_host") in cfg["admin_workstations"]:
                continue
            seen.add(key)
            out.append(_f("new_edge", "T1078.002", "low", e, e.get("src_host", "?"), e["host"],
                          "%s never seen on %s before" % (e["user"], e["host"])))
    return out


ALL = [detect_remote_logons, detect_share_access, detect_psexec, detect_remote_schtask,
       detect_wmi_exec, detect_fanout, detect_new_edges]


def run_all(events, cfg):
    f = []
    for d in ALL:
        f.extend(d(events, cfg))
    f.sort(key=lambda x: x["_t"])
    return f
