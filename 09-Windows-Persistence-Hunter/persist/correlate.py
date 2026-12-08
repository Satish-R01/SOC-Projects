"""Joins findings per host into incidents. Several persistence mechanisms on one host = one intrusion."""
STAGE = {"startup_folder": "startup", "run_key": "run-key", "scheduled_task": "task", "service": "service",
         "wmi_subscription": "wmi", "ifeo_debugger": "hijack", "winlogon": "hijack"}
ORDER = ["startup", "run-key", "task", "service", "wmi", "hijack"]


def _verdict(score, mechs):
    if score >= 80:
        return "Multiple persistence mechanisms planted - assume compromise, isolate host and rebuild"
    if score >= 40:
        return "Likely persistence - review each entry, remove it and find how it got there"
    return "Single weak signal - check with the owner, probably a software installer"


def _sev(score):
    return "critical" if score >= 80 else "high" if score >= 40 else "medium" if score >= 20 else "low"


def build_incidents(findings, cfg):
    gap = cfg["window_minutes"] * 60
    by_host = {}
    for f in findings:
        by_host.setdefault(f["host"], []).append(f)
    groups = []
    for host, fl in by_host.items():
        fl.sort(key=lambda f: f["_t"])
        cur = [fl[0]]
        for f in fl[1:]:
            if (f["_t"] - cur[-1]["_t"]).total_seconds() > gap:
                groups.append((host, cur))
                cur = []
            cur.append(f)
        groups.append((host, cur))
    incs = []
    for host, fl in groups:
        pts = cfg["severity_points"]
        mechs = sorted({f["mechanism"] for f in fl})
        stages = [s for s in ORDER if s in {STAGE[m] for m in mechs}]
        score = sum(pts[f["severity"]] for f in fl) + cfg["stage_bonus"] * len(stages)
        if len(mechs) >= 3:
            score += cfg["multi_mechanism_bonus"]
        score = min(score, 100)
        incs.append({"host": host, "score": score, "severity": _sev(score), "verdict": _verdict(score, mechs),
                     "stages": stages, "mechanisms": mechs, "users": sorted({f["user"] for f in fl}),
                     "techniques": sorted({f["technique"] for f in fl}),
                     "first": fl[0]["ts"], "last": fl[-1]["ts"],
                     "findings": [{k: v for k, v in f.items() if k != "_t"} for f in fl]})
    incs.sort(key=lambda i: -i["score"])
    for n, i in enumerate(incs, 1):
        i["id"] = "INC-%03d" % n
    return incs
