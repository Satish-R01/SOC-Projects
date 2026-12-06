from datetime import timedelta

STAGE_ORDER = ["prep", "access", "dump", "stage"]


def build_incidents(findings, cfg):
    """Group findings per host; a gap longer than window_minutes starts a new incident."""
    gap = timedelta(minutes=cfg["window_minutes"])
    by_host = {}
    for f in findings:
        by_host.setdefault(f["host"], []).append(f)
    incs = []
    for host, fs in sorted(by_host.items()):
        cur = [fs[0]]
        for f in fs[1:]:
            if f["_t"] - cur[-1]["_t"] > gap:
                incs.append(_make(host, cur, cfg))
                cur = []
            cur.append(f)
        incs.append(_make(host, cur, cfg))
    incs.sort(key=lambda i: -i["score"])
    for n, i in enumerate(incs, 1):
        i["id"] = "INC-%03d" % n
    return incs


def _make(host, fs, cfg):
    pts = cfg["severity_points"]
    rules = {}
    for f in fs:  # count each rule once, repeats add a little
        rules.setdefault(f["rule"], []).append(f)
    score = sum(pts[v[0]["severity"]] + min(len(v) - 1, 3) * 2 for v in rules.values())
    stages = [s for s in STAGE_ORDER if any(f["stage"] == s for f in fs)]
    score += 8 * max(0, len(stages) - 1)  # kill-chain progress bonus
    if host in cfg["domain_controllers"]:
        score += 20
    score = min(score, 100)
    techs = sorted({f["technique"] for f in fs})
    has_dump = "dump" in stages
    if all(f.get("expected") for f in fs):  # only approved backup activity
        score = min(score, 20)
        has_dump = False
    sev = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    if all(f.get("expected") for f in fs):
        verdict = "Approved backup account ran ntdsutil - confirm the change ticket"
    elif has_dump and host in cfg["domain_controllers"]:
        verdict = "Domain credential database stolen - assume all passwords exposed"
    elif has_dump and "access" in stages:
        verdict = "Credentials dumped from memory - reset every account seen on this host"
    elif has_dump:
        verdict = "Credential dump tooling run"
    elif "prep" in stages:
        verdict = "Host prepared for credential theft"
    else:
        verdict = "Suspicious credential access"
    users = sorted({f["user"] for f in fs})
    return {"host": host, "score": score, "severity": sev, "verdict": verdict, "stages": stages,
            "techniques": techs, "users": users, "start": fs[0]["time"], "end": fs[-1]["time"],
            "findings": [{k: v for k, v in f.items() if k != "_t"} for f in fs]}
