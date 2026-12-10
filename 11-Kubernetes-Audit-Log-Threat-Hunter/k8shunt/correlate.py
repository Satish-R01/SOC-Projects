"""Join findings per actor (user) within a time window and score the chain."""
from datetime import timedelta

ORDER = ["initial_access", "discovery", "credential_access", "privilege_escalation", "execution", "persistence", "defense_evasion"]


def build_incidents(findings, cfg):
    by = {}
    for f in findings:
        by.setdefault(f["user"], []).append(f)
    win = timedelta(hours=cfg["window_hours"])
    incs = []
    for user, fl in sorted(by.items()):
        groups, cur = [], [fl[0]]
        for f in fl[1:]:
            if f["_t"] - cur[-1]["_t"] <= win:
                cur.append(f)
            else:
                groups.append(cur)
                cur = [f]
        groups.append(cur)
        incs += [_score(user, g, cfg) for g in groups]
    incs.sort(key=lambda i: -i["score"])
    for n, i in enumerate(incs, 1):
        i["id"] = "INC-%03d" % n
    return incs


def _score(user, g, cfg):
    stages = [s for s in ORDER if any(f["stage"] == s for f in g)]
    pts = sum(cfg["severity_points"][f["severity"]] for f in g) + sum(cfg["stage_points"][s] for s in stages)
    if len(stages) >= 3:
        pts += 15  # multi-stage chain bonus
    score = min(100, pts)
    sev = "critical" if score >= 80 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    if "credential_access" in stages and "privilege_escalation" in stages:
        verdict = "Cluster takeover path - revoke credentials, delete rogue bindings and workloads, rotate secrets"
    elif "persistence" in stages or "defense_evasion" in stages:
        verdict = "Attacker foothold with persistence - isolate namespace, review workloads and security tooling"
    elif len(g) == 1 and g[0]["severity"] in ("low", "medium"):
        verdict = "Single weak signal - confirm with the owner"
    else:
        verdict = "Suspicious cluster activity - review the audit trail for this identity"
    return {"user": user, "score": score, "severity": sev, "verdict": verdict, "stages": stages,
            "techniques": sorted({f["technique"] for f in g}), "ips": sorted({f["ip"] for f in g if f["ip"]}),
            "start": g[0]["time"], "end": g[-1]["time"],
            "findings": [{k: v for k, v in f.items() if k != "_t"} for f in g]}
