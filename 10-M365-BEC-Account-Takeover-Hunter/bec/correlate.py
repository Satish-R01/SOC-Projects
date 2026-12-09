"""Join findings per user into incidents and score them."""
from datetime import timedelta

STAGE_ORDER = ["initial_access", "persistence", "collection", "fraud"]


def build_incidents(findings, cfg):
    by_user = {}
    for f in findings:
        by_user.setdefault(f["user"], []).append(f)
    incs = []
    win = timedelta(hours=cfg["window_hours"])
    for user, fl in sorted(by_user.items()):
        groups, cur = [], [fl[0]]
        for f in fl[1:]:
            if f["_t"] - cur[-1]["_t"] <= win:
                cur.append(f)
            else:
                groups.append(cur)
                cur = [f]
        groups.append(cur)
        for g in groups:
            incs.append(_score(user, g, cfg))
    incs.sort(key=lambda i: -i["score"])
    for n, i in enumerate(incs, 1):
        i["id"] = "INC-%03d" % n
    return incs


def _score(user, g, cfg):
    pts = sum(cfg["severity_points"][f["severity"]] for f in g)
    stages = [s for s in STAGE_ORDER if any(f["stage"] == s for f in g)]
    pts += sum(cfg["stage_points"][s] for s in stages)
    score = min(100, pts)
    sev = "critical" if score >= 80 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    if "fraud" in stages and len(stages) >= 2:
        verdict = "Confirmed BEC chain - block sign-in, revoke sessions, call finance to stop payments"
    elif "persistence" in stages and "initial_access" in stages:
        verdict = "Account takeover with persistence - reset password, remove rules/apps/MFA, revoke tokens"
    elif len(g) == 1 and g[0]["severity"] in ("low", "medium"):
        verdict = "Single weak signal - confirm with the user"
    else:
        verdict = "Suspicious mailbox activity - investigate sign-ins and rules"
    return {"user": user, "score": score, "severity": sev, "verdict": verdict, "stages": stages,
            "techniques": sorted({f["technique"] for f in g}), "ips": sorted({f["ip"] for f in g if f["ip"]}),
            "start": g[0]["time"], "end": g[-1]["time"],
            "findings": [{k: v for k, v in f.items() if k != "_t"} for f in g]}
