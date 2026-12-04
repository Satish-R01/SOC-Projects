"""Join findings on one host into incidents, score them and decide if it looks like ransomware."""
from collections import defaultdict
from datetime import timedelta

STAGE_ORDER = ["initial_access", "execution", "lateral_movement", "defense_evasion", "inhibit_recovery", "impact"]


def build_incidents(findings, cfg):
    gap = timedelta(seconds=cfg["incident_gap_seconds"])
    by_host = defaultdict(list)
    for f in findings:
        by_host[f["host"]].append(f)
    incidents = []
    for host, fs in by_host.items():
        fs.sort(key=lambda f: f["_t"])
        group = [fs[0]]
        for f in fs[1:]:
            if f["_t"] - group[-1]["_t"] <= gap:
                group.append(f)
            else:
                incidents.append(_make(host, group, cfg))
                group = [f]
        incidents.append(_make(host, group, cfg))
    incidents.sort(key=lambda i: -i["score"])
    for n, inc in enumerate(incidents, 1):
        inc["id"] = "INC-%03d" % n
    return incidents


def _make(host, group, cfg):
    stages = [s for s in STAGE_ORDER if any(f["stage"] == s for f in group)]
    score = sum(cfg["stage_weights"][s] for s in stages)
    score += sum(cfg["severity_points"][f["severity"]] for f in group)
    score = min(100, score)
    ransom = "impact" in stages and "inhibit_recovery" in stages
    early = ("inhibit_recovery" in stages) and "impact" not in stages
    if ransom:
        verdict = "Likely ransomware - encryption started"
    elif early:
        verdict = "Pre-encryption: recovery being destroyed - act now"
    elif len(stages) >= 2:
        verdict = "Suspicious multi-stage activity"
    else:
        verdict = "Single suspicious behaviour"
    sev = "critical" if score >= 80 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    return {"host": host, "start": group[0]["time"], "end": group[-1]["time"], "stages": stages,
            "techniques": sorted({f["technique"] for f in group}), "score": score, "severity": sev,
            "verdict": verdict, "findings": [{k: v for k, v in f.items() if k != "_t"} for f in group]}
