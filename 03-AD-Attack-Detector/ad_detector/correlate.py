"""Joins alerts that share an IP or an account into incidents and scores them."""
from datetime import timedelta

SEV_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def build_incidents(alerts, cfg):
    gap = timedelta(minutes=cfg["chain_window_minutes"])
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(alerts)):
        for j in range(i):
            if abs(alerts[i].ts - alerts[j].ts) <= gap and set(alerts[i].key_entities()) & set(alerts[j].key_entities()):
                parent[find(i)] = find(j)
    groups = {}
    for i, a in enumerate(alerts):
        groups.setdefault(find(i), []).append(a)
    incidents = [make_incident(g, cfg) for g in groups.values()]
    incidents.sort(key=lambda x: -x["score"])
    for n, inc in enumerate(incidents, 1):
        inc["id"] = "INC-%03d" % n
    return incidents


def level_for(score, cfg):
    for name, limit in sorted(cfg["levels"].items(), key=lambda kv: -kv[1]):
        if score >= limit:
            return name
    return "INFO"


def make_incident(group, cfg):
    group = sorted(group, key=lambda a: a.ts)
    # only the highest alert of each rule counts, so ten repeats do not inflate the score
    best = {}
    for a in group:
        if a.rule not in best or SEV_ORDER[a.severity] > SEV_ORDER[best[a.rule].severity]:
            best[a.rule] = a
    score = sum(cfg["severity_weights"][a.severity] for a in best.values())
    tactics = []
    for a in group:
        if a.tactic and a.tactic not in tactics:
            tactics.append(a.tactic)
    score += cfg["stage_bonus"] * max(0, len(tactics) - 1)
    score = min(score, 100)
    ents = {}
    for a in group:
        for k in a.key_entities():
            kind, _, val = k.partition(":")
            ents.setdefault(kind, set()).add(val)
    order = cfg["tactic_order"]
    tactics.sort(key=lambda t: order.index(t) if t in order else 99)
    return {"score": score, "level": level_for(score, cfg), "start": group[0].ts, "end": group[-1].ts,
            "tactics": tactics, "rules": sorted(best), "ips": sorted(ents.get("ip", [])),
            "users": sorted(ents.get("user", [])), "alerts": group}
