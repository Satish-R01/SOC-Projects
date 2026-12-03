"""Joins alerts into incidents. Two alerts are linked when they share a principal or a public IP and
are close in time. Then every incident gets a score from its alerts and the number of tactics."""
import ipaddress
from datetime import timedelta

SEV_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _outside_ip(ip, cfg):
    """True for a real IP that is not ours (not in trusted_cidrs, not loopback)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False  # AWS service names
    if a.is_loopback:
        return False
    return not any(a in ipaddress.ip_network(c) for c in cfg.get("trusted_cidrs", []))


def _keys(alert, cfg):
    keys = {"p:" + alert.principal}
    if _outside_ip(alert.ip, cfg):
        keys.add("ip:" + alert.ip)
    return keys


def level_for(score, cfg):
    for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if score >= cfg["levels"][name]:
            return name
    return "LOW"


def score_alerts(alerts, cfg):
    w = cfg["severity_weights"]
    tactics = {a.mitre["tactic"] for a in alerts}
    raw = sum(w[a.severity] for a in alerts) + cfg["stage_bonus"] * (len(tactics) - 1)
    return min(100, raw)


def build_incidents(alerts, cfg):
    win = timedelta(minutes=cfg["chain_window_minutes"])
    groups = []  # each: {"alerts": [...], "keys": set, "last": time}
    for a in sorted(alerts, key=lambda x: x.time):
        keys = _keys(a, cfg)
        hits = [g for g in groups if g["keys"] & keys and a.time - g["last"] <= win]
        if not hits:
            groups.append({"alerts": [a], "keys": set(keys), "last": a.time})
            continue
        main = hits[0]
        for g in hits[1:]:  # alert links two groups -> merge them
            main["alerts"].extend(g["alerts"])
            main["keys"] |= g["keys"]
            groups.remove(g)
        main["alerts"].append(a)
        main["keys"] |= keys
        main["last"] = max(main["last"], a.time)
    order = cfg["tactic_order"]
    incidents = []
    for g in groups:
        al = sorted(g["alerts"], key=lambda x: x.time)
        score = score_alerts(al, cfg)
        tactics = sorted({a.mitre["tactic"] for a in al}, key=lambda t: order.index(t) if t in order else 99)
        incidents.append({
            "score": score,
            "level": level_for(score, cfg),
            "start": al[0].time.isoformat(),
            "end": al[-1].time.isoformat(),
            "principals": sorted({a.principal for a in al}),
            "ips": sorted({a.ip for a in al if _outside_ip(a.ip, cfg)}),
            "stages": tactics,
            "techniques": sorted({a.mitre["id"] for a in al}),
            "max_severity": max((a.severity for a in al), key=SEV_ORDER.index),
            "alerts": [a.to_dict() for a in al],
        })
    incidents.sort(key=lambda i: (-i["score"], i["start"]))
    for n, inc in enumerate(incidents, 1):
        inc["id"] = "INC-%03d" % n
    return incidents
