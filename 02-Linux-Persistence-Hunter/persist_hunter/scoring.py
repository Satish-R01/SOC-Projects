"""Scores each host and links findings that share an indicator (same IP, domain or path)."""
from collections import defaultdict

SEV_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def level_for(score, cfg):
    for name, floor in sorted(cfg["levels"].items(), key=lambda kv: -kv[1]):
        if score >= floor:
            return name
    return "NONE"


def filter_min(findings, minimum):
    return [f for f in findings if SEV_ORDER[f.severity] >= SEV_ORDER[minimum]]


def find_clusters(findings):
    """Group findings of one host by shared indicator. A cluster needs 2 or more different places."""
    by_ind = defaultdict(list)
    for f in findings:
        for ind in f.indicators:
            by_ind[ind].append(f)
    clusters = []
    for ind, items in by_ind.items():
        kinds = sorted({f.kind for f in items})
        if len(kinds) >= 2:
            clusters.append({
                "indicator": ind,
                "kinds": kinds,
                "paths": sorted({f.path for f in items}),
                "mitre": sorted({f.mitre for f in items if f.mitre}),
            })
    return sorted(clusters, key=lambda c: (-len(c["kinds"]), c["indicator"]))


def fleet_indicators(findings):
    """Indicators that show up on more than one host."""
    hosts = defaultdict(set)
    for f in findings:
        for ind in f.indicators:
            hosts[ind].add(f.host)
    return {k: sorted(v) for k, v in hosts.items() if len(v) > 1}


def is_recent(modified, baseline):
    return bool(modified) and bool(baseline) and str(modified)[:10] >= str(baseline)[:10]


def score_host(findings, clusters, cfg, baseline=None):
    if not findings:
        return 0
    w = cfg["severity_weights"]
    weights = sorted((w[f.severity] for f in findings), reverse=True)
    score = weights[0] + 0.2 * sum(weights[1:])
    score += min(2, len(clusters)) * cfg.get("cluster_bonus", 15)
    if any(is_recent(f.modified, baseline) for f in findings):
        score += cfg.get("recent_bonus", 5)
    return int(min(100, round(score)))


def score_all(findings, cfg, hosts, baseline=None):
    baseline = baseline or cfg.get("baseline_date")
    results = []
    for h in hosts:
        hf = [f for f in findings if f.host == h]
        cl = find_clusters(hf)
        s = score_host(hf, cl, cfg, baseline)
        kinds = sorted({f.kind for f in hf})
        results.append({"host": h, "score": s, "level": level_for(s, cfg) if hf else "CLEAN",
                        "findings": hf, "clusters": cl, "mechanisms": kinds})
    return sorted(results, key=lambda r: (-r["score"], r["host"]))


def timeline(findings):
    dated = [f for f in findings if f.modified]
    return sorted(dated, key=lambda f: (f.modified, f.host))
