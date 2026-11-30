"""Score every process chain (root to leaf) by adding up the findings on it."""


def score_chains(roots, findings, cfg):
    weights = cfg["severity_weights"]
    by_guid = {}
    for f in findings:
        by_guid.setdefault(f.guid, []).append(f)
    results = []
    for root in roots:
        total, rules, hosts, flagged = 0, set(), root.event.host, {}
        for node in root.walk():
            for f in by_guid.get(node.guid, []):
                total += weights[f.severity]
                rules.add(f.rule)
                flagged[node.guid] = f.rule
        if total == 0:
            continue
        # a chain with several different rules is more believable than one noisy rule
        total += 5 * max(0, len(rules) - 1)
        results.append({
            "root": root.event.name,
            "host": hosts,
            "start": root.event.time.strftime("%Y-%m-%d %H:%M:%S"),
            "score": min(total, 100),
            "level": level(min(total, 100), cfg),
            "rules": sorted(rules),
            "processes": sum(1 for _ in root.walk()),
            "_root": root,
            "_flagged": flagged,
        })
    results.sort(key=lambda r: -r["score"])
    return results


def level(score, cfg):
    lv = cfg["thresholds"]["levels"]
    if score >= lv["critical"]:
        return "CRITICAL"
    if score >= lv["high"]:
        return "HIGH"
    if score >= lv["medium"]:
        return "MEDIUM"
    return "LOW"
