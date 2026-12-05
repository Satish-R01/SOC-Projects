"""Join findings into incidents (connected hosts), find the movement path and score it."""

TECH_NAMES = {"T1021": "Remote Services", "T1021.001": "Remote Desktop Protocol", "T1021.002": "SMB/Admin Shares",
              "T1047": "WMI", "T1053.005": "Scheduled Task", "T1569.002": "Service Execution",
              "T1078.002": "Domain Accounts"}


def _components(findings, gap):
    """Union findings that share a host, then split a group where there is a long quiet gap."""
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for f in findings:
        parent[find(f["src"].lower())] = find(f["dst"].lower())
    groups = {}
    for f in findings:
        groups.setdefault(find(f["dst"].lower()), []).append(f)
    out = []
    for g in groups.values():
        g.sort(key=lambda f: f["_t"])
        cur = [g[0]]
        for f in g[1:]:
            if f["_t"] - cur[-1]["_t"] > gap:
                out.append(cur)
                cur = []
            cur.append(f)
        out.append(cur)
    return out


def longest_path(findings):
    """Longest time-ordered hop chain src -> dst -> next dst (each hop later than the one before)."""
    edges = sorted({(f["src"], f["dst"], f["_t"]) for f in findings if f["src"] not in ("", "?")}, key=lambda x: x[2])
    best = []

    def walk(path, t):
        nonlocal best
        if len(path) > len(best):
            best = list(path)
        for s, d, et in edges:
            if s == path[-1] and et >= t and d not in path:
                walk(path + [d], et)

    for s, d, et in edges:
        walk([s, d], et)
    return best


def verdict(score, hops, tier0):
    if tier0 and hops >= 2:
        return "Domain compromise path - reached tier 0"
    if hops >= 3:
        return "Active lateral movement chain"
    if score >= 40:
        return "Likely lateral movement"
    return "Suspicious remote activity"


def build_incidents(findings, cfg):
    incs = []
    for comp in _components(findings, cfg["incident_gap_seconds"]):
        comp.sort(key=lambda f: f["_t"])
        path = longest_path(comp)
        hops = max(len(path) - 1, 0)
        tier0 = any(h.lower() in cfg["_tier0"] for h in path) or any(f["dst"].lower() in cfg["_tier0"] for f in comp)
        score = sum(cfg["severity_points"][f["severity"]] for f in comp) + hops * cfg["hop_points"]
        if tier0:
            score += cfg["tier0_bonus"]
        score = min(score, 100)
        sev = "critical" if score >= 80 else "high" if score >= 50 else "medium" if score >= 25 else "low"
        incs.append({"score": score, "severity": sev, "path": path, "hops": hops, "tier0": tier0,
                     "verdict": verdict(score, hops, tier0),
                     "techniques": sorted({f["technique"] for f in comp}),
                     "users": sorted({f["user"] for f in comp if f["user"]}), "findings": comp,
                     "start": comp[0]["ts"], "end": comp[-1]["ts"]})
    incs.sort(key=lambda i: -i["score"])
    for n, i in enumerate(incs, 1):
        i["id"] = "INC-%03d" % n
    return incs
