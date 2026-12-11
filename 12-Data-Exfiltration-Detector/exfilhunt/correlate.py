from datetime import timedelta

WEIGHT_KEY = {"EXF001": "large_upload", "EXF002": "cloud_upload", "EXF003": "dns_tunnel",
              "EXF004": "off_hours", "EXF005": "mass_download", "EXF006": "staging"}
COLLECT = {"EXF005", "EXF006"}
EXFIL = {"EXF001", "EXF002", "EXF003"}


def correlate(findings, cfg):
    """Group findings per host inside a time window and score them."""
    win = timedelta(minutes=cfg["correlation_window_minutes"])
    by = {}
    for f in findings:
        by.setdefault(f["host"], []).append(f)
    incidents = []
    for host, fl in by.items():
        fl.sort(key=lambda x: x["ts"])
        groups, cur = [], [fl[0]]
        for f in fl[1:]:
            if f["ts"] - cur[-1]["ts"] <= win:
                cur.append(f)
            else:
                groups.append(cur)
                cur = [f]
        groups.append(cur)
        for g in groups:
            rules = {x["rule"] for x in g}
            score = sum(cfg["weights"][WEIGHT_KEY[r]] for r in rules)
            chain = bool(rules & COLLECT) and bool(rules & EXFIL)
            if chain:
                score += cfg["chain_bonus"]
            score = min(score, 100)
            if score < cfg["min_incident_score"]:
                continue
            sev = "CRITICAL" if score >= 80 else "HIGH" if score >= 60 else "MEDIUM"
            incidents.append({
                "host": host, "score": score, "severity": sev,
                "confirmed_exfiltration": chain,
                "start": g[0]["ts"].isoformat(), "end": g[-1]["ts"].isoformat(),
                "rules": sorted(rules),
                "mitre": sorted({x["mitre"] for x in g}),
                "findings": [{**x, "ts": x["ts"].isoformat()} for x in g],
            })
    return sorted(incidents, key=lambda i: -i["score"])
