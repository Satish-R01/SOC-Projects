"""Join findings per host into incidents, attach attacker IPs, score and give a verdict."""
from datetime import timedelta

ORDER = ["probe", "upload", "implant", "access", "execute", "recon", "payload", "persist"]
RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
NAMES = {1: "low", 2: "medium", 3: "high", 4: "critical"}


def build_incidents(findings, cfg):
    gap = timedelta(minutes=cfg["window_minutes"])
    by_host = {}
    for f in findings:
        by_host.setdefault(f["host"], []).append(f)
    groups = []
    for host, fs in by_host.items():
        cur = [fs[0]]
        for f in fs[1:]:
            if f["_t"] - cur[-1]["_t"] > gap:
                groups.append(cur)
                cur = []
            cur.append(f)
        groups.append(cur)
    incs = []
    for g in groups:
        stages = [s for s in ORDER if any(f["stage"] == s for f in g)]
        pts = cfg["severity_points"]
        score = sum(pts[f["severity"]] for f in g) + 10 * len(stages)
        if "implant" in stages and "execute" in stages:
            score += 20      # file dropped AND code ran from it = confirmed web shell
        score = min(100, score)
        sev = NAMES[max(RANK[f["severity"]] for f in g)]
        if stages == ["probe"] or stages == ["upload"]:
            sev, verdict = "low", "Probe or normal upload only - no web shell evidence"
        elif "implant" in stages and "execute" in stages:
            sev = "critical"
            verdict = "Confirmed web shell: file dropped and commands ran from the web server - isolate host"
        elif "execute" in stages:
            verdict = "Web server spawned commands - likely web shell, find the script"
        else:
            verdict = "Suspicious web activity - check the uploaded script"
        ips = sorted({f["ip"] for f in g if f["ip"]})
        incs.append({"id": "", "host": g[0]["host"], "score": score, "severity": sev, "verdict": verdict, "stages": stages,
                     "attacker_ips": ips, "techniques": sorted({f["technique"] for f in g}),
                     "start": g[0]["time"], "end": g[-1]["time"],
                     "findings": [{k: v for k, v in f.items() if k != "_t"} for f in g]})
    incs.sort(key=lambda i: -i["score"])
    for n, i in enumerate(incs, 1):
        i["id"] = "INC-%03d" % n
    return incs
