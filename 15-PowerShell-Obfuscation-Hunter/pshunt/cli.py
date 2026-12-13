import argparse
from . import config, analyzer, report

FIX = "Isolate the host, collect the decoded script and parent process chain, reset the user's credentials, block the download host at the proxy, and hunt the same strings on other hosts."


def run(path, cfg):
    events = analyzer.load(path)
    for e in events:
        e["analysis"] = analyzer.analyze_event(e, cfg)
    incidents = analyzer.correlate(events, cfg)
    findings = []
    for i, inc in enumerate(incidents, 1):
        names = "; ".join(cfg["rules"][r]["name"] for r in inc["rules"])
        findings.append({"rule": "PSI%03d" % i, "name": "PowerShell incident", "object": inc["host"], "score": inc["score"],
                         "ref": ", ".join(inc["mitre"]),
                         "detail": f"{len(inc['events'])} script block(s) by {', '.join(inc['users'])} from {inc['start']} to {inc['end']}; {', '.join(inc['rules'])}: {names}",
                         "fix": FIX})
    meta = {"events": len(events), "suspicious": sum(1 for e in events if e["analysis"]["rules"]), "incidents": len(incidents)}
    return findings, meta, incidents


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pshunt", description="Hunt obfuscated PowerShell in saved ScriptBlock (4104) events")
    ap.add_argument("events", help="JSONL file of script block events")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--output", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    findings, meta, _ = run(a.events, cfg)
    report.write(findings, meta, a.output)
    print(f"events={meta['events']} suspicious={meta['suspicious']} incidents={meta['incidents']}")
    for x in findings:
        print(f"  [{x['severity']:8}] {x['object']} score={x['score']:3} {x['detail']}")
    return 2 if any(x["severity"] in ("HIGH", "CRITICAL") for x in findings) else 0
