import argparse

from . import config, correlate, detectors, parser, report


def analyze(path, cfg):
    events, bad = parser.load(path)
    findings = detectors.run_all(events, cfg)
    incs = correlate.build_incidents(findings, cfg)
    return {"events": len(events), "bad_lines": bad, "findings": len(findings)}, incs


def main(argv=None):
    ap = argparse.ArgumentParser(prog="creddump", description="Credential dumping detector (saved logs only)")
    ap.add_argument("events", help="Sysmon style JSON lines file")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    a = ap.parse_args(argv)
    summary, incs = analyze(a.events, config.load(a.config))
    report.write(incs, summary, a.out)
    print("%d events, %d findings, %d incidents" % (summary["events"], summary["findings"], len(incs)))
    for i in incs:
        print("%s score=%3d %-8s %s" % (i["id"], i["score"], i["severity"], i["verdict"]))
        print("    host: %s   stages: %s   MITRE: %s" % (i["host"], " > ".join(i["stages"]), ", ".join(i["techniques"])))
    return 1 if any(i["severity"] in ("high", "critical") for i in incs) else 0
