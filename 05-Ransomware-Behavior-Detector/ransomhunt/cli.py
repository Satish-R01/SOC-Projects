import argparse
import sys

from . import config, correlate, detectors, parser, report


def analyse(path, cfg):
    events, bad = parser.load_events(path)
    findings = detectors.run_all(events, cfg)
    incidents = correlate.build_incidents(findings, cfg)
    return {"events": len(events), "bad_lines": bad, "finding_count": len(findings), "incidents": incidents}


def main(argv=None):
    p = argparse.ArgumentParser(prog="ransomhunt", description="Hunt ransomware behaviour in saved host events (JSON lines).")
    p.add_argument("events", help="JSONL event file")
    p.add_argument("-c", "--config")
    p.add_argument("-o", "--output", default="output")
    a = p.parse_args(argv)
    cfg = config.load(a.config)
    res = analyse(a.events, cfg)
    report.write_all(res, a.output)
    print("%d events, %d findings, %d incidents" % (res["events"], res["finding_count"], len(res["incidents"])))
    for inc in res["incidents"]:
        print("%s %-10s score=%3d %-8s %s" % (inc["id"], inc["host"], inc["score"], inc["severity"], inc["verdict"]))
        print("    stages: " + " > ".join(inc["stages"]) + "   MITRE: " + ", ".join(inc["techniques"]))
    return 1 if any(i["severity"] in ("high", "critical") for i in res["incidents"]) else 0


if __name__ == "__main__":
    sys.exit(main())
