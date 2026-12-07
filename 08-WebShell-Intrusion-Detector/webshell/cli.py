import argparse

from . import config, correlate, detectors, parser, report


def analyze(access, events, cfg):
    reqs, bad1 = parser.load_access(access)
    evs, bad2 = parser.load_events(events)
    findings = detectors.run_all(reqs, evs, cfg)
    incs = correlate.build_incidents(findings, cfg) if findings else []
    return {"requests": len(reqs), "events": len(evs), "bad_lines": bad1 + bad2, "findings": len(findings)}, incs


def main(argv=None):
    ap = argparse.ArgumentParser(prog="webshell", description="Web shell intrusion detector (saved logs only)")
    ap.add_argument("access_log", help="web server access log (combined format + host=NAME)")
    ap.add_argument("events", help="host events JSON lines (file_create, process)")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    a = ap.parse_args(argv)
    summary, incs = analyze(a.access_log, a.events, config.load(a.config))
    report.write(incs, summary, a.out)
    print("%d requests, %d events, %d findings, %d incidents" % (summary["requests"], summary["events"], summary["findings"], len(incs)))
    for i in incs:
        print("%s score=%3d %-8s %s" % (i["id"], i["score"], i["severity"], i["verdict"]))
        print("    host: %s   attacker: %s   stages: %s   MITRE: %s" % (
            i["host"], ", ".join(i["attacker_ips"]) or "-", " > ".join(i["stages"]), ", ".join(i["techniques"])))
    return 1 if any(i["severity"] in ("high", "critical") for i in incs) else 0
