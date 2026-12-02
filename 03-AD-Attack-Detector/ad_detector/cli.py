"""Command line: analyze, timeline, rules."""
import argparse
import os
import sys

from . import config, correlate, detectors, parser as evparser, report

SEVS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def run(path, cfg, only=None, min_level=None):
    events, bad = evparser.load(path)
    alerts = detectors.run_all(events, cfg, only)
    incidents = correlate.build_incidents(alerts, cfg)
    if min_level:
        limit = cfg["levels"][min_level]
        incidents = [i for i in incidents if i["score"] >= limit]
    return report.build(incidents, events, alerts, bad)


def build_parser():
    p = argparse.ArgumentParser(prog="ad_detector", description="Find AD attacks in Windows Security events")
    p.add_argument("-c", "--config", help="rules file (default config.yaml)")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="run all detections and print incidents")
    a.add_argument("path", help="events file or folder (.jsonl or .json)")
    a.add_argument("--only", nargs="+", metavar="RULE", help="only these rules, e.g. DCSYNC SPRAY")
    a.add_argument("--min-level", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], help="hide incidents below this level")
    a.add_argument("-o", "--out", help="folder for report.json, report.md and report.html")
    a.add_argument("--json", action="store_true", help="print JSON instead of text")
    a.add_argument("--top", type=int, default=10)
    t = sub.add_parser("timeline", help="print the alert timeline of every incident")
    t.add_argument("path")
    t.add_argument("--incident", help="only this id, e.g. INC-001")
    sub.add_parser("rules", help="list the detections and thresholds")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        cfg = config.load(args.config)
    except (OSError, ValueError) as ex:
        print("cannot read config: %s" % ex, file=sys.stderr)
        return 2
    if args.cmd == "rules":
        for rule, m in cfg["mitre"].items():
            print("%-14s %-11s %s" % (rule, m["id"], m["tactic"]))
        print("\nthresholds: AS-REP sweep >= %d users, PtH >= %d hosts, spray >= %d users"
              % (cfg["asrep"]["burst_users"], cfg["pth"]["hosts_threshold"], cfg["spray"]["users_threshold"]))
        return 0
    if not os.path.exists(args.path):
        print("path not found: %s" % args.path, file=sys.stderr)
        return 2
    only = [r.upper() for r in args.only] if getattr(args, "only", None) else None
    data = run(args.path, cfg, only, getattr(args, "min_level", None))
    if args.cmd == "timeline":
        for inc in data["incidents"]:
            if not args.incident or inc["id"] == args.incident.upper():
                print(report.text_timeline(inc))
                print()
        return 1 if data["incidents"] else 0
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        for name, fn in (("report.json", report.to_json), ("report.md", report.to_markdown), ("report.html", report.to_html)):
            with open(os.path.join(args.out, name), "w", encoding="utf-8") as f:
                f.write(fn(data))
        print("reports written to %s" % args.out, file=sys.stderr)
    if args.json:
        print(report.to_json(data))
    else:
        print(report.text_summary(data, args.top))
    return 1 if data["incidents"] else 0
