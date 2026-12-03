"""Command line: analyze, timeline, rules."""
import argparse
import os
import sys

from . import config, correlate, detectors, parser as evparser, report


def run(path, cfg, only=None, min_level=None):
    events, bad = evparser.load(path)
    alerts = detectors.run_all(events, cfg, only)
    incidents = correlate.build_incidents(alerts, cfg)
    if min_level:
        limit = cfg["levels"][min_level]
        incidents = [i for i in incidents if i["score"] >= limit]
    return report.build(incidents, events, alerts, bad)


def build_parser():
    p = argparse.ArgumentParser(prog="cloudhunt", description="Hunt for attacker behaviour in AWS CloudTrail logs")
    p.add_argument("-c", "--config", help="rules file (default config.yaml)")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="run all detections and print incidents")
    a.add_argument("path", help="CloudTrail file or folder (.json, .jsonl, .json.gz)")
    a.add_argument("--only", nargs="+", metavar="RULE", help="only these rules, e.g. IAM_PRIVESC S3_EXFIL")
    a.add_argument("--min-level", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], help="hide incidents below this level")
    a.add_argument("-o", "--out", help="folder for report.json, report.md and report.html")
    a.add_argument("--json", action="store_true", help="print JSON instead of text")
    a.add_argument("--top", type=int, default=10)
    t = sub.add_parser("timeline", help="print the alert timeline of every incident")
    t.add_argument("path")
    t.add_argument("--incident", help="only this id, e.g. INC-001")
    sub.add_parser("rules", help="list the detections and MITRE mapping")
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
            print("%-15s %-10s %-9s %s" % (rule, m["id"], m["severity"], m["tactic"]))
        return 0
    if not os.path.exists(args.path):
        print("path not found: %s" % args.path, file=sys.stderr)
        return 2
    only = [r.upper() for r in args.only] if getattr(args, "only", None) else None
    unknown = [r for r in (only or []) if r not in detectors.RULES]
    if unknown:
        print("unknown rule: %s" % ", ".join(unknown), file=sys.stderr)
        return 2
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
    print(report.to_json(data) if args.json else report.text_summary(data, args.top))
    return 1 if data["incidents"] else 0
