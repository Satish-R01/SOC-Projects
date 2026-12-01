"""Command line: hunt, list, rules."""
import argparse
import os
import sys

from . import checks, collector, report, scoring
from .config import load_config


def do_hunt(args):
    cfg = load_config(args.config)
    hosts = collector.find_hosts(args.path)
    if not hosts:
        print("No host folders found in %s (need etc/ or home/ inside)" % args.path, file=sys.stderr)
        return 2
    arts = collector.collect(args.path)
    if args.host:
        arts = [a for a in arts if a.host == args.host]
        hosts = [h for h in hosts if h[0] == args.host]
    findings = scoring.filter_min(checks.run_checks(arts, cfg), args.min_severity)
    results = scoring.score_all(findings, cfg, [h[0] for h in hosts], args.since)
    data = report.build(results, arts, findings)
    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)
        for name, fn in (("report.json", report.to_json), ("report.md", report.to_markdown), ("report.html", report.to_html)):
            with open(os.path.join(args.output_dir, name), "w", encoding="utf-8") as fh:
                fh.write(fn(data))
    if args.json:
        print(report.to_json(data))
    else:
        s = report.summary(data)
        print("Files read: {files_read}   Hosts: {hosts}   Findings: {findings}".format(**s))
        print()
        print(report.text_table(data, args.top))
        worst = data["hosts"][0] if data["hosts"] else None
        if worst and worst["findings"]:
            print("\nTop host: %s" % worst["host"])
            for f in worst["findings"][:6]:
                print("  [%-8s] %-9s %s:%s  %s" % (f["severity"], f["mitre"] or "-", f["path"], f["line"], f["title"]))
            for c in worst["clusters"]:
                print("  linked: %s -> %s" % (c["indicator"], " + ".join(c["kinds"])))
        if data["fleet_indicators"]:
            print("\nSeen on more than one host:")
            for k, v in data["fleet_indicators"].items():
                print("  %s -> %s" % (k, ", ".join(v)))
    return 1 if any(h["findings"] for h in data["hosts"]) else 0


def do_list(args):
    for a in collector.collect(args.path):
        print("%-10s %-14s %-40s %d lines" % (a.host, a.kind, a.path, len(a.lines)))
    return 0


def do_rules(args):
    cfg = load_config(args.config)
    print("Command patterns:")
    for p in cfg["command_patterns"] + cfg.get("profile_patterns", []):
        print("  %-16s %-8s %-10s %s" % (p["id"], p["severity"], p.get("mitre", "-"), p["title"]))
    print("\nMechanisms and MITRE:")
    for k, v in cfg["mitre_by_kind"].items():
        print("  %-14s %s" % (k, v))
    return 0


def build_parser():
    ap = argparse.ArgumentParser(prog="persist_hunter", description="Hunt for Linux persistence in saved host files")
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("hunt", help="scan host folders and score them")
    h.add_argument("path", help="one host folder, or a folder of host folders")
    h.add_argument("-c", "--config", help="rules file (default config.yaml)")
    h.add_argument("--host", help="only this host")
    h.add_argument("--min-severity", default="LOW", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    h.add_argument("--since", help="baseline date YYYY-MM-DD for the recent change bonus")
    h.add_argument("-o", "--output-dir", help="write report.json, report.md, report.html here")
    h.add_argument("--json", action="store_true", help="print JSON")
    h.add_argument("--top", type=int, default=10)
    h.set_defaults(fn=do_hunt)
    l = sub.add_parser("list", help="list the files that will be checked")
    l.add_argument("path")
    l.set_defaults(fn=do_list)
    r = sub.add_parser("rules", help="show loaded rules")
    r.add_argument("-c", "--config")
    r.set_defaults(fn=do_rules)
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (OSError, ValueError) as ex:
        print("error: %s" % ex, file=sys.stderr)
        return 2
