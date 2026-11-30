"""Command line interface: analyze, tree, rules."""
import argparse
import os
import sys

from . import detections, report, scoring
from .config import load_config
from .parser import load_events
from .tree import build_trees, render_text


def run(args):
    cfg = load_config(args.config)
    events, bad = load_events(args.logfile)
    if args.host:
        events = [e for e in events if e.host == args.host]
    roots, nodes = build_trees(events)
    findings = detections.run_all(list(nodes.values()), cfg)
    findings = [f for f in findings if f.severity in sev_filter(args.min_severity)]
    chains = scoring.score_chains(roots, findings, cfg)
    return cfg, events, bad, roots, findings, chains


def sev_filter(minimum):
    order = ["LOW", "MEDIUM", "HIGH"]
    return order[order.index(minimum):]


def cmd_analyze(args):
    cfg, events, bad, roots, findings, chains = run(args)
    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)
        writers = {"report.json": report.to_json, "report.md": report.to_markdown, "report.html": report.to_html}
        for name, fn in writers.items():
            with open(os.path.join(args.output_dir, name), "w", encoding="utf-8") as fh:
                fh.write(fn(events, findings, chains, bad))
    if args.json:
        print(report.to_json(events, findings, chains, bad))
    else:
        s = report.summary(events, findings, chains, bad)
        print("Events read: {events_read}   Bad lines: {bad_lines}".format(**s))
        print("Findings: {findings}   Suspicious chains: {suspicious_chains}".format(**s))
        print()
        print("{:<6} {:<9} {:<10} {:<16} {}".format("SCORE", "LEVEL", "HOST", "ROOT", "RULES"))
        for c in chains[: args.top]:
            print("{:<6} {:<9} {:<10} {:<16} {}".format(c["score"], c["level"], c["host"], c["root"], "; ".join(c["rules"])[:70]))
        if chains:
            print("\nTop chain:")
            print(report.chain_tree(chains[0]))
    return 1 if chains else 0


def cmd_tree(args):
    cfg, events, bad, roots, findings, chains = run(args)
    mark = {f.guid: f.rule for f in findings}
    for r in roots:
        if args.root and r.event.name != args.root.lower():
            continue
        if len(r.children) or args.all:
            print("\n".join(render_text(r, mark=mark)))
            print()
    return 0


def cmd_rules(args):
    cfg = load_config(args.config)
    for r in cfg["parent_child_rules"]:
        print("[{}] {}: {} -> {}".format(r["severity"], r["name"], "/".join(r["parents"]), "/".join(r["children"])))
    for r in cfg["cmdline_rules"]:
        print("[{}] {}: /{}/".format(r["severity"], r["name"], r["pattern"]))
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="sysmon_tree", description="Find odd parent-child chains in Sysmon logs.")
    sub = p.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("logfile", help="Sysmon events, JSON lines")
    common.add_argument("-c", "--config", help="rules file (default config.yaml)")
    common.add_argument("--host", help="only this computer name")
    common.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH"], default="LOW")
    a = sub.add_parser("analyze", parents=[common], help="run all detections and score chains")
    a.add_argument("--json", action="store_true", help="print JSON")
    a.add_argument("-o", "--output-dir", help="write report.json, report.md, report.html here")
    a.add_argument("--top", type=int, default=5, help="chains to list")
    a.set_defaults(fn=cmd_analyze)
    t = sub.add_parser("tree", parents=[common], help="print process trees")
    t.add_argument("--root", help="only trees starting with this process name")
    t.add_argument("--all", action="store_true", help="include single process trees")
    t.set_defaults(fn=cmd_tree)
    r = sub.add_parser("rules", help="list rules in the config")
    r.add_argument("-c", "--config")
    r.set_defaults(fn=cmd_rules)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (OSError, ValueError) as exc:
        print("error:", exc, file=sys.stderr)
        return 2
