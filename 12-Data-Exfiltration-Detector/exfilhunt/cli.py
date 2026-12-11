import argparse
from pathlib import Path
from . import config, parser, detectors, correlate, report


def load_dir(d):
    d = Path(d)
    data, bad = {}, 0
    for key, name in (("proxy", "proxy.jsonl"), ("dns", "dns.jsonl"), ("audit", "fileshare.jsonl"), ("endpoint", "endpoint.jsonl")):
        p = d / name
        rows, b = parser.read_jsonl(p) if p.exists() else ([], 0)
        data[key] = rows
        bad += b
    return data, bad


def analyze(d, cfg):
    data, bad = load_dir(d)
    findings = detectors.run_all(data, cfg)
    incidents = correlate.correlate(findings, cfg)
    meta = {"events": sum(len(v) for v in data.values()), "bad_lines": bad, "findings": len(findings)}
    return incidents, meta


def main(argv=None):
    ap = argparse.ArgumentParser(prog="exfilhunt", description="Detect data exfiltration in saved logs")
    ap.add_argument("logdir", help="folder with proxy.jsonl, dns.jsonl, fileshare.jsonl, endpoint.jsonl")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--output", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    incidents, meta = analyze(a.logdir, cfg)
    report.write(incidents, meta, a.output)
    print(f"events={meta['events']} findings={meta['findings']} incidents={len(incidents)}")
    for i in incidents:
        flag = "CONFIRMED" if i["confirmed_exfiltration"] else "suspected"
        print(f"  [{i['severity']:8}] {i['host']:12} score={i['score']:3} {flag} rules={','.join(i['rules'])}")
    return 2 if any(i["severity"] in ("HIGH", "CRITICAL") for i in incidents) else 0
