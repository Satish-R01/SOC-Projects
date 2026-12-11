import argparse
from . import config, loader, checks, report


def analyze(d, cfg):
    snap = loader.load_snapshot(d)
    findings = checks.run_all(snap, cfg)
    meta = {
        "domain": "lab.example",
        "users": len(snap["users"]), "groups": len(snap["groups"]), "computers": len(snap["computers"]),
        "bad_files": snap["_bad_files"],
        "domain_score": checks.domain_score(findings),
        "paths_to_da": sum(1 for x in findings if x["rule"] == "ADP011"),
    }
    return findings, meta


def main(argv=None):
    ap = argparse.ArgumentParser(prog="adpath", description="Audit an offline AD snapshot for attack paths and misconfigurations")
    ap.add_argument("snapshot", help="folder with users.json, groups.json, computers.json, acls.json, gpos.json, sessions.json")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--output", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    findings, meta = analyze(a.snapshot, cfg)
    report.write(findings, meta, a.output)
    print(f"users={meta['users']} computers={meta['computers']} findings={len(findings)} "
          f"paths_to_da={meta['paths_to_da']} domain_score={meta['domain_score']}/100")
    for x in findings:
        print(f"  [{x['severity']:8}] {x['rule']} {x['object']:16} {x['detail']}")
    return 2 if any(x["severity"] in ("HIGH", "CRITICAL") for x in findings) else 0
