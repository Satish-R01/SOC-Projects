import argparse
from pathlib import Path
from . import config, analyzer, report

FIX = {"campaign": "Purge all matching mails from mailboxes, block sender domain and URL hosts at gateway/proxy, reset passwords of anyone who clicked.",
       "single": "Block sender domain, report to the mailbox owner and check for clicks in proxy logs."}


def analyze(folder, cfg):
    emails = []
    for p in sorted(Path(folder).glob("*.eml")):
        try:
            e = analyzer.parse_eml(p)
        except Exception:
            continue
        e["score"], e["hits"] = analyzer.score_email(e, cfg)
        emails.append(e)
    camps = analyzer.cluster(emails, cfg)
    findings = []
    for c in camps:
        findings.append({"rule": "PHC001" if c["kind"] == "campaign" else "PHC002",
                         "name": "Phishing campaign" if c["kind"] == "campaign" else "Single suspicious mail",
                         "object": c["id"], "score": c["score"], "ref": ", ".join(c["mitre"]),
                         "detail": f"{len(c['emails'])} mails to {len(c['recipients'])} users from {', '.join(c['sender_domains'])}; rules: {', '.join(c['top_rules'])}",
                         "fix": FIX[c["kind"]]})
    meta = {"emails": len(emails), "flagged": sum(1 for e in emails if e["score"] >= 30),
            "campaigns": sum(1 for c in camps if c["kind"] == "campaign")}
    return findings, meta, emails, camps


def main(argv=None):
    ap = argparse.ArgumentParser(prog="phishhunt", description="Cluster saved .eml phishing mails into scored campaigns")
    ap.add_argument("folder", help="folder with .eml files")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--output", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    findings, meta, emails, camps = analyze(a.folder, cfg)
    report.write(findings, meta, a.output)
    print(f"emails={meta['emails']} flagged={meta['flagged']} campaigns={meta['campaigns']}")
    for x in findings:
        print(f"  [{x['severity']:8}] {x['object']} score={x['score']:3} {x['detail']}")
    return 2 if any(x["severity"] in ("HIGH", "CRITICAL") for x in findings) else 0
