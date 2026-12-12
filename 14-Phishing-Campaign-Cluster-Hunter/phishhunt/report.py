TITLE = 'Phishing Campaign Cluster Hunter'

import csv
import html
import json
from pathlib import Path


def severity(score):
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def write(findings, meta, outdir):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    for x in findings:
        x["severity"] = severity(x["score"])
    findings.sort(key=lambda x: -x["score"])
    (out / "report.json").write_text(json.dumps({"meta": meta, "findings": findings}, indent=2), encoding="utf-8")
    with open(out / "findings.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["severity", "score", "rule", "name", "object", "ref", "detail", "fix"])
        for x in findings:
            w.writerow([x["severity"], x["score"], x["rule"], x["name"], x["object"], x["ref"], x["detail"], x["fix"]])
    rows = "".join(
        f"<tr><td>{x['severity']}</td><td>{x['score']}</td><td>{x['rule']}</td><td>{html.escape(x['name'])}</td>"
        f"<td>{html.escape(str(x['object']))}</td><td>{html.escape(x['ref'])}</td>"
        f"<td><code>{html.escape(x['detail'])}</code></td><td>{html.escape(x['fix'])}</td></tr>"
        for x in findings)
    summary = " | ".join(f"{k}: {html.escape(str(v))}" for k, v in meta.items())
    (out / "report.html").write_text(
        "<!doctype html><meta charset=utf-8><title>%(t)s</title>"
        "<style>body{font-family:sans-serif;max-width:1200px;margin:2em auto}td,th{border:1px solid #ccc;padding:4px;vertical-align:top}table{border-collapse:collapse}</style>"
        "<h1>%(t)s</h1><p>" % {"t": TITLE} + summary + "</p>"
        "<table><tr><th>Severity</th><th>Score</th><th>Rule</th><th>Name</th><th>Object</th><th>Reference</th><th>Detail</th><th>Fix</th></tr>" + rows + "</table>",
        encoding="utf-8")
    return out
