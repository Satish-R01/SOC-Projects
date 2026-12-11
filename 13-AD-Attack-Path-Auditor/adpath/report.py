import html
import json
from pathlib import Path
from .checks import severity


def write(findings, meta, outdir):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    for x in findings:
        x["severity"] = severity(x["score"])
    findings.sort(key=lambda x: -x["score"])
    (out / "report.json").write_text(json.dumps({"meta": meta, "findings": findings}, indent=2), encoding="utf-8")
    rows = "".join(
        f"<tr><td>{x['severity']}</td><td>{x['rule']}</td><td>{html.escape(x['name'])}</td>"
        f"<td>{html.escape(x['object'])}</td><td>{x['mitre']}</td><td><code>{html.escape(x['detail'])}</code></td></tr>"
        for x in findings)
    (out / "report.html").write_text(
        "<!doctype html><meta charset=utf-8><title>AD attack path report</title>"
        "<style>body{font-family:sans-serif;max-width:1100px;margin:2em auto}td,th{border:1px solid #ccc;padding:4px}table{border-collapse:collapse}</style>"
        f"<h1>AD Attack Path Report - {html.escape(meta['domain'])}</h1>"
        f"<p>Domain risk score: <b>{meta['domain_score']}/100</b>, findings: {len(findings)}, attack paths to DA: {meta['paths_to_da']}</p>"
        f"<table><tr><th>Severity</th><th>Rule</th><th>Name</th><th>Object</th><th>MITRE</th><th>Detail</th></tr>{rows}</table>",
        encoding="utf-8")
    return out
