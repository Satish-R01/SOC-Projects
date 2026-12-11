import html
import json
from pathlib import Path


def write(incidents, meta, outdir):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps({"meta": meta, "incidents": incidents}, indent=2), encoding="utf-8")
    rows = []
    for i in incidents:
        fl = "".join(f"<li><b>{html.escape(f['rule'])}</b> {html.escape(f['name'])} ({html.escape(f['mitre'])}): {html.escape(f['detail'])}</li>" for f in i["findings"])
        flag = "CONFIRMED" if i["confirmed_exfiltration"] else "suspected"
        rows.append(f"<h2>{html.escape(i['host'])} - {i['severity']} ({i['score']}) - {flag}</h2><p>{i['start']} to {i['end']}</p><ul>{fl}</ul>")
    body = "\n".join(rows) or "<p>No incidents.</p>"
    (out / "report.html").write_text(
        "<!doctype html><meta charset=utf-8><title>Exfiltration report</title>"
        "<style>body{font-family:sans-serif;max-width:900px;margin:2em auto}</style>"
        f"<h1>Data Exfiltration Report</h1><p>Events read: {meta['events']}, bad lines: {meta['bad_lines']}</p>{body}",
        encoding="utf-8")
    return out
