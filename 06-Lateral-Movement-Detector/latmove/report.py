import html
import json
import os

from .correlate import TECH_NAMES


def _clean(incs):
    return [{**i, "findings": [{k: v for k, v in f.items() if k != "_t"} for f in i["findings"]]} for i in incs]


def write(incs, summary, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "incidents": _clean(incs)}, f, indent=2)
    rows = []
    for i in incs:
        fr = "".join("<tr><td>%s</td><td>%s</td><td>%s -&gt; %s</td><td>%s</td><td>%s</td></tr>" % (
            f["ts"], f["rule"], html.escape(f["src"]), html.escape(f["dst"]), f["technique"], html.escape(f["detail"]))
            for f in i["findings"])
        rows.append("<h2>%s - score %d (%s)</h2><p><b>%s</b></p><p>Path: %s<br>Users: %s<br>MITRE: %s</p>"
                    "<table><tr><th>Time</th><th>Rule</th><th>Edge</th><th>MITRE</th><th>Detail</th></tr>%s</table>" % (
                        i["id"], i["score"], i["severity"], html.escape(i["verdict"]),
                        html.escape(" -> ".join(i["path"]) or "-"), html.escape(", ".join(i["users"])),
                        ", ".join("%s %s" % (t, TECH_NAMES.get(t, "")) for t in i["techniques"]), fr))
    doc = ("<!doctype html><meta charset=utf-8><title>Lateral Movement Report</title><style>body{font-family:sans-serif;"
           "margin:2em}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px;font-size:13px}</style>"
           "<h1>Lateral Movement Report</h1><p>%d events, %d findings, %d incidents</p>%s" % (
               summary["events"], summary["findings"], len(incs), "".join(rows)))
    with open(os.path.join(outdir, "report.html"), "w", encoding="utf-8") as f:
        f.write(doc)
