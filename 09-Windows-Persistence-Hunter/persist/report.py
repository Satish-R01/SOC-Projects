import html
import json
import os


def write(incs, summary, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "incidents": incs}, f, indent=2)
    rows = []
    for i in incs:
        rows.append("<h2>%s - %s (score %d, %s)</h2><p>Host %s | users %s | MITRE %s</p><p><b>%s</b></p><table border=1 cellpadding=4>"
                    "<tr><th>Time</th><th>Mechanism</th><th>Technique</th><th>Severity</th><th>Why</th><th>Detail</th></tr>" % (
                        i["id"], html.escape(i["host"]), i["score"], i["severity"], html.escape(i["host"]),
                        html.escape(", ".join(i["users"])), ", ".join(i["techniques"]), html.escape(i["verdict"])))
        for f in i["findings"]:
            rows.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td></tr>" % tuple(
                html.escape(str(x)) for x in (f["ts"], f["mechanism"], f["technique"], f["severity"], f["why"], f["detail"])))
        rows.append("</table>")
    doc = ("<!doctype html><meta charset=utf-8><title>Persistence Hunter</title><body style='font-family:sans-serif'>"
           "<h1>Windows Persistence Hunter</h1><p>%d events, %d findings, %d incidents. Saved sample data only.</p>%s</body>" % (
               summary["events"], summary["findings"], len(incs), "".join(rows)))
    with open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8") as f:
        f.write(doc)
