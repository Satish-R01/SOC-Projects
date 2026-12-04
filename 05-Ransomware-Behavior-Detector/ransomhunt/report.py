import html
import json
import os


def write_json(result, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)


def write_html(result, path):
    rows = []
    for inc in result["incidents"]:
        fl = "".join("<tr><td>%s</td><td>%s</td><td>%s %s</td><td>%s</td><td>%s</td></tr>" % (
            html.escape(f["time"][11:19]), html.escape(f["stage"]), f["technique"], html.escape(f["technique_name"]),
            f["severity"], html.escape(f["evidence"])) for f in inc["findings"])
        rows.append("<h2>%s %s <span class='%s'>%s (%d)</span></h2><p>%s</p><p>Stages: %s</p>"
                    "<table><tr><th>Time</th><th>Stage</th><th>MITRE</th><th>Sev</th><th>Evidence</th></tr>%s</table>" % (
                        inc["id"], html.escape(inc["host"]), inc["severity"], inc["severity"], inc["score"],
                        html.escape(inc["verdict"]), " > ".join(inc["stages"]), fl))
    doc = ("<!doctype html><meta charset=utf-8><title>Ransomware Behavior Report</title><style>"
           "body{font-family:sans-serif;margin:2em}table{border-collapse:collapse;width:100%%}"
           "td,th{border:1px solid #ccc;padding:4px;font-size:13px}.critical{color:#b00}.high{color:#c50}</style>"
           "<h1>Ransomware Behavior Report</h1><p>%d events, %d findings, %d incidents</p>%s") % (
        result["events"], result["finding_count"], len(result["incidents"]), "".join(rows))
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)


def write_all(result, outdir):
    os.makedirs(outdir, exist_ok=True)
    write_json(result, os.path.join(outdir, "report.json"))
    write_html(result, os.path.join(outdir, "report.html"))
