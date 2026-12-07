import html
import json
import os


def write(incs, summary, out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "incidents": incs}, f, indent=2)
    rows = []
    for i in incs:
        fl = "".join("<li><b>%s</b> [%s] %s - %s <i>(%s)</i></li>" % (
            html.escape(x["time"]), x["severity"], html.escape(x["rule"]), html.escape(x["message"]), x["technique"]) for x in i["findings"])
        rows.append("<section class=%s><h2>%s - %s (score %d, %s)</h2><p>Host <b>%s</b>, attacker IPs: %s, stages: %s</p><ul>%s</ul></section>" % (
            i["severity"], i["id"], html.escape(i["verdict"]), i["score"], i["severity"], html.escape(i["host"]),
            html.escape(", ".join(i["attacker_ips"]) or "none"), " &gt; ".join(i["stages"]), fl))
    page = ("<!doctype html><meta charset=utf-8><title>Web shell report</title><style>body{font-family:sans-serif;margin:2em}"
            "section{border-left:6px solid #888;padding:.5em 1em;margin:1em 0;background:#f6f6f6}.critical{border-color:#b00020}"
            ".high{border-color:#e65100}.medium{border-color:#f9a825}.low{border-color:#2e7d32}</style>"
            "<h1>Web shell intrusion report</h1><p>%d requests, %d events, %d findings, %d incidents</p>%s") % (
        summary["requests"], summary["events"], summary["findings"], len(incs), "".join(rows))
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write(page)
