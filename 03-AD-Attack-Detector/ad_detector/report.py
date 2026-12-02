"""JSON, Markdown, HTML and terminal output."""
import html
import json
from datetime import datetime

PREPARED_BY = "Prepared by: Satish R (github.com/Satish-R01)"
COLORS = {"CRITICAL": "#b3123a", "HIGH": "#d9480f", "MEDIUM": "#b7791f", "LOW": "#2b6cb0", "INFO": "#718096"}


def ts(t):
    return t.strftime("%Y-%m-%d %H:%M:%S")


def alert_dict(a):
    return {"time": ts(a.ts), "rule": a.rule, "severity": a.severity, "title": a.title, "mitre": a.mitre,
            "tactic": a.tactic, "host": a.host, "user": a.user, "ip": a.ip, "evidence": a.evidence, "count": a.count}


def build(incidents, events, alerts, bad):
    return {"tool": "ad_detector", "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "events_read": len(events), "bad_lines": bad, "alerts": len(alerts),
            "incidents": [{"id": i["id"], "score": i["score"], "level": i["level"], "start": ts(i["start"]), "end": ts(i["end"]),
                           "tactics": i["tactics"], "rules": i["rules"], "ips": i["ips"], "users": i["users"],
                           "timeline": [alert_dict(a) for a in i["alerts"]]} for i in incidents]}


def to_json(data):
    return json.dumps(data, indent=2)


def to_markdown(data):
    out = ["# AD Attack Detection Report", "", PREPARED_BY, "",
           "Events read: %d, alerts: %d, incidents: %d" % (data["events_read"], data["alerts"], len(data["incidents"])), ""]
    for i in data["incidents"]:
        out += ["## %s: %s (score %d)" % (i["id"], i["level"], i["score"]), "",
                "- Window: %s to %s" % (i["start"], i["end"]),
                "- Stages: %s" % " > ".join(i["tactics"]),
                "- IPs: %s" % (", ".join(i["ips"]) or "-"), "- Accounts: %s" % (", ".join(i["users"]) or "-"), "",
                "| Time | Sev | MITRE | Alert | Evidence |", "|---|---|---|---|---|"]
        for a in i["timeline"]:
            out.append("| %s | %s | %s | %s | %s |" % (a["time"], a["severity"], a["mitre"], a["title"], a["evidence"].replace("|", "/")))
        out.append("")
    return "\n".join(out)


def e(x):
    return html.escape(str(x))


def to_html(data):
    p = ["<!DOCTYPE html><html><head><meta charset='utf-8'><title>AD Attack Detection Report</title><style>",
         "body{font-family:Arial,Helvetica,sans-serif;margin:0;color:#1a202c;background:#f4f6f8}",
         ".head{background:#0f1b2d;color:#fff;padding:22px 32px}.head h1{margin:0 0 6px;font-size:24px}",
         ".by{color:#7ee0b5;font-size:14px}.wrap{padding:20px 32px}",
         ".cards{display:flex;gap:12px;margin-bottom:18px}.card{background:#fff;border-radius:6px;padding:12px 18px;border:1px solid #dde3ea}",
         ".card b{font-size:24px;display:block}table{border-collapse:collapse;width:100%;background:#fff;margin-bottom:14px;font-size:12.5px}",
         "th,td{border:1px solid #dde3ea;padding:5px 8px;text-align:left;vertical-align:top}th{background:#e8edf3}",
         ".tag{color:#fff;border-radius:3px;padding:1px 7px;font-size:12px;font-weight:bold}",
         "code{font-family:DejaVu Sans Mono,monospace;font-size:11.5px}h2{font-size:17px;margin:18px 0 6px}",
         ".meta{font-size:13px;margin-bottom:6px}</style></head><body><div class='head'><h1>AD Attack Detection Report</h1>",
         "<div class='by'>%s</div><div style='font-size:12px;margin-top:4px'>Generated %s</div></div><div class='wrap'>" % (e(PREPARED_BY), e(data["generated"])),
         "<div class='cards'><div class='card'><b>%d</b>events read</div><div class='card'><b>%d</b>alerts</div><div class='card'><b>%d</b>incidents</div></div>"
         % (data["events_read"], data["alerts"], len(data["incidents"]))]
    for i in data["incidents"]:
        p.append("<h2>%s <span class='tag' style='background:%s'>%s %d</span></h2>" % (e(i["id"]), COLORS.get(i["level"], "#555"), e(i["level"]), i["score"]))
        p.append("<div class='meta'>%s to %s | Stages: %s<br>IPs: <code>%s</code> | Accounts: <code>%s</code></div>"
                 % (e(i["start"]), e(i["end"]), e(" > ".join(i["tactics"])), e(", ".join(i["ips"]) or "-"), e(", ".join(i["users"]) or "-")))
        p.append("<table><tr><th>Time</th><th>Sev</th><th>MITRE</th><th>Alert</th><th>Evidence</th></tr>")
        for a in i["timeline"]:
            p.append("<tr><td>%s</td><td><span class='tag' style='background:%s'>%s</span></td><td>%s</td><td>%s</td><td><code>%s</code></td></tr>"
                     % (e(a["time"][11:]), COLORS[a["severity"]], a["severity"], e(a["mitre"]), e(a["title"]), e(a["evidence"])))
        p.append("</table>")
    p.append("</div></body></html>")
    return "".join(p)


def text_summary(data, top=10):
    lines = ["Events read: %d   Alerts: %d   Incidents: %d" % (data["events_read"], data["alerts"], len(data["incidents"])), "",
             "{:<8} {:<6} {:<9} {:<16} {}".format("ID", "SCORE", "LEVEL", "SOURCE IP", "STAGES")]
    for i in data["incidents"][:top]:
        lines.append("{:<8} {:<6} {:<9} {:<16} {}".format(i["id"], i["score"], i["level"], (i["ips"] or ["-"])[0], " > ".join(i["tactics"])))
    return "\n".join(lines)


def text_timeline(incident):
    lines = ["%s  %s %d  accounts: %s" % (incident["id"], incident["level"], incident["score"], ", ".join(incident["users"]) or "-")]
    for a in incident["timeline"]:
        lines.append("  %s  [%-8s] %-11s %s" % (a["time"][11:], a["severity"], a["mitre"], a["title"]))
    return "\n".join(lines)
