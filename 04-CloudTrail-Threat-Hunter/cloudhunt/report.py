"""JSON, Markdown, HTML and terminal output."""
import html
import json
from collections import Counter


def build(incidents, events, alerts, bad):
    return {
        "summary": {
            "events": len(events),
            "bad_records": bad,
            "alerts": len(alerts),
            "incidents": len(incidents),
            "by_rule": dict(Counter(a.rule for a in alerts)),
            "by_level": dict(Counter(i["level"] for i in incidents)),
            "principals_seen": len({e.principal for e in events}),
        },
        "incidents": incidents,
    }


def to_json(data):
    return json.dumps(data, indent=2)


def _short(p):
    return p.split("/")[-1] if "/" in p else p


def text_summary(data, top=10):
    s = data["summary"]
    lines = ["Events read: %d   Alerts: %d   Incidents: %d" % (s["events"], s["alerts"], s["incidents"]), ""]
    if not data["incidents"]:
        lines.append("No incidents. Clean.")
        return "\n".join(lines)
    lines.append("%-8s %-6s %-9s %-22s %s" % ("ID", "SCORE", "LEVEL", "PRINCIPAL", "STAGES"))
    for inc in data["incidents"][:top]:
        lines.append("%-8s %-6d %-9s %-22s %s" % (inc["id"], inc["score"], inc["level"],
                                                  ", ".join(_short(p) for p in inc["principals"])[:22],
                                                  " > ".join(inc["stages"])))
    return "\n".join(lines)


def text_timeline(inc):
    lines = ["%s  score %d  %s  (%s)" % (inc["id"], inc["score"], inc["level"], ", ".join(inc["techniques"]))]
    for a in inc["alerts"]:
        lines.append("  %s  %-8s %-15s %-10s %s" % (a["time"][:19], a["severity"], a["rule"], a["mitre"]["id"], a["summary"]))
    return "\n".join(lines)


def to_markdown(data):
    s = data["summary"]
    out = ["# CloudTrail Threat Hunt Report", "",
           "Events: %d | Alerts: %d | Incidents: %d" % (s["events"], s["alerts"], s["incidents"]), "",
           "| ID | Score | Level | Principals | Stages | MITRE |", "|---|---|---|---|---|---|"]
    for i in data["incidents"]:
        out.append("| %s | %d | %s | %s | %s | %s |" % (i["id"], i["score"], i["level"],
                   ", ".join(_short(p) for p in i["principals"]), " > ".join(i["stages"]), ", ".join(i["techniques"])))
    for i in data["incidents"]:
        out += ["", "## %s (%s)" % (i["id"], i["level"]), ""]
        for a in i["alerts"]:
            out.append("- `%s` **%s** %s - %s" % (a["time"][:19], a["rule"], a["mitre"]["id"], a["summary"]))
    return "\n".join(out) + "\n"


COLORS = {"CRITICAL": "#d7263d", "HIGH": "#f46036", "MEDIUM": "#e2b400", "LOW": "#2e86ab"}


def to_html(data):
    e = html.escape
    s = data["summary"]
    rows = []
    for i in data["incidents"]:
        alerts = "".join("<li><code>%s</code> <b>%s</b> %s &ndash; %s</li>" % (e(a["time"][:19]), e(a["rule"]),
                         e(a["mitre"]["id"]), e(a["summary"])) for a in i["alerts"])
        rows.append("<tr><td>%s</td><td>%d</td><td><span class='lv' style='background:%s'>%s</span></td><td>%s</td>"
                    "<td>%s</td><td><ul>%s</ul></td></tr>" % (e(i["id"]), i["score"], COLORS[i["level"]], e(i["level"]),
                    e(", ".join(_short(p) for p in i["principals"])), e(" > ".join(i["stages"])), alerts))
    return """<!doctype html><html><head><meta charset="utf-8"><title>CloudTrail Threat Hunt</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;background:#0f172a;color:#e2e8f0;margin:30px}
table{border-collapse:collapse;width:100%%}td,th{border:1px solid #334155;padding:8px;vertical-align:top}
th{background:#1e293b}.lv{padding:2px 8px;border-radius:6px;color:#fff;font-weight:bold}
.cards{display:flex;gap:14px;margin:16px 0}.card{background:#1e293b;padding:14px 20px;border-radius:10px}
.card b{display:block;font-size:26px;color:#38bdf8}ul{margin:0;padding-left:18px}</style></head><body>
<h1>CloudTrail Threat Hunt Report</h1>
<div class="cards"><div class="card"><b>%d</b>events</div><div class="card"><b>%d</b>alerts</div>
<div class="card"><b>%d</b>incidents</div><div class="card"><b>%d</b>principals</div></div>
<table><tr><th>ID</th><th>Score</th><th>Level</th><th>Principals</th><th>Stages</th><th>Alerts</th></tr>%s</table>
<p>Made with cloudhunt. Sample data is fake.</p></body></html>""" % (s["events"], s["alerts"], s["incidents"],
                                                                    s["principals_seen"], "".join(rows))
