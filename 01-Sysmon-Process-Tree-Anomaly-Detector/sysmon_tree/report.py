"""Write results as JSON, Markdown or HTML."""
import html
import json
from collections import Counter

from .tree import render_text

AUTHOR = "Satish R (github.com/Satish-R01)"


def summary(events, findings, chains, bad):
    return {
        "events_read": len(events),
        "bad_lines": bad,
        "findings": len(findings),
        "suspicious_chains": len(chains),
        "by_severity": dict(Counter(f.severity for f in findings)),
    }


def to_json(events, findings, chains, bad):
    out = {
        "prepared_by": AUTHOR,
        "summary": summary(events, findings, chains, bad),
        "chains": [{k: v for k, v in c.items() if not k.startswith("_")} for c in chains],
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(out, indent=2)


def chain_tree(c):
    return "\n".join(render_text(c["_root"], mark=c["_flagged"]))


def to_markdown(events, findings, chains, bad):
    s = summary(events, findings, chains, bad)
    lines = ["# Sysmon process tree report", "", "Prepared by: " + AUTHOR, "",
             "Events read: {events_read}, findings: {findings}, suspicious chains: {suspicious_chains}".format(**s), ""]
    for c in chains:
        lines += ["## {} on {} (score {}, {})".format(c["root"], c["host"], c["score"], c["level"]), "",
                  "```", chain_tree(c), "```", ""]
    lines += ["## Findings", "", "| Time | Severity | Rule | Process | MITRE |", "|---|---|---|---|---|"]
    for f in findings:
        lines.append("| {} | {} | {} | {} | {} |".format(f.time.strftime("%H:%M:%S"), f.severity, f.rule, f.process, f.mitre))
    return "\n".join(lines) + "\n"


CSS = """
body{font-family:Arial,Helvetica,sans-serif;margin:24px;color:#1b1f24;font-size:13px}
h1{margin:0 0 4px 0;font-size:22px} .by{color:#444;margin-bottom:14px}
.cards{display:flex;gap:10px;margin:10px 0 16px 0}
.card{border:1px solid #cfd6dd;border-radius:6px;padding:8px 14px;background:#f6f8fa}
.card b{display:block;font-size:20px}
h2{font-size:15px;margin:16px 0 6px 0}
pre{background:#0f1720;color:#d7e0ea;padding:10px;border-radius:6px;font-size:11.5px;font-family:DejaVu Sans Mono,monospace}
table{border-collapse:collapse;width:100%} th,td{border:1px solid #d0d7de;padding:4px 7px;text-align:left}
th{background:#eaeef2}
.CRITICAL,.HIGH{color:#b42318;font-weight:bold}.MEDIUM{color:#b54708;font-weight:bold}.LOW{color:#555}
"""


def to_html(events, findings, chains, bad):
    s = summary(events, findings, chains, bad)
    e = html.escape
    p = ["<html><head><meta charset='utf-8'><title>Sysmon process tree report</title><style>", CSS, "</style></head><body>",
         "<h1>Sysmon process tree report</h1>",
         "<div class='by'>Prepared by: {}</div>".format(e(AUTHOR)), "<div class='cards'>"]
    for label, val in (("Events read", s["events_read"]), ("Findings", s["findings"]), ("Suspicious chains", s["suspicious_chains"]),
                       ("HIGH", s["by_severity"].get("HIGH", 0)), ("MEDIUM", s["by_severity"].get("MEDIUM", 0))):
        p.append("<div class='card'><b>{}</b>{}</div>".format(val, label))
    p.append("</div><h2>Chains by score</h2><table><tr><th>Score</th><th>Level</th><th>Host</th><th>Root</th><th>Start</th><th>Rules</th></tr>")
    for c in chains:
        p.append("<tr><td>{}</td><td class='{}'>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            c["score"], c["level"], c["level"], e(c["host"]), e(c["root"]), c["start"], e(", ".join(c["rules"]))))
    p.append("</table>")
    for c in chains[:3]:
        p.append("<h2>Tree: {} on {}</h2><pre>{}</pre>".format(e(c["root"]), e(c["host"]), e(chain_tree(c))))
    p.append("<h2>Findings</h2><table><tr><th>Time</th><th>Sev</th><th>Rule</th><th>Detail</th><th>MITRE</th></tr>")
    for f in findings:
        p.append("<tr><td>{}</td><td class='{}'>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            f.time.strftime("%H:%M:%S"), f.severity, f.severity, e(f.rule), e(f.detail[:90]), e(f.mitre)))
    p.append("</table></body></html>")
    return "\n".join(p)
