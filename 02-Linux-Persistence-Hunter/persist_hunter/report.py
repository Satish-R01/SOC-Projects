"""JSON, Markdown and HTML output, plus the short text summary for the terminal."""
import html
import json
from datetime import datetime

from . import scoring

PREPARED_BY = "Prepared by: Satish R (github.com/Satish-R01)"
COLORS = {"CRITICAL": "#b3123a", "HIGH": "#d9480f", "MEDIUM": "#b7791f", "LOW": "#2b6cb0", "CLEAN": "#2f855a"}


def finding_dict(f):
    return {"host": f.host, "mechanism": f.kind, "path": f.path, "line": f.line_no, "rule": f.rule,
            "title": f.title, "severity": f.severity, "mitre": f.mitre, "evidence": f.evidence,
            "modified": f.modified, "indicators": f.indicators}


def build(results, artifacts, findings):
    return {
        "tool": "persist_hunter",
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "files_read": len(artifacts),
        "hosts": [{"host": r["host"], "score": r["score"], "level": r["level"],
                   "mechanisms": r["mechanisms"], "clusters": r["clusters"],
                   "findings": [finding_dict(f) for f in sorted(r["findings"], key=lambda x: -scoring.SEV_ORDER[x.severity])]}
                  for r in results],
        "fleet_indicators": scoring.fleet_indicators(findings),
        "timeline": [finding_dict(f) for f in scoring.timeline(findings)],
    }


def to_json(data):
    return json.dumps(data, indent=2)


def summary(data):
    n = sum(len(h["findings"]) for h in data["hosts"])
    bad = [h for h in data["hosts"] if h["level"] in ("CRITICAL", "HIGH")]
    return {"files_read": data["files_read"], "hosts": len(data["hosts"]), "findings": n, "hosts_high_or_critical": len(bad)}


def to_markdown(data):
    s = summary(data)
    out = ["# Linux Persistence Hunt Report", "", PREPARED_BY, "",
           "Files read: %d, hosts: %d, findings: %d" % (s["files_read"], s["hosts"], s["findings"]), "",
           "| Host | Score | Level | Mechanisms |", "|---|---|---|---|"]
    for h in data["hosts"]:
        out.append("| %s | %d | %s | %s |" % (h["host"], h["score"], h["level"], ", ".join(h["mechanisms"]) or "-"))
    for h in data["hosts"]:
        if not h["findings"]:
            continue
        out += ["", "## %s (%s, %d)" % (h["host"], h["level"], h["score"]), ""]
        for c in h["clusters"]:
            out.append("- Linked: `%s` appears in %s" % (c["indicator"], ", ".join(c["kinds"])))
        for f in h["findings"]:
            out.append("- **%s** %s: %s (`%s:%s`, %s) `%s`" % (f["severity"], f["mitre"] or "", f["title"], f["path"], f["line"], f["rule"], f["evidence"]))
    if data["fleet_indicators"]:
        out += ["", "## Seen on more than one host", ""]
        for k, v in data["fleet_indicators"].items():
            out.append("- `%s`: %s" % (k, ", ".join(v)))
    return "\n".join(out) + "\n"


def e(x):
    return html.escape(str(x))


def to_html(data):
    s = summary(data)
    p = ["<!DOCTYPE html><html><head><meta charset='utf-8'><title>Persistence Hunt Report</title><style>",
         "body{font-family:Arial,Helvetica,sans-serif;margin:0;color:#1a202c;background:#f4f6f8}",
         ".head{background:#0f1b2d;color:#fff;padding:22px 32px}.head h1{margin:0 0 6px;font-size:24px}",
         ".head .by{color:#7ee0b5;font-size:14px}.wrap{padding:20px 32px}",
         ".cards{display:flex;gap:12px;margin-bottom:18px}.card{background:#fff;border-radius:6px;padding:12px 18px;border:1px solid #dde3ea}",
         ".card b{font-size:24px;display:block}table{border-collapse:collapse;width:100%;background:#fff;margin-bottom:16px;font-size:13px}",
         "th,td{border:1px solid #dde3ea;padding:6px 9px;text-align:left;vertical-align:top}th{background:#e8edf3}",
         ".tag{color:#fff;border-radius:3px;padding:1px 7px;font-size:12px;font-weight:bold}",
         "code{font-family:DejaVu Sans Mono,monospace;font-size:11.5px;word-break:break-all}h2{font-size:17px;margin:20px 0 8px}",
         ".link{background:#fff7e6;border-left:4px solid #d9480f;padding:6px 10px;margin:6px 0;font-size:13px}",
         "</style></head><body><div class='head'><h1>Linux Persistence Hunt Report</h1>",
         "<div class='by'>%s</div><div style='font-size:12px;margin-top:4px'>Generated %s</div></div><div class='wrap'>" % (e(PREPARED_BY), e(data["generated"])),
         "<div class='cards'><div class='card'><b>%d</b>files read</div><div class='card'><b>%d</b>hosts</div>"
         "<div class='card'><b>%d</b>findings</div><div class='card'><b>%d</b>hosts HIGH or CRITICAL</div></div>"
         % (s["files_read"], s["hosts"], s["findings"], s["hosts_high_or_critical"]),
         "<table><tr><th>Host</th><th>Score</th><th>Level</th><th>Mechanisms</th></tr>"]
    for h in data["hosts"]:
        p.append("<tr><td>%s</td><td>%d</td><td><span class='tag' style='background:%s'>%s</span></td><td>%s</td></tr>"
                 % (e(h["host"]), h["score"], COLORS.get(h["level"], "#555"), e(h["level"]), e(", ".join(h["mechanisms"]) or "-")))
    p.append("</table>")
    for h in data["hosts"]:
        if not h["findings"]:
            continue
        p.append("<h2>%s (score %d)</h2>" % (e(h["host"]), h["score"]))
        for c in h["clusters"]:
            p.append("<div class='link'>Linked: <code>%s</code> is used by %s</div>" % (e(c["indicator"]), e(" + ".join(c["kinds"]))))
        p.append("<table><tr><th>Sev</th><th>MITRE</th><th>Finding</th><th>File</th><th>Evidence</th></tr>")
        for f in h["findings"]:
            p.append("<tr><td><span class='tag' style='background:%s'>%s</span></td><td>%s</td><td>%s</td><td><code>%s:%s</code></td><td><code>%s</code></td></tr>"
                     % (COLORS[f["severity"]], f["severity"], e(f["mitre"] or ""), e(f["title"]), e(f["path"]), f["line"], e(f["evidence"])))
        p.append("</table>")
    p.append("</div></body></html>")
    return "".join(p)


def text_table(data, top):
    lines = ["{:<6} {:<9} {:<11} {:<5} {}".format("SCORE", "LEVEL", "HOST", "FIND", "MECHANISMS")]
    for h in data["hosts"][:top]:
        lines.append("{:<6} {:<9} {:<11} {:<5} {}".format(h["score"], h["level"], h["host"], len(h["findings"]), ", ".join(h["mechanisms"]) or "-"))
    return "\n".join(lines)
