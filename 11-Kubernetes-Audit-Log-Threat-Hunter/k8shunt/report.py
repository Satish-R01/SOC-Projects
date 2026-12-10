import html
import json
import os


def write(incs, summary, out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "incidents": incs}, f, indent=2)
    with open(os.path.join(out, "report.md"), "w", encoding="utf-8") as f:
        f.write("# Kubernetes audit hunt\n\n%d events, %d findings, %d incidents\n\n" % (summary["events"], summary["findings"], len(incs)))
        for i in incs:
            f.write("## %s %s (score %d, %s)\n%s\n\nStages: %s\n\n" % (i["id"], i["user"], i["score"], i["severity"], i["verdict"], " > ".join(i["stages"])))
            for x in i["findings"]:
                f.write("- %s %s [%s] %s: %s\n" % (x["time"], x["rule"], x["technique"], x["title"], x["detail"]))
            f.write("\n")
    rows = ""
    for i in incs:
        items = "".join("<li>%s <b>%s</b> (%s): %s</li>" % (html.escape(x["time"]), html.escape(x["title"]), x["technique"], html.escape(x["detail"])) for x in i["findings"])
        rows += "<div class='c %s'><h3>%s %s - score %d (%s)</h3><p>%s</p><p>Stages: %s</p><ul>%s</ul></div>" % (
            i["severity"], i["id"], html.escape(i["user"]), i["score"], i["severity"], html.escape(i["verdict"]), " &gt; ".join(i["stages"]), items)
    page = ("<!doctype html><meta charset='utf-8'><title>Kubernetes audit hunt</title><style>body{font-family:sans-serif;max-width:900px;margin:2em auto}"
            ".c{border-left:6px solid #999;padding:.5em 1em;margin:1em 0;background:#f6f6f6}.critical{border-color:#b00020}.high{border-color:#e65100}.medium{border-color:#f9a825}</style>"
            "<h1>Kubernetes audit hunt</h1><p>%d events, %d findings, %d incidents (lab sample data)</p>%s") % (summary["events"], summary["findings"], len(incs), rows)
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write(page)
