"""Detections. Each finding: time, host, rule, severity, technique, stage, message, ip (if known), _t."""
import os
import ntpath
import posixpath


def base(p):
    p = p.lower()
    return ntpath.basename(p) if "\\" in p else posixpath.basename(p)


def ext(p):
    return os.path.splitext(base(p))[1]


def finding(t, host, rule, sev, tech, stage, msg, ip=None, **extra):
    d = {"time": t.isoformat(), "host": host, "rule": rule, "severity": sev, "technique": tech,
         "stage": stage, "message": msg, "ip": ip, "_t": t}
    d.update(extra)
    return d


def upload_request(reqs, cfg):
    for r in reqs:
        if r["method"] == "POST" and r["status"] in (200, 201, 302) and any(w in r["url"].lower() for w in cfg["upload_paths"]):
            yield finding(r["_t"], r["host"], "File upload endpoint used", "low", "T1190", "upload",
                          "POST %s from %s" % (r["url"], r["ip"]), r["ip"], url=r["url"])


def script_dropped(events, cfg):
    for e in events:
        if e["event"] != "file_create" or ext(e.get("path", "")) not in cfg["script_ext"]:
            continue
        p = e["path"].lower()
        if not any(p.startswith(w) for w in cfg["webroots"]):
            continue
        if e.get("user", "").lower() in cfg["deploy_users"]:
            continue
        in_upload = "upload" in p
        yield finding(e["_t"], e["host"], "Script written to web root by web user", "high" if in_upload else "medium",
                      "T1505.003", "implant", "%s created %s%s" % (e.get("user"), e["path"], " (inside an uploads folder)" if in_upload else ""),
                      path=e["path"])


def shell_spawn(events, cfg):
    for e in events:
        if e["event"] != "process":
            continue
        if base(e.get("parent", "")) not in cfg["web_parents"]:
            continue
        child = base(e.get("image", ""))
        if child in cfg["allowed_children"]:
            continue
        cl = e.get("command_line", "").lower()
        is_shell = child in cfg["shell_images"]
        sev = "critical" if is_shell else "high"
        yield finding(e["_t"], e["host"], "Web server spawned %s" % ("a shell" if is_shell else "an unusual process"), sev,
                      "T1505.003", "execute", "%s -> %s: %s" % (base(e["parent"]), child, e.get("command_line", "")), command=cl)


def post_exploit(events, cfg):
    for e in events:
        if e["event"] != "process" or base(e.get("parent", "")) not in cfg["web_parents"]:
            continue
        cl = e.get("command_line", "").lower()
        if base(e.get("image", "")) in cfg["allowed_children"]:
            continue
        if any(w in cl for w in cfg["persist_words"]):
            yield finding(e["_t"], e["host"], "Persistence from web process", "critical", "T1053", "persist", "Command: " + e["command_line"])
        elif any(w in cl for w in cfg["download_words"]) or "-enc" in cl:
            yield finding(e["_t"], e["host"], "Download or encoded payload from web process", "critical", "T1105", "payload", "Command: " + e["command_line"])
        elif any((w in cl) if " " in w else (w in cl.replace("/c", " ").split()) for w in cfg["recon_words"]):
            yield finding(e["_t"], e["host"], "Recon command from web process", "high", "T1082", "recon", "Command: " + e["command_line"])


def shell_requests(reqs, cfg):
    """Requests to script files in upload folders, command-like parameters, and repeated hits."""
    hits = {}
    for r in reqs:
        u = r["url"].lower()
        if ext(u) in cfg["script_ext"] and "/upload" in u and r["status"] == 200 and r["method"] in ("GET", "POST"):
            hits.setdefault((r["host"], r["ip"], r["url"]), []).append(r)
    for (host, ip, url), rs in hits.items():
        for r in rs:
            q = r["query"].lower()
            if q.startswith(("cmd=", "exec=", "c=", "run=")) or "cmd=" in q:
                yield finding(r["_t"], host, "Command parameter on an uploaded script", "high", "T1505.003", "access",
                              "%s %s?%s from %s" % (r["method"], url, r["query"], ip), ip, url=url)
        if len(rs) >= cfg["repeat_hits"]:
            yield finding(rs[-1]["_t"], host, "Interactive use of one uploaded script", "high", "T1505.003", "access",
                          "%d requests to %s from %s" % (len(rs), url, ip), ip, url=url)
        elif rs and not any("cmd=" in r["query"].lower() for r in rs):
            yield finding(rs[0]["_t"], host, "Request to a script inside an uploads folder", "medium", "T1505.003", "access",
                          "%s from %s" % (url, ip), ip, url=url)


def shell_probe(reqs, cfg):
    by = {}
    for r in reqs:
        if r["status"] == 404 and ext(r["url"]) in cfg["script_ext"] and any(w in base(r["url"]) for w in cfg["probe_names"]):
            by.setdefault((r["host"], r["ip"]), []).append(r)
    for (host, ip), rs in by.items():
        if len(rs) >= 3:
            yield finding(rs[-1]["_t"], host, "Probing for known web shell names", "low", "T1595.002", "probe",
                          "%d 404s on shell-like names from %s (%s)" % (len(rs), ip, rs[0]["ua"]), ip)


def run_all(reqs, events, cfg):
    out = []
    for fn, src in ((upload_request, reqs), (script_dropped, events), (shell_spawn, events), (post_exploit, events),
                    (shell_requests, reqs), (shell_probe, reqs)):
        out.extend(fn(src, cfg))
    out.sort(key=lambda f: f["_t"])
    return out
