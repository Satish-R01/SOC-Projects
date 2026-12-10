"""Eight detections on Kubernetes audit events. Each returns findings (dicts)."""
from collections import defaultdict
from datetime import timedelta


def _f(e, rule, title, detail, sev, tech, stage):
    return {"rule": rule, "title": title, "detail": detail, "severity": sev, "technique": tech, "stage": stage,
            "user": e["user"], "ip": e["ip"], "time": e["time"], "_t": e["_t"]}


def _ok(e):
    return 200 <= int(e["code"]) < 300


def anonymous_access(events, cfg):
    out = []
    for e in events:
        if e["user"] in ("system:anonymous", "system:unauthenticated") and _ok(e) and e.get("resource") not in ("healthz", "livez", "readyz", "version"):
            out.append(_f(e, "K8S001", "Anonymous API access allowed", "%s %s/%s succeeded without credentials" % (e["verb"], e.get("resource"), e.get("name", "")), "critical", "T1190", "initial_access"))
    return out


def pod_exec(events, cfg):
    out = []
    for e in events:
        if e.get("resource") == "pods" and e["subresource"] in ("exec", "attach") and _ok(e) and not e["user"].startswith("system:"):
            sec = e["namespace"] in cfg["system_namespaces"] or e["namespace"] in cfg["security_namespaces"]
            sev = "high" if sec else "medium"
            out.append(_f(e, "K8S002", "Exec into pod", "%s %s in %s/%s" % (e["user"], e["subresource"], e["namespace"], e.get("name")), sev, "T1609", "execution"))
    return out


def risky_pod(events, cfg):
    out = []
    for e in events:
        if e["verb"] != "create" or e.get("resource") not in ("pods", "deployments", "daemonsets", "cronjobs") or not _ok(e):
            continue
        spec = e["object"].get("spec", {})
        why = []
        if spec.get("hostNetwork") or spec.get("hostPID"):
            why.append("hostNetwork/hostPID")
        if any(v.get("hostPath") for v in spec.get("volumes", [])):
            why.append("hostPath mount")
        for c in spec.get("containers", []):
            if c.get("securityContext", {}).get("privileged"):
                why.append("privileged container")
            img = c.get("image", "")
            if any(k in img.lower() for k in cfg["bad_image_keywords"]):
                why.append("miner-like image " + img)
            elif not any(img.startswith(r) for r in cfg["allowed_registries"]):
                why.append("image from untrusted registry " + img)
        if why:
            sev = "critical" if ("privileged container" in why or any("miner" in w for w in why)) else "high"
            stage = "persistence" if e["resource"] in ("daemonsets", "cronjobs") else "privilege_escalation"
            out.append(_f(e, "K8S003", "Risky workload created", "%s/%s: %s" % (e["namespace"], e.get("name"), ", ".join(why)), sev, "T1610" if stage == "privilege_escalation" else "T1053.007", stage))
    return out


def secret_harvest(events, cfg):
    out, by = [], defaultdict(list)
    for e in events:
        if e.get("resource") == "secrets" and e["verb"] in ("get", "list") and _ok(e) and not e["user"].startswith("system:") and e["user"] not in cfg["admin_users"]:
            by[e["user"]].append(e)
    for u, es in by.items():
        spans = {e["namespace"] for e in es}
        cluster_list = [e for e in es if e["verb"] == "list" and not e["namespace"]]
        if cluster_list or len(es) >= cfg["secret_read_threshold"]:
            out.append(_f(es[-1], "K8S004", "Secrets harvesting", "%d secret reads across %d namespaces%s" % (len(es), len(spans), " incl. cluster-wide list" if cluster_list else ""), "high", "T1552.007", "credential_access"))
    return out


def rbac_escalation(events, cfg):
    out = []
    for e in events:
        if e["verb"] not in ("create", "update", "patch") or not _ok(e):
            continue
        o = e["object"]
        if e.get("resource") in ("clusterrolebindings", "rolebindings") and o.get("roleRef", {}).get("name") in ("cluster-admin", "admin"):
            subj = ", ".join(s.get("name", "?") for s in o.get("subjects", []))
            out.append(_f(e, "K8S005", "Binding to cluster-admin", "%s bound to %s" % (subj, o["roleRef"]["name"]), "critical", "T1098", "privilege_escalation"))
        if e.get("resource") in ("clusterroles", "roles") and any("*" in r.get("verbs", []) and "*" in r.get("resources", []) for r in o.get("rules", [])):
            out.append(_f(e, "K8S005", "Wildcard role created", "role %s allows * on *" % e.get("name"), "high", "T1098", "privilege_escalation"))
    return out


def forbidden_burst(events, cfg):
    out, by = [], defaultdict(list)
    for e in events:
        if int(e["code"]) == 403:
            by[e["user"]].append(e)
    for u, es in by.items():
        if len(es) >= cfg["forbidden_threshold"]:
            res = sorted({e.get("resource", "?") for e in es})
            out.append(_f(es[-1], "K8S006", "Permission probing (403 burst)", "%d denied requests on %s" % (len(es), ", ".join(res)), "medium", "T1613", "discovery"))
    return out


def defense_evasion(events, cfg):
    out = []
    for e in events:
        if e["verb"] in ("delete", "patch", "update") and _ok(e) and e["namespace"] in cfg["security_namespaces"] and e.get("resource") in ("daemonsets", "deployments", "configmaps", "pods") and e["user"] not in cfg["admin_users"]:
            out.append(_f(e, "K8S007", "Security tooling tampered", "%s %s/%s in %s" % (e["verb"], e["resource"], e.get("name"), e["namespace"]), "high", "T1562.001", "defense_evasion"))
    return out


def token_abuse(events, cfg):
    """A service account used from an IP outside the cluster range."""
    out, seen = [], set()
    for e in events:
        if e["user"].startswith("system:serviceaccount:") and e["ip"] and not e["ip"].startswith("10.") and e["user"] not in seen and _ok(e):
            seen.add(e["user"])
            out.append(_f(e, "K8S008", "Service account token used from outside", "%s used from %s" % (e["user"], e["ip"]), "high", "T1528", "initial_access"))
    return out


RULES = [anonymous_access, pod_exec, risky_pod, secret_harvest, rbac_escalation, forbidden_burst, defense_evasion, token_abuse]


def run_all(events, cfg):
    out = []
    for r in RULES:
        out.extend(r(events, cfg))
    out.sort(key=lambda f: f["_t"])
    return out
