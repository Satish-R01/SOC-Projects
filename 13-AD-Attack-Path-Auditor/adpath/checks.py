"""Misconfiguration checks ADP001-ADP011."""
from datetime import date
from . import graph

MITRE = {
    "ADP001": ("Kerberoastable privileged account", "T1558.003"),
    "ADP002": ("AS-REP roastable account", "T1558.004"),
    "ADP003": ("Unconstrained delegation on non-DC", "T1558"),
    "ADP004": ("DCSync rights for non-admin", "T1003.006"),
    "ADP005": ("GPP cpassword in SYSVOL", "T1552.006"),
    "ADP006": ("Dangerous ACL on tier 0 object", "T1222.001"),
    "ADP007": ("Weak privileged password policy", "T1078.002"),
    "ADP008": ("krbtgt password not rotated", "T1558.001"),
    "ADP009": ("Stale enabled account", "T1078"),
    "ADP010": ("Computer without LAPS", "T1078.003"),
    "ADP011": ("Attack path to Domain Admins", "TA0004"),
}


def days(since, cfg):
    if not since:
        return 10_000
    return (date.fromisoformat(cfg["snapshot_date"]) - date.fromisoformat(since[:10])).days


def tier0_members(snap, cfg):
    """Recursive members of tier 0 groups."""
    groups = {graph.norm(g["name"]): [graph.norm(m) for m in g.get("members", [])] for g in snap["groups"]}
    out, stack = set(), [graph.norm(g) for g in cfg["tier0_groups"]]
    seen = set()
    while stack:
        g = stack.pop()
        if g in seen:
            continue
        seen.add(g)
        for m in groups.get(g, []):
            if m in groups:
                stack.append(m)
            out.add(m)
    return out


def f(rule, obj, detail, cfg):
    name, mitre = MITRE[rule]
    return {"rule": rule, "name": name, "mitre": mitre, "object": obj, "detail": detail,
            "score": cfg["weights"][rule]}


def run_all(snap, cfg):
    t0 = tier0_members(snap, cfg)
    t0_names = {graph.norm(g) for g in cfg["tier0_groups"]}
    out = []
    users = snap["users"]
    for u in users:
        n, en = u["name"], u.get("enabled", True)
        priv = graph.norm(n) in t0 or u.get("admincount")
        if not en:
            continue
        if u.get("spn") and priv:
            out.append(f("ADP001", n, f"SPN {u['spn'][0]} on a privileged account, TGS can be cracked offline", cfg))
        if u.get("dont_req_preauth"):
            out.append(f("ADP002", n, "Kerberos pre-auth disabled, AS-REP hash can be requested without a password", cfg))
        if priv and n.lower() != "krbtgt":
            age = days(u.get("pwd_last_set"), cfg)
            if u.get("pwd_never_expires") or age > cfg["admin_pwd_max_days"]:
                out.append(f("ADP007", n, f"privileged, password age {age} days, never_expires={bool(u.get('pwd_never_expires'))}", cfg))
        if n.lower() != "krbtgt" and days(u.get("last_logon"), cfg) > cfg["stale_days"]:
            out.append(f("ADP009", n, f"enabled but no logon for {days(u.get('last_logon'), cfg)} days", cfg))
        if n.lower() == "krbtgt":
            age = days(u.get("pwd_last_set"), cfg)
            if age > cfg["krbtgt_max_days"]:
                out.append(f("ADP008", n, f"krbtgt password is {age} days old, golden tickets stay valid", cfg))
    for c in snap["computers"]:
        if c.get("unconstrained_delegation") and not c.get("is_dc"):
            out.append(f("ADP003", c["name"], "any user who logs in leaves a TGT in memory, can be abused with printer bug", cfg))
        if not c.get("is_dc") and not c.get("laps"):
            out.append(f("ADP010", c["name"], "no LAPS, local admin password likely shared across hosts", cfg))
    for a in snap["acls"]:
        p = graph.norm(a["principal"])
        if p in t0 or p in t0_names or p in ("domain controllers", "enterprise domain controllers"):
            continue
        if a["right"] in cfg["dcsync_rights"]:
            out.append(f("ADP004", a["principal"], f"{a['right']} on {a['target']}, can dump every hash", cfg))
        elif a["right"] in cfg["dangerous_rights"] and (graph.norm(a["target"]) in t0 or graph.norm(a["target"]) in t0_names):
            out.append(f("ADP006", a["principal"], f"{a['right']} on tier 0 object {a['target']}", cfg))
    for g in snap["gpos"]:
        if g.get("cpassword"):
            out.append(f("ADP005", g["name"], f"Groups.xml in SYSVOL has cpassword for {g.get('cpassword_user', '?')}, AES key is public", cfg))
    # dedupe DCSync (two rights -> one finding)
    seen, uniq = set(), []
    for x in out:
        k = (x["rule"], x["object"])
        if k not in seen:
            seen.add(k)
            uniq.append(x)
    out = uniq
    # attack paths
    edges = graph.build(snap, cfg)
    for u in users:
        if not u.get("enabled", True) or graph.norm(u["name"]) in t0 or u.get("admincount"):
            continue
        p = graph.shortest_path(edges, u["name"], ["Domain Admins"], cfg["max_path_len"])
        if p:
            fnd = f("ADP011", u["name"], graph.fmt(p), cfg)
            fnd["hops"] = len(p) - 1
            out.append(fnd)
    return out


def severity(score):
    if score >= 40:
        return "CRITICAL"
    if score >= 30:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def domain_score(findings):
    """0-100 risk for the whole domain (capped)."""
    return min(100, sum(x["score"] for x in findings) // 3)
