"""Detections. Each returns findings: dict(rule, user, time, stage, severity, technique, title, detail, ip)."""


def _f(e, rule, stage, sev, tech, title, detail):
    return {"rule": rule, "user": e["user"], "time": e["time"], "_t": e["_t"], "stage": stage,
            "severity": sev, "technique": tech, "title": title, "detail": detail, "ip": e.get("ip", "")}


def _external(addr, cfg):
    dom = addr.rsplit("@", 1)[-1].lower()
    return dom not in [d.lower() for d in cfg["internal_domains"]]


def impossible_travel(events, cfg):
    out, last = [], {}
    for e in events:
        if e.get("op") != "UserLoggedIn" or e.get("result") != "Success":
            continue
        prev = last.get(e["user"])
        if prev and prev["country"] != e["country"]:
            mins = (e["_t"] - prev["_t"]).total_seconds() / 60
            if mins <= cfg["impossible_travel_minutes"]:
                out.append(_f(e, "BEC001", "initial_access", "high", "T1078.004", "Impossible travel sign-in",
                              "%s from %s then %s from %s %d min later" % (prev["ip"], prev["country"], e["ip"], e["country"], mins)))
                last[e["user"]] = e
                continue
        if e["country"] not in cfg["home_countries"] and not prev:
            out.append(_f(e, "BEC001", "initial_access", "medium", "T1078.004", "First sign-in from a foreign country",
                          "%s (%s)" % (e["ip"], e["country"])))
        last[e["user"]] = e
    return out


def brute_then_success(events, cfg):
    out, fails = [], {}
    for e in events:
        if e.get("op") != "UserLoggedIn":
            continue
        k = (e["user"], e.get("ip"))
        if e.get("result") == "Failed":
            fails[k] = fails.get(k, 0) + 1
        elif e.get("result") == "Success" and fails.get(k, 0) >= 5:
            out.append(_f(e, "BEC002", "initial_access", "high", "T1110", "Success after many failures from same IP",
                          "%d failures then success from %s" % (fails[k], e["ip"])))
            fails[k] = 0
    return out


def inbox_rules(events, cfg):
    out = []
    for e in events:
        if e.get("op") not in ("New-InboxRule", "Set-InboxRule"):
            continue
        p = e["params"]
        fwd = p.get("ForwardTo") or p.get("RedirectTo") or p.get("ForwardAsAttachmentTo")
        reasons, sev = [], "medium"
        if fwd and _external(fwd, cfg):
            reasons.append("forwards to external %s" % fwd)
            sev = "critical"
        if p.get("DeleteMessage") in (True, "True"):
            reasons.append("deletes matching mail")
            sev = "high" if sev != "critical" else sev
        if p.get("MoveToFolder") in cfg["hidden_folders"]:
            reasons.append("moves mail to %s" % p["MoveToFolder"])
            sev = "high" if sev == "medium" else sev
        kws = [k for k in cfg["rule_keywords"] if k in (p.get("SubjectContainsWords", "") + p.get("BodyContainsWords", "")).lower()]
        if kws:
            reasons.append("matches keywords " + "/".join(kws))
        if p.get("MarkAsRead") in (True, "True"):
            reasons.append("marks as read")
        if reasons and (fwd or p.get("DeleteMessage") in (True, "True") or p.get("MoveToFolder") in cfg["hidden_folders"]):
            out.append(_f(e, "BEC003", "persistence", sev, "T1114.003", "Suspicious inbox rule '%s'" % p.get("Name", "?"), "; ".join(reasons)))
    return out


def mailbox_forwarding(events, cfg):
    out = []
    for e in events:
        if e.get("op") == "Set-Mailbox" and e["params"].get("ForwardingSmtpAddress"):
            addr = e["params"]["ForwardingSmtpAddress"].replace("smtp:", "")
            if _external(addr, cfg):
                out.append(_f(e, "BEC004", "persistence", "critical", "T1114.003", "Mailbox-level external forwarding", "forwards all mail to " + addr))
    return out


def oauth_consent(events, cfg):
    out = []
    for e in events:
        if e.get("op") != "Consent to application":
            continue
        scopes = [s for s in e["params"].get("scopes", []) if s in cfg["risky_scopes"]]
        if scopes:
            sev = "critical" if len(scopes) >= 3 and e["params"].get("publisher_verified") is False else "high"
            out.append(_f(e, "BEC005", "persistence", sev, "T1528", "Consent to app '%s'" % e["params"].get("app", "?"),
                          "scopes %s, verified publisher: %s" % (", ".join(scopes), e["params"].get("publisher_verified"))))
    return out


def mfa_changes(events, cfg):
    out = []
    for e in events:
        if e.get("op") in ("User registered security info", "Update user (StrongAuthenticationMethod)"):
            out.append(_f(e, "BEC006", "persistence", "high", "T1098.005", "MFA method added", "new method: %s from %s" % (e["params"].get("method", "?"), e.get("ip"))))
    return out


def mass_mail_access(events, cfg):
    out = []
    for e in events:
        if e.get("op") == "MailItemsAccessed" and e["params"].get("count", 0) >= cfg["mass_access_threshold"]:
            out.append(_f(e, "BEC007", "collection", "high", "T1114.002", "Mass mailbox read",
                          "%d items accessed via %s" % (e["params"]["count"], e["params"].get("client", "?"))))
        if e.get("op") == "SearchQueryInitiated":
            q = e["params"].get("query", "").lower()
            hit = [w for w in cfg["money_words"] if w in q]
            if hit:
                out.append(_f(e, "BEC007", "collection", "medium", "T1114.002", "Mailbox searched for money words", "query '%s'" % q))
    return out


def fraud_mail(events, cfg):
    out, ext_count = [], {}
    for e in events:
        if e.get("op") not in ("Send", "SendAs", "SendOnBehalf"):
            continue
        rcpt = [r for r in e["params"].get("to", []) if _external(r, cfg)]
        subj = (e["params"].get("subject", "") + " " + e["params"].get("snippet", "")).lower()
        money = [w for w in cfg["money_words"] if w in subj]
        if money and rcpt:
            out.append(_f(e, "BEC008", "fraud", "critical", "T1534", "Payment-change mail sent to external party",
                          "to %s, words: %s" % (", ".join(rcpt), ", ".join(money))))
        ext_count[e["user"]] = ext_count.get(e["user"], 0) + len(rcpt)
        if ext_count[e["user"]] == cfg["external_send_threshold"]:
            out.append(_f(e, "BEC008", "fraud", "high", "T1534", "Burst of external mail (internal phishing risk)",
                          "%d external recipients so far" % ext_count[e["user"]]))
    return out


ALL = [impossible_travel, brute_then_success, inbox_rules, mailbox_forwarding, oauth_consent, mfa_changes, mass_mail_access, fraud_mail]


def run_all(events, cfg):
    f = []
    for d in ALL:
        f.extend(d(events, cfg))
    return sorted(f, key=lambda x: x["_t"])
