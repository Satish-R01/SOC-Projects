"""One function per attack. Each takes the events and the config and returns a list of Alert."""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta


@dataclass
class Alert:
    rule: str
    severity: str
    title: str
    ts: object
    host: str = ""
    user: str = ""
    ip: str = ""
    evidence: str = ""
    count: int = 1
    mitre: str = ""
    tactic: str = ""
    entities: list = field(default_factory=list)

    def key_entities(self):
        out = []
        if self.ip:
            out.append("ip:" + self.ip)
        if self.user:
            out.append("user:" + self.user.lower())
        out += self.entities
        return out


def bump(sev):
    order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    return order[min(order.index(sev) + 1, 3)]


def sliding(events, key, value, minutes, threshold):
    """Groups events by key, then finds the first window where distinct values reach the threshold."""
    groups = defaultdict(list)
    for e in events:
        k = key(e)
        if k:
            groups[k].append(e)
    hits = []
    for k, evs in groups.items():
        start = 0
        for i, e in enumerate(evs):
            while e.ts - evs[start].ts > timedelta(minutes=minutes):
                start += 1
            window = evs[start:i + 1]
            vals = {value(x) for x in window if value(x)}
            if len(vals) >= threshold:
                # take every event that still falls inside the window from its start
                window = [x for x in evs[start:] if x.ts - evs[start].ts <= timedelta(minutes=minutes)]
                vals = {value(x) for x in window if value(x)}
                hits.append((k, window, vals))
                break
    return hits


def asrep_roast(events, cfg):
    c = cfg["asrep"]
    cand = [e for e in events if e.eid == 4768 and e.get("PreAuthType") == "0"
            and e.get("TargetUserName") not in c["allow_users"] and not e.get("TargetUserName").endswith("$")]
    alerts = []
    sweep_ips = set()
    for ip, window, users in sliding(cand, lambda e: e.get("IpAddress"), lambda e: e.get("TargetUserName"),
                                     c["window_minutes"], c["burst_users"]):
        sweep_ips.add(ip)
        alerts.append(Alert("ASREP-ROAST", "CRITICAL", "AS-REP roasting sweep: %d users without pre-auth from one IP" % len(users),
                            window[0].ts, window[0].computer, "", ip, "users: " + ", ".join(sorted(users)), len(window)))
    for e in cand:
        if e.get("IpAddress") in sweep_ips:
            continue
        rc4 = e.get("TicketEncryptionType").lower() in ("0x17", "0x18")
        alerts.append(Alert("ASREP-ROAST", "HIGH" if rc4 else "MEDIUM", "AS-REP for account with no pre-auth required",
                            e.ts, e.computer, e.get("TargetUserName"), e.get("IpAddress"),
                            "4768 PreAuthType=0 enc=%s" % e.get("TicketEncryptionType")))
    return alerts


def dcsync(events, cfg):
    c = cfg["dcsync"]
    dcs = {d.upper() for d in cfg["domain_controllers"]}
    guids = {g.lower(): n for g, n in c["guids"].items()}
    by_user = defaultdict(list)
    for e in events:
        if e.eid != 4662:
            continue
        user = e.get("SubjectUserName")
        if user.endswith("$") or user in c["allow_accounts"]:
            continue
        found = [n for g, n in guids.items() if g in e.get("Properties").lower()]
        if found:
            by_user[user].append((e, found))
    alerts = []
    for user, items in by_user.items():
        names = sorted({n for _, f in items for n in f})
        e = items[0][0]
        alerts.append(Alert("DCSYNC", "CRITICAL", "Directory replication rights used by a non-DC account",
                            e.ts, e.computer, user, e.get("IpAddress"), "rights: " + ", ".join(names), len(items)))
    return alerts


def pth(events, cfg):
    c = cfg["pth"]
    alerts = []
    ntlm = [e for e in events if e.eid == 4624 and e.get("LogonType") == "3" and e.get("AuthenticationPackageName").upper() == "NTLM"
            and e.get("LogonProcessName").strip() == "NtLmSsp" and not e.get("TargetUserName").endswith("$")
            and e.get("TargetUserName").upper() != "ANONYMOUS LOGON" and e.get("IpAddress") not in c["allow_sources"]]
    for ip, window, hosts in sliding(ntlm, lambda e: e.get("IpAddress"), lambda e: e.computer, c["window_minutes"], c["hosts_threshold"]):
        users = sorted({e.get("TargetUserName") for e in window})
        alerts.append(Alert("PTH-LATERAL", "HIGH", "NTLM logons to %d hosts from one source (pass-the-hash pattern)" % len(hosts),
                            window[0].ts, ", ".join(sorted(hosts)), users[0], ip,
                            "users: %s; hosts: %s" % (", ".join(users), ", ".join(sorted(hosts))), len(window)))
    for e in events:
        if e.eid == 4624 and e.get("LogonType") == "9" and e.get("LogonProcessName").strip().lower() == "seclogo" \
                and e.get("AuthenticationPackageName").upper() == "NEGOTIATE" and e.get("KeyLength") == "0":
            alerts.append(Alert("PTH-NEWCREDS", "MEDIUM", "NewCredentials logon with no session key (sekurlsa::pth style)",
                                e.ts, e.computer, e.get("TargetUserName"), e.get("IpAddress"), "4624 type 9 seclogo KeyLength=0"))
    return alerts


def spray(events, cfg):
    c = cfg["spray"]
    fails = [e for e in events if e.eid == 4625 and e.get("IpAddress")]
    alerts = []
    for ip, window, users in sliding(fails, lambda e: e.get("IpAddress"), lambda e: e.get("TargetUserName").lower(),
                                     c["window_minutes"], c["users_threshold"]):
        last = window[-1].ts
        alerts.append(Alert("SPRAY", "HIGH", "Password spray: %d users failed from one IP" % len(users),
                            window[0].ts, window[0].computer, "", ip, "%d failures, users: %s" % (len(window), ", ".join(sorted(users)[:6]) + ("..." if len(users) > 6 else "")), len(window)))
        hit = [e for e in events if e.eid == 4624 and e.get("IpAddress") == ip and e.ts >= window[0].ts
               and e.get("TargetUserName").lower() in users and e.ts - last <= timedelta(minutes=60)]
        if hit:
            h = hit[0]
            alerts.append(Alert("SPRAY-SUCCESS", "CRITICAL", "Successful logon from the spraying IP for a sprayed account",
                                h.ts, h.computer, h.get("TargetUserName"), ip, "4624 type %s after the spray" % h.get("LogonType")))
    return alerts


def group_changes(events, cfg):
    c = cfg["groups"]
    lo, hi = c["business_hours"]
    alerts = []
    for e in events:
        if e.eid not in (4728, 4732, 4756):
            continue
        group = e.get("TargetUserName")
        if group not in c["privileged"]:
            continue
        actor = e.get("SubjectUserName")
        off = not (lo <= e.ts.hour < hi)
        if actor in c["allow_actors"] and not off:
            continue
        sev = "HIGH"
        if actor not in c["allow_actors"] and off:
            sev = "CRITICAL"
        alerts.append(Alert("GROUP-PRIV", sev, "Member added to %s%s" % (group, " outside business hours" if off else ""),
                            e.ts, e.computer, actor, e.get("IpAddress"),
                            "%s added %s (event %d)" % (actor, e.get("MemberName"), e.eid),
                            entities=["user:" + e.get("MemberName").split(",")[0].replace("CN=", "").lower()]))
    return alerts


DETECTORS = [asrep_roast, dcsync, pth, spray, group_changes]


def run_all(events, cfg, only=None):
    alerts = []
    for fn in DETECTORS:
        alerts += fn(events, cfg)
    for a in alerts:
        m = cfg["mitre"].get(a.rule, {})
        a.mitre, a.tactic = m.get("id", ""), m.get("tactic", "")
    if only:
        alerts = [a for a in alerts if a.rule in only]
    alerts.sort(key=lambda a: a.ts)
    return alerts
