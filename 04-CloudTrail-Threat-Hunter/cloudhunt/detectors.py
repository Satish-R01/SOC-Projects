"""One function per detection. Each returns a list of Alert objects."""
import ipaddress
import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta


@dataclass
class Alert:
    rule: str
    severity: str
    time: object
    principal: str
    ip: str
    summary: str
    evidence: list = field(default_factory=list)
    mitre: dict = field(default_factory=dict)

    def to_dict(self):
        return {"rule": self.rule, "severity": self.severity, "time": self.time.isoformat(),
                "principal": self.principal, "ip": self.ip, "summary": self.summary,
                "evidence": self.evidence, "mitre": self.mitre}


def _alert(cfg, rule, ev, summary, evidence, severity=None, time=None, ip=None, principal=None):
    m = cfg["mitre"][rule]
    return Alert(rule, severity or m["severity"], time or ev.time, principal or ev.principal,
                 ip if ip is not None else ev.ip, summary, evidence,
                 {"id": m["id"], "name": m["name"], "tactic": m["tactic"]})


def _trusted(ip, cfg):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # AWS service names like "ec2.amazonaws.com"
    return any(addr in ipaddress.ip_network(c) for c in cfg.get("trusted_cidrs", []))


def _line(ev):
    return "%s %s %s from %s%s" % (ev.time.strftime("%Y-%m-%d %H:%M:%S"), ev.name, ev.principal.split("/")[-1],
                                   ev.ip, " (%s)" % ev.error if ev.error else "")


def root_usage(events, cfg):
    out = []
    for ev in events:
        if ev.ptype == "Root" and ev.name != "ConsoleLogin" and not ev.error:
            out.append(_alert(cfg, "ROOT_USAGE", ev, "root account used for %s" % ev.name, [_line(ev)]))
    return out


def console_no_mfa(events, cfg):
    out = []
    for ev in events:
        if ev.name != "ConsoleLogin" or (ev.response or {}).get("ConsoleLogin") != "Success":
            continue
        if str(ev.extra.get("MFAUsed", "")).lower() == "no":
            sev = "HIGH" if ev.ptype == "Root" or not _trusted(ev.ip, cfg) else None
            out.append(_alert(cfg, "CONSOLE_NO_MFA", ev, "console login without MFA%s" %
                              ("" if _trusted(ev.ip, cfg) else " from untrusted IP"), [_line(ev)], severity=sev))
    return out


def console_brute(events, cfg):
    c = cfg["console_bruteforce"]
    win = timedelta(minutes=c["window_minutes"])
    fails = defaultdict(list)
    out = []
    for ev in events:
        if ev.name != "ConsoleLogin":
            continue
        result = (ev.response or {}).get("ConsoleLogin")
        if result == "Failure":
            fails[ev.ip].append(ev)
            continue
        if result == "Success":
            recent = [f for f in fails[ev.ip] if ev.time - f.time <= win]
            if len(recent) >= c["failures"]:
                out.append(_alert(cfg, "CONSOLE_BRUTE", ev, "%d failed console logins then a success from %s"
                                  % (len(recent), ev.ip), [_line(f) for f in recent[-3:]] + [_line(ev)],
                                  severity="CRITICAL"))
                fails[ev.ip] = []
    for ip, lst in fails.items():
        if len(lst) >= c["failures"]:
            first = lst[0]
            in_win = [f for f in lst if f.time - first.time <= win]
            if len(in_win) >= c["failures"]:
                out.append(_alert(cfg, "CONSOLE_BRUTE", first, "%d failed console logins from %s" % (len(lst), ip),
                                  [_line(f) for f in lst[:3]]))
    return out


def recon_burst(events, cfg):
    c = cfg["recon"]
    win = timedelta(minutes=c["window_minutes"])
    by = defaultdict(list)
    for ev in events:
        if ev.ptype == "AWSService":
            continue
        if ev.name.startswith(("List", "Describe", "Get")) and ev.name != "GetObject":
            by[(ev.principal, ev.ip)].append(ev)
    out = []
    for _, lst in by.items():
        i = 0
        for j in range(len(lst)):
            while lst[j].time - lst[i].time > win:
                i += 1
            chunk = lst[i:j + 1]
            if len(chunk) >= c["calls"]:
                denied = sum(1 for e in chunk if e.denied)
                ratio = denied / len(chunk)
                services = sorted({e.source.split(".")[0] for e in chunk})
                if ratio >= c["denied_ratio"] or len(services) >= 4:
                    sev = "HIGH" if ratio >= c["denied_ratio"] else None
                    out.append(_alert(cfg, "RECON_BURST", chunk[0],
                                      "%d discovery calls on %d services in %d min, %d%% denied" %
                                      (len(chunk), len(services), c["window_minutes"], round(ratio * 100)),
                                      ["services: " + ", ".join(services)] + [_line(e) for e in chunk[:3]],
                                      severity=sev))
                    break
    return out


def _target_user(ev):
    return ev.params.get("userName") or ev.params.get("roleName") or ev.params.get("groupName") or ""


def iam_privesc(events, cfg):
    out = []
    markers = cfg["admin_policy_markers"]
    allow = set(cfg.get("admin_allowlist", []))
    for ev in events:
        if ev.name not in cfg["privesc_events"] or ev.error:
            continue
        actor = ev.principal.split("/")[-1]
        target = _target_user(ev)
        blob = json.dumps(ev.params)
        admin = any(m in blob for m in markers) or (ev.name == "AddUserToGroup" and "admin" in target.lower())
        other_user = ev.name in ("CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile") and target and target != actor
        if not (admin or other_user or ev.name == "UpdateAssumeRolePolicy"):
            continue
        sev = "CRITICAL" if admin and ev.principal not in allow else ("MEDIUM" if ev.principal in allow else None)
        why = "admin rights" if admin else ("credentials for another user" if other_user else "trust policy change")
        out.append(_alert(cfg, "IAM_PRIVESC", ev, "%s gave %s to %s" % (actor, why, target or "?"), [_line(ev)],
                          severity=sev))
    return out


def logging_tamper(events, cfg):
    return [_alert(cfg, "LOGGING_TAMPER", ev, "%s called by %s" % (ev.name, ev.principal.split("/")[-1]), [_line(ev)])
            for ev in events if ev.name in cfg["logging_events"] and not ev.error]


def _public_policy(params):
    pol = params.get("bucketPolicy")
    if isinstance(pol, str):
        try:
            pol = json.loads(pol)
        except json.JSONDecodeError:
            return '"*"' in pol
    for st in (pol or {}).get("Statement", []):
        p = st.get("Principal")
        if st.get("Effect") == "Allow" and (p == "*" or (isinstance(p, dict) and p.get("AWS") == "*")):
            return True
    return False


def s3_public(events, cfg):
    out = []
    for ev in events:
        if ev.error:
            continue
        bucket = ev.params.get("bucketName", "?")
        if ev.name == "PutBucketPolicy" and _public_policy(ev.params):
            out.append(_alert(cfg, "S3_PUBLIC", ev, "bucket %s made public by policy" % bucket, [_line(ev)]))
        elif ev.name == "DeleteBucketPublicAccessBlock" or (ev.name == "PutBucketAcl" and "AllUsers" in json.dumps(ev.params)):
            out.append(_alert(cfg, "S3_PUBLIC", ev, "public access opened on bucket %s" % bucket, [_line(ev)]))
    return out


def s3_exfil(events, cfg):
    c = cfg["s3_exfil"]
    win = timedelta(minutes=c["window_minutes"])
    by = defaultdict(list)
    for ev in events:
        if ev.name == "GetObject" and not ev.error:
            by[(ev.principal, ev.params.get("bucketName", "?"))].append(ev)
    out = []
    for (principal, bucket), lst in by.items():
        best, i = None, 0
        for j in range(len(lst)):
            while lst[j].time - lst[i].time > win:
                i += 1
            if j - i + 1 >= c["objects"] and (best is None or j - i + 1 > len(best)):
                best = lst[i:j + 1]
        if best:
            sev = "CRITICAL" if not _trusted(best[-1].ip, cfg) else None
            out.append(_alert(cfg, "S3_EXFIL", best[0], "%d objects read from %s in %d min" %
                              (len(best), bucket, c["window_minutes"]), [_line(best[0]), _line(best[-1])],
                              severity=sev))
    return out


def unusual_region(events, cfg):
    allowed = set(cfg["allowed_regions"])
    seen = set()
    out = []
    for ev in events:
        if ev.region and ev.region not in allowed and ev.ptype != "AWSService" and not ev.error:
            key = (ev.principal, ev.region)
            if key in seen:
                continue
            seen.add(key)
            sev = "HIGH" if ev.name in ("RunInstances", "CreateFunction", "ImportKeyPair") else None
            out.append(_alert(cfg, "UNUSUAL_REGION", ev, "%s in unused region %s" % (ev.name, ev.region), [_line(ev)],
                              severity=sev))
    return out


RULES = {
    "ROOT_USAGE": root_usage,
    "CONSOLE_NO_MFA": console_no_mfa,
    "CONSOLE_BRUTE": console_brute,
    "RECON_BURST": recon_burst,
    "IAM_PRIVESC": iam_privesc,
    "LOGGING_TAMPER": logging_tamper,
    "S3_PUBLIC": s3_public,
    "S3_EXFIL": s3_exfil,
    "UNUSUAL_REGION": unusual_region,
}


def run_all(events, cfg, only=None):
    alerts = []
    for name, fn in RULES.items():
        if only and name not in only:
            continue
        alerts.extend(fn(events, cfg))
    alerts.sort(key=lambda a: a.time)
    return alerts
