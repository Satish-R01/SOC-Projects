"""Generate fake M365 audit events (lab data, doc-range IPs, example domain)."""
import json
import os
import random

random.seed(7)
ev = []


def add(t, user, op, ip="203.0.113.10", country="IN", result="Success", **params):
    ev.append({"time": t, "user": user + "@contoso-lab.example", "op": op, "ip": ip, "country": country, "result": result, "params": params})


# normal noise
for u in ["asha", "ravi", "meera", "john"]:
    for d in (1, 2):
        add("2026-12-0%dT04:%02d:00Z" % (d, random.randint(10, 50)), u, "UserLoggedIn", "203.0.113.%d" % random.randint(10, 40))
        add("2026-12-0%dT09:%02d:00Z" % (d, random.randint(10, 50)), u, "Send", to=["colleague@contoso-lab.example"], subject="Weekly update")
add("2026-12-02T10:00:00Z", "john", "New-InboxRule", Name="Newsletters", MoveToFolder="Inbox/News")
# victim 1: full BEC chain
v = "meera"
for i in range(7):
    add("2026-12-03T01:%02d:00Z" % (10 + i), v, "UserLoggedIn", "198.51.100.77", "NG", "Failed")
add("2026-12-03T01:20:00Z", v, "UserLoggedIn", "198.51.100.77", "NG")
add("2026-12-03T01:24:00Z", v, "User registered security info", "198.51.100.77", "NG", method="Authenticator app (new device)")
add("2026-12-03T01:30:00Z", v, "New-InboxRule", "198.51.100.77", "NG", Name=".", ForwardTo="fin.helpdesk@mailbox-lab.example", DeleteMessage=True, SubjectContainsWords="invoice payment")
add("2026-12-03T01:35:00Z", v, "Consent to application", "198.51.100.77", "NG", app="PDF Sign Helper", scopes=["Mail.Read", "Mail.Send", "offline_access"], publisher_verified=False)
add("2026-12-03T01:40:00Z", v, "SearchQueryInitiated", "198.51.100.77", "NG", query="wire transfer bank details")
add("2026-12-03T01:45:00Z", v, "MailItemsAccessed", "198.51.100.77", "NG", count=412, client="Graph API")
add("2026-12-03T02:10:00Z", v, "Send", "198.51.100.77", "NG", to=["accounts@vendor-lab.example"], subject="Updated bank details for invoice 4471", snippet="please use our new account")
# victim 2: impossible travel + forwarding
v = "ravi"
add("2026-12-04T05:00:00Z", v, "UserLoggedIn", "203.0.113.22", "IN")
add("2026-12-04T05:50:00Z", v, "UserLoggedIn", "192.0.2.55", "RO")
add("2026-12-04T05:58:00Z", v, "Set-Mailbox", "192.0.2.55", "RO", ForwardingSmtpAddress="smtp:backup.copy@mailbox-lab.example")
# weak signal: user travels (long gap) + a keyword rule
add("2026-12-05T04:00:00Z", "asha", "UserLoggedIn", "203.0.113.12", "IN")
add("2026-12-05T20:00:00Z", "asha", "UserLoggedIn", "192.0.2.90", "SG")
add("2026-12-06T08:00:00Z", "asha", "New-InboxRule", Name="AP mail", MoveToFolder="Archive", SubjectContainsWords="invoice")
ev.append("{bad json line")
ev.sort(key=lambda x: x["time"] if isinstance(x, dict) else "~")
os.makedirs("samples", exist_ok=True)
with open("samples/audit.jsonl", "w") as f:
    for e in ev:
        f.write((json.dumps(e) if isinstance(e, dict) else e) + "\n")
print(len(ev), "events written")
