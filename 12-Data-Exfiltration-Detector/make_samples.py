"""Builds fake, deterministic sample logs (documentation IPs, .example domains)."""
import json, random
from datetime import datetime, timedelta, timezone

random.seed(7)
B = datetime(2026, 11, 20, 9, 0, tzinfo=timezone.utc)
proxy, dns, fs, ep = [], [], [], []
iso = lambda t: t.isoformat().replace("+00:00", "Z")


def p(t, host, user, dest, method, b):
    proxy.append({"ts": iso(t), "host": host, "user": user, "dest": dest, "method": method, "bytes_out": b})


# normal traffic
for h, u in (("WS-HR-01", "anita"), ("WS-DEV-02", "ravi"), ("WS-FIN-03", "meera"), ("WS-OPS-04", "karan")):
    for k in range(60):
        t = B + timedelta(minutes=random.randint(0, 480))
        p(t, h, u, random.choice(["intranet.corp.example", "mail.corp.example", "docs.corp.example", "news.example"]),
          random.choice(["GET", "GET", "POST"]), random.randint(300, 40000))
    for k in range(25):
        dns.append({"ts": iso(B + timedelta(minutes=random.randint(0, 480))), "host": h, "qname": random.choice(["www.corp.example", "mail.corp.example", "cdn.news.example"])})
# WS-FIN-03: staging, mass download, off hours cloud upload (full chain)
t0 = datetime(2026, 11, 21, 1, 10, tzinfo=timezone.utc)
for k in range(260):
    fs.append({"ts": iso(t0 + timedelta(seconds=k * 5)), "host": "WS-FIN-03", "user": "meera", "action": "download", "object": f"/finance/q{k % 4}/report_{k}.xlsx"})
ep.append({"ts": iso(t0 + timedelta(minutes=30)), "host": "WS-FIN-03", "image": "C:\\Tools\\7z.exe", "cmd": "7z.exe a -hpLABPASS D:\\stage\\fin.7z D:\\fin\\*"})
for k in range(6):
    p(t0 + timedelta(minutes=45 + k), "WS-FIN-03", "meera", "mega.example", "PUT", 9_000_000)
# WS-DEV-02: DNS tunnel only
alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
for k in range(80):
    lab = "".join(random.choice(alpha) for _ in range(46))
    dns.append({"ts": iso(B + timedelta(hours=3, seconds=k * 20)), "host": "WS-DEV-02", "qname": f"{lab[:23]}.{lab[23:]}.t.tunnel-lab.example"})
# WS-OPS-04: big upload to one partner during hours (benign-looking, medium)
for k in range(5):
    p(B + timedelta(hours=2, minutes=k), "WS-OPS-04", "karan", "backup.partner.example", "PUT", 12_000_000)
with open("samples/proxy.jsonl", "w") as f:
    f.write("\n".join(json.dumps(r) for r in proxy) + "\nnot json\n")
for name, rows in (("dns", dns), ("fileshare", fs), ("endpoint", ep)):
    with open(f"samples/{name}.jsonl", "w") as f:
        f.write("\n".join(json.dumps(r) for r in rows) + "\n")
