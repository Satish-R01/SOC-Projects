import math
from collections import defaultdict, Counter

# rule id -> (name, MITRE technique, tactic)
RULES = {
    "EXF001": ("Large upload to one destination", "T1041", "Exfiltration"),
    "EXF002": ("Upload to personal cloud storage", "T1567.002", "Exfiltration"),
    "EXF003": ("DNS tunneling pattern", "T1048.003", "Exfiltration"),
    "EXF004": ("Upload outside business hours", "T1567", "Exfiltration"),
    "EXF005": ("Mass download from file share", "T1530", "Collection"),
    "EXF006": ("Data staged into archive", "T1560.001", "Collection"),
}


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def _f(rule, who, ts, detail, **extra):
    d = {"rule": rule, "name": RULES[rule][0], "mitre": RULES[rule][1], "tactic": RULES[rule][2],
         "host": who, "ts": ts, "detail": detail}
    d.update(extra)
    return d


def large_upload(proxy, cfg):
    tot = defaultdict(int)
    first = {}
    for r in proxy:
        k = (r["host"], r["dest"])
        tot[k] += int(r.get("bytes_out", 0))
        first.setdefault(k, r["_ts"])
    return [_f("EXF001", h, first[(h, d)], f"{b/1e6:.1f} MB sent to {d}", user=None, bytes=b)
            for (h, d), b in tot.items()
            if b >= cfg["large_upload_bytes"] and d not in cfg["personal_cloud_domains"]]


def cloud_upload(proxy, cfg):
    tot, first = defaultdict(int), {}
    for r in proxy:
        if r["dest"] in cfg["personal_cloud_domains"] and r.get("method") in ("PUT", "POST"):
            k = (r["host"], r["dest"])
            tot[k] += int(r.get("bytes_out", 0))
            first.setdefault(k, r["_ts"])
    return [_f("EXF002", h, first[(h, d)], f"{b/1e6:.1f} MB uploaded to {d}", bytes=b)
            for (h, d), b in tot.items() if b >= cfg["cloud_upload_bytes"]]


def dns_tunnel(dns, cfg):
    by = defaultdict(set)
    first = {}
    for r in dns:
        parts = r["qname"].lower().rstrip(".").split(".")
        if len(parts) < 3:
            continue
        base = ".".join(parts[-2:])
        sub = ".".join(parts[:-2])
        by[(r["host"], base)].add(sub)
        first.setdefault((r["host"], base), r["_ts"])
    out = []
    for (h, base), subs in by.items():
        long_hi = [s for s in subs if len(s.replace(".", "")) >= cfg["dns_min_label_len"]
                   and entropy(s.replace(".", "")) >= cfg["dns_min_entropy"]]
        if len(subs) >= cfg["dns_min_unique_subdomains"] and len(long_hi) >= len(subs) // 2:
            out.append(_f("EXF003", h, first[(h, base)],
                          f"{len(subs)} unique long high-entropy subdomains of {base}", domain=base))
    return out


def off_hours(proxy, cfg):
    lo, hi = cfg["business_hours"]
    tot, first = defaultdict(int), {}
    for r in proxy:
        if r.get("method") in ("PUT", "POST") and not (lo <= r["_ts"].hour < hi) and r["dest"] in cfg["personal_cloud_domains"] + [r["dest"]]:
            k = (r["host"], r["dest"])
            tot[k] += int(r.get("bytes_out", 0))
            first.setdefault(k, r["_ts"])
    return [_f("EXF004", h, first[(h, d)], f"{b/1e6:.1f} MB uploaded to {d} outside {lo}:00-{hi}:00 UTC", bytes=b)
            for (h, d), b in tot.items() if b >= 1_000_000]


def mass_download(audit, cfg):
    cnt, first = Counter(), {}
    for r in audit:
        if r.get("action") == "download":
            cnt[r["host"]] += 1
            first.setdefault(r["host"], r["_ts"])
    return [_f("EXF005", h, first[h], f"{n} files downloaded from the file share") for h, n in cnt.items()
            if n >= cfg["mass_download_count"]]


def staging(endpoint, cfg):
    out = []
    for r in endpoint:
        img = r.get("image", "").lower()
        cmd = r.get("cmd", "").lower()
        if any(img.endswith(t) for t in cfg["archive_tools"]) and any(w in cmd for w in (" a ", " -p", "-hp", "czf", "-r ")):
            out.append(_f("EXF006", r["host"], r["_ts"], f"archive built: {r['cmd'][:90]}"))
    return out


def run_all(data, cfg):
    f = []
    f += large_upload(data["proxy"], cfg)
    f += cloud_upload(data["proxy"], cfg)
    f += dns_tunnel(data["dns"], cfg)
    f += off_hours(data["proxy"], cfg)
    f += mass_download(data["audit"], cfg)
    f += staging(data["endpoint"], cfg)
    return sorted(f, key=lambda x: x["ts"])
