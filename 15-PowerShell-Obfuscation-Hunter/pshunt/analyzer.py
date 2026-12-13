import base64
import json
import math
import re
from collections import Counter
from datetime import datetime, timedelta

ENC = re.compile(r"-e(?:nc|ncodedcommand|c)?\s+([A-Za-z0-9+/=]{16,})", re.I)
CRADLE = re.compile(r"(downloadstring|downloadfile|invoke-webrequest|iwr\s|invoke-restmethod|start-bitstransfer|net\.webclient)", re.I)
AMSI = re.compile(r"(amsiutils|amsiinitfailed|amsicontext|amsi\.dll)", re.I)
REFLECT = re.compile(r"(\[system\.reflection\.assembly\]::load|assembly\]::load\(|frombase64string.*assembly|add-type\s+-typedefinition)", re.I)
HIDDEN = re.compile(r"(-w(?:indowstyle)?\s+hidden|-ep\s+bypass|-executionpolicy\s+bypass|-nop\b)", re.I)


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def decode_layers(script, max_depth=3):
    """Return (layers, final_text). Each -enc payload is UTF-16LE base64; decode until nothing more."""
    layers, text = [], script
    for _ in range(max_depth):
        m = ENC.search(text)
        if not m:
            break
        try:
            dec = base64.b64decode(m.group(1)).decode("utf-16le")
        except Exception:
            break
        layers.append(dec)
        text = dec
    return layers


def obfuscation_hits(s):
    hits = 0
    hits += len(re.findall(r"-f\s+'", s))                      # format operator
    hits += len(re.findall(r"'\s*\+\s*'", s))                  # 'I'+'EX'
    hits += 2 if re.search(r"\[char\]\s*\$_|\|\s*%\s*\{\s*\[char\]", s, re.I) else 0   # char code joins
    hits += len(re.findall(r"`[a-z]", s, re.I))               # backtick escapes
    hits += 1 if re.search(r"&\s*\(\s*['\"]", s) or re.search(r"\.\s*\(\s*'", s) else 0  # call operator on a built string
    return hits


def analyze_event(e, cfg):
    s = e["script"]
    layers = decode_layers(s, cfg["max_decode_depth"])
    corpus = s + "\n" + "\n".join(layers)
    found = []
    if layers:
        found.append(("PS001", f"{len(layers)} layer(s) decoded"))
    if len(layers) >= 2 or (layers and ENC.search(layers[-1] or "")):
        found.append(("PS006", "payload decodes to another -enc payload"))
    if CRADLE.search(corpus):
        found.append(("PS002", CRADLE.search(corpus).group(1).strip()))
    if AMSI.search(corpus):
        found.append(("PS003", AMSI.search(corpus).group(1)))
    if REFLECT.search(corpus):
        found.append(("PS004", "Assembly.Load of in-memory bytes"))
    oh = obfuscation_hits(corpus)
    if oh >= cfg["obfuscation_min_hits"]:
        found.append(("PS005", f"{oh} obfuscation markers"))
    if e.get("parent", "").lower() in cfg["suspicious_parents"] and (layers or CRADLE.search(corpus) or oh):
        found.append(("PS007", f"parent {e['parent']}"))
    if HIDDEN.search(s):
        found.append(("PS008", HIDDEN.search(s).group(1)))
    return {"layers": layers, "rules": found, "entropy": round(entropy(s), 2)}


def load(path):
    out = []
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def _ts(e):
    return datetime.fromisoformat(e["ts"].replace("Z", "+00:00"))


def correlate(events, cfg):
    """Group suspicious events per host; events within window_minutes of the previous one join the same incident."""
    by_host = {}
    for e in events:
        if e["analysis"]["rules"]:
            by_host.setdefault(e["host"], []).append(e)
    incidents = []
    gap = timedelta(minutes=cfg["window_minutes"])
    for host, evs in by_host.items():
        evs.sort(key=_ts)
        cur = [evs[0]]
        for e in evs[1:]:
            if _ts(e) - _ts(cur[-1]) <= gap:
                cur.append(e)
            else:
                incidents.append((host, cur))
                cur = [e]
        incidents.append((host, cur))
    res = []
    for host, evs in incidents:
        ids = sorted({r for e in evs for r, _ in e["analysis"]["rules"]})
        base = max(sum(cfg["rules"][r]["weight"] for r, _ in e["analysis"]["rules"]) for e in evs)
        tactics = {cfg["rules"][r]["mitre"].split(",")[0] for r in ids}
        score = min(100, base + cfg["tactic_bonus"] * max(0, len(tactics) - 1) + (10 if len(evs) > 1 else 0))
        res.append({"host": host, "users": sorted({e["user"] for e in evs}), "start": evs[0]["ts"], "end": evs[-1]["ts"],
                    "events": evs, "rules": ids, "score": score,
                    "mitre": sorted({t.strip() for r in ids for t in cfg["rules"][r]["mitre"].split(",")})})
    return sorted(res, key=lambda x: -x["score"])
