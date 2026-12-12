import email
import hashlib
import re
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "rn": "m"} if False else {"0": "o", "1": "l", "3": "e", "5": "s"})


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href"), []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def lev(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def domain_of(addr):
    return parseaddr(addr)[1].rsplit("@", 1)[-1].lower() if "@" in parseaddr(addr)[1] else ""


def host_of(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def root(host):
    p = host.split(".")
    return ".".join(p[-2:]) if len(p) >= 2 else host


def parse_eml(path):
    msg = email.message_from_binary_file(open(path, "rb"), policy=policy.default)
    body_text, body_html, atts = "", "", []
    for part in msg.walk():
        if part.get_content_disposition() == "attachment":
            data = part.get_payload(decode=True) or b""
            atts.append({"name": part.get_filename() or "", "sha256": hashlib.sha256(data).hexdigest()})
        elif part.get_content_type() == "text/plain":
            body_text += part.get_content()
        elif part.get_content_type() == "text/html":
            body_html += part.get_content()
    lp = LinkParser()
    lp.feed(body_html)
    urls = set(URL_RE.findall(body_text)) | {h for h, _ in lp.links if h}
    auth = (msg.get("Authentication-Results") or "").lower()
    return {
        "id": path.name, "from": msg.get("From", ""), "reply_to": msg.get("Reply-To", ""),
        "return_path": msg.get("Return-Path", ""), "to": msg.get("To", ""), "subject": msg.get("Subject", ""),
        "auth": {k: (re.search(k + r"=(\w+)", auth).group(1) if re.search(k + r"=(\w+)", auth) else "none") for k in ("spf", "dkim", "dmarc")},
        "urls": sorted(urls), "links": lp.links, "attachments": atts, "text": body_text + " " + body_html,
    }


def brand_of(name, cfg):
    low = name.lower()
    return next((b for b in cfg["brands"] if b in low), None)


def lookalike(domain, cfg):
    """Return (brand, legit_domain) if domain imitates a brand domain but is not one."""
    legit_all = [d for ds in cfg["brands"].values() for d in ds]
    if not domain or any(domain == d or domain.endswith("." + d) for d in legit_all):
        return None
    label = root(domain).split(".")[0]
    norm = label.translate(HOMOGLYPH)
    for brand, ds in cfg["brands"].items():
        for d in ds:
            core = d.split(".")[0]
            if lev(norm, core) <= cfg["max_lookalike_distance"] and len(core) >= 4:
                return brand, d
            if core in norm.replace("-", "") and norm != core:
                return brand, d
    return None


def score_email(e, cfg):
    w, hits = cfg["weights"], []

    def add(rule, why, mitre):
        hits.append({"rule": rule, "why": why, "mitre": mitre, "points": w[rule]})

    for k in ("spf", "dkim", "dmarc"):
        if e["auth"][k] in ("fail", "softfail", "none") and not (k == "dkim" and e["auth"][k] == "pass"):
            if e["auth"][k] != "none" or k != "spf":
                add(k + "_fail", f"{k.upper()}={e['auth'][k]}", "T1566")
    fd = domain_of(e["from"])
    internal = fd in cfg["internal_domains"]
    if e["reply_to"] and domain_of(e["reply_to"]) != fd:
        add("reply_to_mismatch", f"Reply-To {domain_of(e['reply_to'])} differs from From {fd}", "T1566.002")
    name = parseaddr(e["from"])[0]
    b = brand_of(name, cfg)
    if b and not any(fd == d or fd.endswith("." + d) for d in cfg["brands"][b]):
        add("display_spoof", f"display name says {b} but sender is {fd}", "T1036.005")
    la = lookalike(fd, cfg)
    if la:
        add("lookalike_domain", f"{fd} imitates {la[1]}", "T1583.001")
    for u in e["urls"]:
        h = host_of(u)
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", h):
            add("ip_url", f"URL uses raw IP {h}", "T1566.002")
        elif h in cfg["shorteners"]:
            add("shortener", f"URL shortener {h}", "T1566.002")
        elif "xn--" in h:
            add("punycode", f"punycode host {h}", "T1583.001")
        elif not internal and lookalike(h, cfg):
            add("lookalike_domain", f"link host {h} imitates a brand", "T1583.001")
    for href, text in e["links"]:
        th = host_of(text) if text.startswith("http") else ""
        if th and th != host_of(href):
            add("link_text_mismatch", f"link text shows {th} but goes to {host_of(href)}", "T1566.002")
    for a in e["attachments"]:
        n = a["name"].lower()
        if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.\w+$", n):
            add("double_extension", f"{a['name']}", "T1036.007")
        elif any(n.endswith(x) for x in cfg["risky_extensions"]):
            add("risky_attachment", f"{a['name']}", "T1566.001")
    low = (e["subject"] + " " + e["text"]).lower()
    if sum(1 for wd in cfg["urgency_words"] if wd in low) >= 2:
        add("urgency", "urgent / credential wording", "T1598")
    seen, uniq = set(), []
    for h in hits:
        k = (h["rule"], h["why"])
        if k not in seen:
            seen.add(k)
            uniq.append(h)
    return min(100, sum(h["points"] for h in uniq)), uniq


def cluster(emails, cfg):
    """Union-find on shared sender domain, URL host, attachment hash or normalized subject."""
    parent = list(range(len(emails)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    keys = {}
    for i, e in enumerate(emails):
        if e["score"] < 30:
            continue
        ks = {"dom:" + domain_of(e["from"]), "subj:" + re.sub(r"[^a-z ]", "", e["subject"].lower())}
        ks |= {"url:" + root(host_of(u)) for u in e["urls"]}
        ks |= {"att:" + a["sha256"] for a in e["attachments"]}
        for k in ks:
            if k in keys:
                parent[find(i)] = find(keys[k])
            else:
                keys[k] = i
    groups = {}
    for i, e in enumerate(emails):
        if e["score"] >= 30:
            groups.setdefault(find(i), []).append(e)
    out = []
    for n, members in enumerate(sorted(groups.values(), key=lambda g: -len(g)), 1):
        c = cfg["campaign"]
        rcpts = sorted({e["to"].lower() for e in members})
        base = max(e["score"] for e in members)
        bonus = min(c["max_bonus"], c["size_bonus"] * (len(members) - 1) + c["recipient_bonus"] * (len(rcpts) - 1)) if len(members) >= c["min_size"] else 0
        techniques = sorted({h["mitre"] for e in members for h in e["hits"]})
        out.append({"id": f"CAMP-{n:02d}", "emails": [e["id"] for e in members], "recipients": rcpts,
                    "sender_domains": sorted({domain_of(e["from"]) for e in members}),
                    "score": min(100, base + bonus), "mitre": techniques,
                    "kind": "campaign" if len(members) >= c["min_size"] else "single",
                    "top_rules": sorted({h["rule"] for e in members for h in e["hits"]})})
    return out
