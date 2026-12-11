"""Build an attack graph and find shortest paths to tier 0 (BFS, like a tiny BloodHound)."""
from collections import deque


def norm(x):
    return x.strip().lower()


def build(snap, cfg):
    edges = {}

    def add(src, dst, kind):
        edges.setdefault(norm(src), []).append((norm(dst), kind))

    for g in snap["groups"]:
        for m in g.get("members", []):
            add(m, g["name"], "MemberOf")
    for a in snap["acls"]:
        if a["right"] in cfg["dangerous_rights"]:
            add(a["principal"], a["target"], a["right"])
    for c in snap["computers"]:
        for adm in c.get("local_admins", []):
            add(adm, c["name"], "AdminTo")
    for s in snap["sessions"]:
        # a logged-on user's credentials can be stolen from that computer
        add(s["computer"], s["user"], "HasSession")
    return edges


def shortest_path(edges, start, targets, max_len=8):
    start, targets = norm(start), {norm(t) for t in targets}
    q = deque([(start, [(start, None)])])
    seen = {start}
    while q:
        node, path = q.popleft()
        if node in targets and len(path) > 1:
            return path
        if len(path) > max_len:
            continue
        for nxt, kind in edges.get(node, []):
            if nxt not in seen:
                seen.add(nxt)
                q.append((nxt, path + [(nxt, kind)]))
    return None


def fmt(path):
    out = path[0][0]
    for node, kind in path[1:]:
        out += f" -[{kind}]-> {node}"
    return out
