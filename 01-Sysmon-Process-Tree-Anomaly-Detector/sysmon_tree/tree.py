"""Build process trees from Sysmon event 1 (process create)."""


class Node:
    def __init__(self, event):
        self.event = event
        self.children = []
        self.parent = None
        self.network = []   # event 3 for this process
        self.files = []     # event 11 for this process

    @property
    def guid(self):
        return self.event.guid

    def depth(self):
        d, n = 0, self
        while n.parent:
            d += 1
            n = n.parent
        return d

    def chain(self):
        """Names from the root of the tree down to this process."""
        out, n = [], self
        while n:
            out.append(n.event.name)
            n = n.parent
        return list(reversed(out))

    def walk(self):
        yield self
        for c in self.children:
            yield from c.walk()


def build_trees(events):
    """Returns (roots, nodes_by_guid). A process whose parent was never seen is a root."""
    nodes = {}
    for ev in events:
        if ev.event_id == 1 and ev.guid not in nodes:
            nodes[ev.guid] = Node(ev)
    roots = []
    for node in nodes.values():
        parent = nodes.get(node.event.parent_guid)
        if parent and parent is not node:
            node.parent = parent
            parent.children.append(node)
        else:
            roots.append(node)
    for ev in events:
        node = nodes.get(ev.guid)
        if not node:
            continue
        if ev.event_id == 3:
            node.network.append(ev)
        elif ev.event_id == 11:
            node.files.append(ev)
    for node in nodes.values():
        node.children.sort(key=lambda n: n.event.time)
    roots.sort(key=lambda n: n.event.time)
    return roots, nodes


def render_text(node, prefix="", last=True, top=True, mark=None):
    """Draw a tree with box characters. mark maps guid to a short flag text."""
    mark = mark or {}
    label = "{} [{}]".format(node.event.name, node.event.pid)
    if node.guid in mark:
        label += "   <-- " + mark[node.guid]
    if top:
        lines = [label]
        child_prefix = ""
    else:
        lines = [prefix + ("└─ " if last else "├─ ") + label]
        child_prefix = prefix + ("   " if last else "│  ")
    for i, c in enumerate(node.children):
        lines += render_text(c, child_prefix, i == len(node.children) - 1, False, mark)
    return lines
