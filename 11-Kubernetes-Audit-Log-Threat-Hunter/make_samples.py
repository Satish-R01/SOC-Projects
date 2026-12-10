"""Builds samples/audit.jsonl: fake Kubernetes audit events (lab cluster, doc-range IPs)."""
import json
import os
import random
from datetime import datetime, timedelta

random.seed(11)
T0 = datetime(2026, 12, 8, 3, 0, 0)
ev = []


def add(mins, user, verb, res, ns="", name="", sub="", code=200, ip="10.0.1.15", obj=None):
    ev.append({"time": (T0 + timedelta(minutes=mins)).strftime("%Y-%m-%dT%H:%M:%SZ"), "user": user, "verb": verb, "resource": res,
               "namespace": ns, "name": name, "subresource": sub, "code": code, "ip": ip, "object": obj or {}})


# normal noise
for i in range(40):
    u = random.choice(["system:serviceaccount:kube-system:replicaset-controller", "ci-deployer", "kubernetes-admin", "dev-priya"])
    add(i * 7, u, random.choice(["get", "list", "watch"]), random.choice(["pods", "deployments", "services"]), random.choice(["shop", "default", "kube-system"]), "app-%d" % i)
add(35, "dev-priya", "create", "pods", "shop", "debug-shell", obj={"spec": {"containers": [{"image": "registry.lab.example/tools/busybox:1.36"}]}})
add(50, "dev-priya", "create", "pods", "shop", "pod-x", sub="exec", ip="10.0.1.40")
ev[-1]["verb"] = "create"
# attacker chain 1: anonymous access then stolen SA token, secrets, privileged pod, rbac, tamper
A = "203.0.113.77"
add(120, "system:anonymous", "list", "pods", "shop", ip=A)
add(121, "system:anonymous", "get", "healthz", ip=A)
for i in range(7):
    add(125 + i, "system:serviceaccount:shop:web-sa", "list", ["secrets", "nodes", "clusterroles", "namespaces", "configmaps", "pods", "services"][i], ns="shop", code=403, ip=A)
add(135, "system:serviceaccount:shop:web-sa", "get", "pods", "shop", "web-1", ip=A)
for n, ns in enumerate(["shop", "payments", "default", "kube-system", "monitoring", "shop"]):
    add(140 + n, "system:serviceaccount:shop:web-sa", "get", "secrets", ns, "token-%d" % n, ip=A)
add(150, "system:serviceaccount:shop:web-sa", "create", "pods", "payments", "x-runner", ip=A,
    obj={"spec": {"hostNetwork": True, "volumes": [{"name": "h", "hostPath": {"path": "/"}}], "containers": [{"image": "docker.io/lab/xmrig-test:1", "securityContext": {"privileged": True}}]}})
add(155, "system:serviceaccount:shop:web-sa", "create", "clusterrolebindings", name="web-sa-admin", ip=A,
    obj={"roleRef": {"name": "cluster-admin"}, "subjects": [{"kind": "ServiceAccount", "name": "web-sa"}]})
add(158, "system:serviceaccount:shop:web-sa", "create", "pods", "kube-system", "coredns-1", sub="exec", ip=A)
add(160, "system:serviceaccount:shop:web-sa", "delete", "daemonsets", "monitoring", "falco", ip=A)
add(165, "system:serviceaccount:shop:web-sa", "create", "cronjobs", "default", "sync", ip=A,
    obj={"spec": {"containers": [{"image": "docker.io/lab/curl-loop:1"}]}})
# insider-ish: dev reads many secrets, one weak signal
for i in range(5):
    add(300 + i, "dev-ravi", "get", "secrets", "shop", "db-%d" % i, ip="10.0.2.9")
# weak single signal
add(400, "dev-asha", "create", "pods", "shop", "p1", sub="exec", ip="10.0.2.20")
ev.sort(key=lambda e: e["time"])
os.makedirs("samples", exist_ok=True)
with open("samples/audit.jsonl", "w") as f:
    for e in ev:
        f.write(json.dumps(e) + "\n")
    f.write("this line is broken\n")
print(len(ev), "events written")
