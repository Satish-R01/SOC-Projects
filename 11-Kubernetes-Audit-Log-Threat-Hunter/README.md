# 11 - Kubernetes Audit Log Threat Hunter

## What it does

Reads a saved Kubernetes API server audit log (JSON lines) and hunts for cluster attacks: anonymous API access, service account tokens used from outside the cluster, permission probing (403 bursts), exec into pods, privileged / hostPath / untrusted-image workloads (including miner-like images), secrets harvesting, bindings to cluster-admin, wildcard roles and tampering with security tooling (Falco, monitoring). Findings are joined per identity into scored incidents that follow the kill chain and are mapped to MITRE ATT&CK for Containers / Enterprise.

## Why

Cloud-native SOC teams get K8s audit logs but one line ("exec into pod") means little. The chain (anonymous > token > probing > privileged pod > cluster-admin binding > delete Falco) is what matters. This project shows how to join those signals.

## Architecture

```
audit.jsonl -> parser -> detectors (8 rules, K8S001-K8S008) -> correlate (per identity, 6 h window, stage + chain bonus) -> report (JSON, HTML, MD)
```

All thresholds, admin users, safe registries and namespaces are in `config.yaml`.

## How to run

```
pip install -r requirements.txt
python make_samples.py              # optional, rebuilds the fake data
python -m k8shunt samples/audit.jsonl -o output
python -m pytest -q
```

Exit code is 1 when a high or critical incident is found. Works on saved logs only, it never talks to a cluster.

## Output on the sample

The sample (fake lab cluster, documentation IPs) has normal controller noise, one full attack chain through a stolen service account token, an anonymous request, one developer reading many secrets and two single weak exec events. One broken line is counted and skipped.

```
69 events, 10 findings, 5 incidents
INC-001 score=100 critical Attacker foothold with persistence - isolate namespace, review workloads and security tooling
    actor: system:serviceaccount:shop:web-sa   stages: initial_access > discovery > privilege_escalation > persistence > defense_evasion   MITRE: T1053.007, T1098, T1528, T1562.001, T1610, T1613
INC-002 score= 55 high     Suspicious cluster activity - review the audit trail for this identity
    actor: system:anonymous   stages: initial_access   MITRE: T1190
INC-003 score= 45 medium   Suspicious cluster activity - review the audit trail for this identity
    actor: dev-ravi   stages: credential_access   MITRE: T1552.007
INC-004 score= 25 medium   Single weak signal - confirm with the owner
    actor: dev-asha   stages: execution   MITRE: T1609
INC-005 score= 25 medium   Single weak signal - confirm with the owner
    actor: dev-priya   stages: execution   MITRE: T1609
```

Full detail is in `output/report.html`, `report.json` and `report.md`.

## What I'd do as L1

1. Critical incident: confirm the source IP is not ours, disable the service account, rotate its token.
2. Delete the cluster-admin binding and the privileged pod, check what the hostPath mount could read.
3. Rotate every secret that the identity read, restore the Falco daemonset, escalate to L2/IR.
4. Single weak signal: ask the owner (for example a developer who used `kubectl exec`).

## Limitations

- Saved logs only, no live API or cluster state.
- Rules are simple matches on resource, verb and request object; no baseline per user yet.
- Audit policy must log request objects for the workload and RBAC rules to work.

## Next steps

- Per-user baseline of normal namespaces and verbs.
- Read `kubectl auth can-i` style effective permissions to rank blast radius.
- Sigma rules export.

## Tests

`python -m pytest -q` runs 17 tests: every rule (positive and negative cases), parser bad lines, window splitting, the full sample chain and the CLI exit code.

Satish R - https://www.linkedin.com/in/cybersatish
