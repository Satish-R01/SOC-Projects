import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from k8shunt import cli, config, correlate, detectors, parser  # noqa: E402

CFG = config.load()
SAMPLE = os.path.join(ROOT, "samples", "audit.jsonl")


def ev(verb="get", res="pods", user="u", ns="shop", **kw):
    e = {"time": "2026-12-08T03:00:00Z", "user": user, "verb": verb, "resource": res, "namespace": ns, "name": "n",
         "subresource": "", "code": 200, "ip": "10.0.0.5", "object": {}}
    e.update(kw)
    e["_t"] = parser.parse_ts(e["time"])
    return e


def test_anonymous_success_critical_but_healthz_ignored():
    assert detectors.anonymous_access([ev(user="system:anonymous")], CFG)[0]["severity"] == "critical"
    assert detectors.anonymous_access([ev(user="system:anonymous", res="healthz")], CFG) == []


def test_anonymous_denied_not_flagged():
    assert detectors.anonymous_access([ev(user="system:anonymous", code=403)], CFG) == []


def test_exec_in_kube_system_is_high():
    f = detectors.pod_exec([ev("create", subresource="exec", ns="kube-system", user="dev")], CFG)
    assert f[0]["severity"] == "high"


def test_exec_by_system_account_ignored():
    assert detectors.pod_exec([ev("create", subresource="exec", user="system:node:n1")], CFG) == []


def test_privileged_pod_critical():
    o = {"spec": {"containers": [{"image": "registry.lab.example/a", "securityContext": {"privileged": True}}]}}
    f = detectors.risky_pod([ev("create", obj=o, object=o)], CFG)
    assert f and f[0]["severity"] == "critical"


def test_clean_pod_from_allowed_registry_not_flagged():
    o = {"spec": {"containers": [{"image": "registry.lab.example/app:1"}]}}
    assert detectors.risky_pod([ev("create", object=o)], CFG) == []


def test_untrusted_registry_flagged_high():
    o = {"spec": {"containers": [{"image": "docker.io/x/y"}]}}
    assert detectors.risky_pod([ev("create", object=o)], CFG)[0]["severity"] == "high"


def test_secret_reads_threshold():
    few = [ev(res="secrets", user="dev") for _ in range(CFG["secret_read_threshold"] - 1)]
    many = [ev(res="secrets", user="dev") for _ in range(CFG["secret_read_threshold"])]
    assert detectors.secret_harvest(few, CFG) == []
    assert detectors.secret_harvest(many, CFG)


def test_admin_secret_reads_ignored():
    many = [ev(res="secrets", user="kubernetes-admin") for _ in range(10)]
    assert detectors.secret_harvest(many, CFG) == []


def test_cluster_admin_binding_critical():
    o = {"roleRef": {"name": "cluster-admin"}, "subjects": [{"name": "bob"}]}
    f = detectors.rbac_escalation([ev("create", "clusterrolebindings", object=o)], CFG)
    assert f[0]["severity"] == "critical" and f[0]["technique"] == "T1098"


def test_forbidden_burst():
    es = [ev(code=403, user="x") for _ in range(CFG["forbidden_threshold"])]
    assert detectors.forbidden_burst(es, CFG)
    assert detectors.forbidden_burst(es[:-1], CFG) == []


def test_security_tool_delete_by_non_admin():
    assert detectors.defense_evasion([ev("delete", "daemonsets", ns="monitoring", user="x")], CFG)
    assert detectors.defense_evasion([ev("delete", "daemonsets", ns="monitoring", user="kubernetes-admin")], CFG) == []


def test_sa_token_from_outside():
    f = detectors.token_abuse([ev(user="system:serviceaccount:a:b", ip="203.0.113.5")], CFG)
    assert f and detectors.token_abuse([ev(user="system:serviceaccount:a:b")], CFG) == []


def test_parser_counts_bad_lines(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_text('{"time":"2026-12-08T03:00:00Z","verb":"get"}\nnot json\n{"verb":"x"}\n')
    events, bad = parser.load_events(str(p))
    assert len(events) == 1 and bad == 2


def test_correlation_splits_by_window():
    a, b = ev(user="u"), ev(user="u", time="2026-12-09T03:00:00Z")
    b["_t"] = parser.parse_ts(b["time"])
    fl = [dict(rule="R", title="t", detail="d", severity="medium", technique="T1", stage="execution", user="u", ip="", time=x["time"], _t=x["_t"]) for x in (a, b)]
    assert len(correlate.build_incidents(fl, CFG)) == 2


def test_sample_chain_is_critical(tmp_path):
    events, bad = parser.load_events(SAMPLE)
    assert bad == 1
    incs = correlate.build_incidents(detectors.run_all(events, CFG), CFG)
    top = incs[0]
    assert top["user"].endswith("web-sa") and top["severity"] == "critical" and len(top["stages"]) >= 5


def test_cli_exit_code_and_reports(tmp_path):
    rc = cli.main([SAMPLE, "-o", str(tmp_path)])
    assert rc == 1
    for n in ("report.json", "report.html", "report.md"):
        assert (tmp_path / n).exists()
