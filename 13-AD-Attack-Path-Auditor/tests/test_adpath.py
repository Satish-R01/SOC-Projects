import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from adpath import config, checks, graph, cli, loader

CFG = config.load()
SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def snap(**kw):
    s = {"users": [], "groups": [], "computers": [], "acls": [], "gpos": [], "sessions": [], "_bad_files": []}
    s.update(kw)
    return s


def rules(findings):
    return {x["rule"] for x in findings}


def u(name, **kw):
    d = {"name": name, "enabled": True, "pwd_last_set": "2026-11-01", "last_logon": "2026-12-10"}
    d.update(kw)
    return d


def test_kerberoast_only_privileged():
    s = snap(users=[u("svc_a", spn=["HTTP/a"], admincount=True), u("svc_b", spn=["HTTP/b"])])
    found = [x for x in checks.run_all(s, CFG) if x["rule"] == "ADP001"]
    assert [x["object"] for x in found] == ["svc_a"]


def test_asrep_and_disabled_ignored():
    s = snap(users=[u("a", dont_req_preauth=True), u("b", dont_req_preauth=True, enabled=False)])
    assert [x["object"] for x in checks.run_all(s, CFG) if x["rule"] == "ADP002"] == ["a"]


def test_unconstrained_delegation_skips_dc():
    s = snap(computers=[{"name": "DC01", "is_dc": True, "unconstrained_delegation": True},
                        {"name": "APP1", "laps": True, "unconstrained_delegation": True}])
    assert [x["object"] for x in checks.run_all(s, CFG) if x["rule"] == "ADP003"] == ["APP1"]


def test_dcsync_non_admin_once():
    s = snap(acls=[{"principal": "svc", "target": "lab", "right": r} for r in CFG["dcsync_rights"]]
             + [{"principal": "Domain Admins", "target": "lab", "right": "DS-Replication-Get-Changes-All"}])
    found = [x for x in checks.run_all(s, CFG) if x["rule"] == "ADP004"]
    assert len(found) == 1 and found[0]["object"] == "svc"


def test_gpp_cpassword():
    s = snap(gpos=[{"name": "g1", "cpassword": "x"}, {"name": "g2"}])
    assert [x["object"] for x in checks.run_all(s, CFG) if x["rule"] == "ADP005"] == ["g1"]


def test_nested_tier0_membership():
    s = snap(groups=[{"name": "Domain Admins", "members": ["Nested"]}, {"name": "Nested", "members": ["bob"]}])
    assert "bob" in checks.tier0_members(s, CFG)


def test_krbtgt_and_stale():
    s = snap(users=[u("krbtgt", pwd_last_set="2020-01-01", last_logon=None), u("old", last_logon="2025-01-01")])
    r = rules(checks.run_all(s, CFG))
    assert {"ADP008", "ADP009"} <= r


def test_path_via_session():
    s = snap(users=[u("low"), u("da", admincount=True)],
             groups=[{"name": "Domain Admins", "members": ["da"]}],
             computers=[{"name": "WS1", "laps": True, "local_admins": ["low"]}],
             sessions=[{"computer": "WS1", "user": "da"}])
    p = [x for x in checks.run_all(s, CFG) if x["rule"] == "ADP011"]
    assert len(p) == 1 and p[0]["hops"] == 3
    assert "HasSession" in p[0]["detail"]


def test_no_path_when_isolated():
    s = snap(users=[u("low")], groups=[{"name": "Domain Admins", "members": ["da"]}])
    assert "ADP011" not in rules(checks.run_all(s, CFG))


def test_bfs_shortest():
    e = {"a": [("b", "x"), ("t", "y")], "b": [("t", "z")]}
    assert len(graph.shortest_path(e, "a", ["t"])) == 2


def test_bad_json_counted(tmp_path):
    (tmp_path / "users.json").write_text("{broken", encoding="utf-8")
    assert loader.load_snapshot(tmp_path)["_bad_files"] == ["users.json"]


def test_full_sample_and_exit_code(tmp_path):
    findings, meta = cli.analyze(SAMPLES, CFG)
    assert meta["paths_to_da"] == 3
    assert {"ADP001", "ADP002", "ADP003", "ADP004", "ADP005", "ADP011"} <= rules(findings)
    assert cli.main([str(SAMPLES), "-o", str(tmp_path)]) == 2
    assert (tmp_path / "report.html").exists()
