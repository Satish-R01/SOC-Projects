import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from latmove import cli, config, correlate, detectors, parser, report  # noqa: E402

SAMPLE = os.path.join(ROOT, "samples", "events-lateral.jsonl")
CFG = config.load()


def ev(t, host, event, **k):
    d = {"ts": "2026-01-01T00:%02d:00Z" % t, "host": host, "event": event}
    d.update(k)
    d["_t"] = parser.parse_ts(d["ts"])
    return d


def logon(t, host, user, src, lt=3):
    return ev(t, host, "logon", user=user, logon_type=lt, src_host=src)


def test_privileged_network_logon_flagged():
    f = detectors.detect_remote_logons([logon(1, "H1", "helpdesk_admin", "H2")], CFG)
    assert f and f[0]["technique"] == "T1021.002"


def test_logon_from_admin_workstation_ignored():
    assert not detectors.detect_remote_logons([logon(1, "H1", "administrator", "10.20.9.5", 10)], CFG)


def test_baseline_pair_ignored():
    assert not detectors.detect_remote_logons([logon(1, "SRV-BACKUP-01", "svc_backup", "SRV-FILE-01")], CFG)
    assert not detectors.detect_new_edges([logon(1, "SRV-BACKUP-01", "svc_backup", "SRV-FILE-01")], CFG)


def test_rdp_by_normal_user_is_medium():
    f = detectors.detect_remote_logons([logon(1, "H1", "bob", "H2", 10)], CFG)
    assert f[0]["severity"] == "medium"


def test_psexec_service_detected():
    f = detectors.detect_psexec([ev(1, "H1", "service_install", service="PSEXESVC", path="C:\\x.exe", src_host="H2")], CFG)
    assert f and f[0]["technique"] == "T1569.002"


def test_normal_service_not_flagged():
    assert not detectors.detect_psexec([ev(1, "H1", "service_install", service="Spooler", path="C:\\Windows\\spoolsv.exe")], CFG)


def test_fanout_needs_enough_hosts():
    few = [logon(i, "H%d" % i, "svc_sql", "S") for i in range(3)]
    many = [logon(i, "H%d" % i, "svc_sql", "S") for i in range(5)]
    assert not detectors.detect_fanout(few, CFG)
    assert detectors.detect_fanout(many, CFG)


def test_path_is_time_ordered():
    fs = [{"src": "A", "dst": "B", "_t": 1}, {"src": "B", "dst": "C", "_t": 5}, {"src": "C", "dst": "D", "_t": 2}]
    assert correlate.longest_path(fs) == ["A", "B", "C"]


def test_incidents_split_by_gap():
    a = [ev(1, "H1", "sched_task", src_host="H0", task="t", cmd="x")]
    b = [ev(1, "H1", "sched_task", src_host="H0", task="t", cmd="x")]
    b[0]["_t"] += 100000
    incs = correlate.build_incidents(detectors.detect_remote_schtask(a + b, CFG), CFG)
    assert len(incs) == 2


def test_end_to_end_on_sample():
    summary, incs = cli.analyze(SAMPLE, CFG)
    assert summary["events"] == 165 and len(incs) == 3
    top = incs[0]
    assert top["path"] == ["WS-HR-02", "SRV-APP-01", "SRV-FILE-01", "DC-01"] and top["tier0"]
    assert top["severity"] == "critical" and "tier 0" in top["verdict"]
    assert incs[2]["severity"] == "low"


def test_report_files(tmp_path):
    summary, incs = cli.analyze(SAMPLE, CFG)
    report.write(incs, summary, str(tmp_path))
    d = json.load(open(tmp_path / "report.json"))
    assert d["incidents"][0]["id"] == "INC-001"
    assert "INC-001" in open(tmp_path / "report.html").read()


def test_exit_code(tmp_path):
    assert cli.main([SAMPLE, "-o", str(tmp_path)]) == 1
