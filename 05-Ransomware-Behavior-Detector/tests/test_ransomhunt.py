import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ransomhunt import cli, config, correlate, detectors, parser, report  # noqa: E402

SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "events-ransomware.jsonl")
CFG = config.load()


def ev(t, host, event, **k):
    d = {"ts": "2026-01-01T00:%02d:00Z" % t, "host": host, "event": event}
    d.update(k)
    d["_t"] = parser.parse_ts(d["ts"])
    return d


def test_shadow_delete_detected():
    f = detectors.detect_inhibit_recovery([ev(1, "h", "process_create", cmd="vssadmin delete shadows /all")], CFG)
    assert f and f[0]["technique"] == "T1490"


def test_listing_shadows_is_not_flagged():
    assert not detectors.detect_inhibit_recovery([ev(1, "h", "process_create", cmd="vssadmin list shadows")], CFG)


def test_service_stop_only_protected():
    a = detectors.detect_service_stop([ev(1, "h", "process_create", cmd="net stop VeeamBackupSvc")], CFG)
    b = detectors.detect_service_stop([ev(1, "h", "process_create", cmd="net stop spooler")], CFG)
    assert a and not b


def test_mass_rename_threshold():
    few = [ev(0, "h", "file_rename", new_path="c:\\a%d.locked" % i) for i in range(5)]
    many = [ev(0, "h", "file_rename", new_path="c:\\a%d.locked" % i) for i in range(30)]
    assert not detectors.detect_mass_rename(few, CFG)
    r = detectors.detect_mass_rename(many, CFG)
    assert r and r[0]["count"] == 30


def test_ransom_note_needs_many_dirs():
    one = [ev(0, "h", "file_create", path="c:\\a\\README_DECRYPT.txt")]
    many = [ev(0, "h", "file_create", path="c:\\d%d\\README_DECRYPT.txt" % i) for i in range(4)]
    assert not detectors.detect_ransom_note(one, CFG)
    assert detectors.detect_ransom_note(many, CFG)


def test_office_spawn_and_encoded_ps():
    e = ev(0, "h", "process_create", image="powershell.exe", parent="winword.exe", cmd="x")
    assert detectors.detect_office_script([e], CFG)[0]["stage"] == "initial_access"


def test_incident_gap_splits_hosts_and_time():
    a = detectors.detect_inhibit_recovery([ev(1, "h1", "process_create", cmd="wmic shadowcopy delete")], CFG)
    b = detectors.detect_inhibit_recovery([ev(2, "h2", "process_create", cmd="wmic shadowcopy delete")], CFG)
    assert len(correlate.build_incidents(a + b, CFG)) == 2


def test_sample_end_to_end():
    res = cli.analyse(SAMPLE, CFG)
    top = res["incidents"][0]
    assert top["host"] == "SRV-FILE-01" and top["score"] == 100
    assert "Likely ransomware" in top["verdict"]
    assert "T1486" in top["techniques"]
    hosts = {i["host"]: i for i in res["incidents"]}
    assert "Pre-encryption" in hosts["WS-FIN-01"]["verdict"]


def test_clean_noise_has_no_incident(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text(json.dumps({"ts": "2026-01-01T00:00:00Z", "host": "a", "event": "process_create", "image": "x.exe", "cmd": ""}) + "\nnot json\n")
    res = cli.analyse(str(p), CFG)
    assert res["incidents"] == [] and res["bad_lines"] == 1


def test_reports_and_exit_code(tmp_path):
    out = tmp_path / "o"
    assert cli.main([SAMPLE, "-o", str(out)]) == 1
    assert json.load(open(out / "report.json"))["incidents"]
    assert "INC-001" in open(out / "report.html").read()
