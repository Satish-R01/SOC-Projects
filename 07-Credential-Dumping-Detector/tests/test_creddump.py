import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest

from creddump import cli, config, correlate, detectors, parser

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples", "events-creddump.jsonl")


@pytest.fixture
def cfg():
    return config.load()


def ev(eid, t="2026-11-20T10:00:00Z", **k):
    d = {"time": t, "host": "H1", "event_id": eid, "user": "u"}
    d.update(k)
    d["_t"] = parser.parse_time(t)
    return d


def rules(events, cfg):
    return [f["rule"] for f in detectors.run_all(events, cfg)]


def test_lsass_unknown_reader_flagged(cfg):
    e = ev(10, image=r"C:\x\a.exe", target_image=r"C:\Windows\System32\lsass.exe", granted_access="0x1410", call_trace="UNKNOWN")
    f = list(detectors.lsass_access([e], cfg))
    assert f and f[0]["severity"] == "critical"


def test_lsass_allowed_reader_and_low_mask_ignored(cfg):
    ok = ev(10, image=r"C:\Program Files\EDR\EDRAgent.exe", target_image=r"C:\Windows\System32\lsass.exe", granted_access="0x1410")
    low = ev(10, image=r"C:\x\a.exe", target_image=r"C:\Windows\System32\lsass.exe", granted_access="0x1000")
    assert not list(detectors.lsass_access([ok, low], cfg))


def test_comsvcs_and_procdump(cfg):
    a = ev(1, command_line="rundll32 comsvcs.dll, MiniDump 600 x.dmp full")
    b = ev(1, command_line="procdump.exe -ma lsass.exe l.dmp")
    assert rules([a], cfg) == ["comsvcs MiniDump"]
    assert rules([b], cfg) == ["Dump tool against lsass"]


def test_hive_save(cfg):
    assert rules([ev(1, command_line=r"reg save HKLM\SAM s.save")], cfg) == ["Registry hive save"]


def test_ntdsutil_backup_account_downgraded(cfg):
    e = ev(1, user="backup_svc", command_line="ntdsutil ifm create full c:\\b")
    f = list(detectors.ntds_theft([e], cfg))
    assert f[0]["severity"] == "high"
    e2 = ev(1, user="rando", command_line="ntdsutil ifm create full c:\\b")
    assert list(detectors.ntds_theft([e2], cfg))[0]["severity"] == "critical"


def test_dump_file_and_wdigest(cfg):
    assert rules([ev(11, target_filename=r"C:\Windows\Temp\x.dmp")], cfg) == ["Credential dump file written"]
    assert not rules([ev(11, target_filename=r"C:\Users\a\Documents\a.docx")], cfg)
    w = ev(13, target_object=r"HKLM\...\WDigest\UseLogonCredential", details="1")
    assert rules([w], cfg) == ["WDigest cleartext enabled"]
    w0 = ev(13, target_object=r"HKLM\...\WDigest\UseLogonCredential", details="0")
    assert not rules([w0], cfg)


def test_incident_split_by_gap(cfg):
    a = ev(1, t="2026-11-20T09:00:00Z", command_line="cmdkey /list")
    b = ev(1, t="2026-11-20T12:00:00Z", command_line="cmdkey /list")
    incs = correlate.build_incidents(detectors.run_all([a, b], cfg), cfg)
    assert len(incs) == 2


def test_dc_gets_bonus(cfg):
    e = ev(1, command_line="cmd /c copy x\\ntds.dit y")
    e["host"] = "DC-01"
    i = correlate.build_incidents(detectors.run_all([e], cfg), cfg)[0]
    assert "stolen" in i["verdict"] and i["severity"] in ("high", "critical")


def test_sample_end_to_end(cfg):
    summary, incs = cli.analyze(SAMPLE, cfg)
    assert summary["events"] > 100
    hosts = {i["host"]: i for i in incs}
    dcs = [i for i in incs if i["host"] == "DC-01"]
    assert dcs[0]["severity"] == "critical" and "stolen" in dcs[0]["verdict"]
    assert dcs[-1]["severity"] == "low" and "backup" in dcs[-1]["verdict"]
    assert hosts["WS-HR-01"]["stages"] == ["prep", "access", "dump", "stage"]
    assert hosts["WS-FIN-02"]["severity"] == "low"
    assert "SRV-FILE-01" not in hosts  # noisy benign host stays quiet


def test_bad_lines_counted(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text('not json\n{"time":"2026-11-20T10:00:00Z","event_id":1}\n')
    events, bad = parser.load(str(p))
    assert len(events) == 1 and bad == 1


def test_cli_reports(tmp_path):
    assert cli.main([SAMPLE, "-o", str(tmp_path)]) == 1
    d = json.load(open(tmp_path / "report.json"))
    assert d["incidents"][0]["id"] == "INC-001"
    assert (tmp_path / "report.html").exists()
