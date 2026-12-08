import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from persist import cli, config, correlate, detectors, parser  # noqa: E402

CFG = config.load()
SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "events.jsonl")
RUN = "HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"


def ev(typ, **kw):
    e = {"ts": "2026-12-01T10:00:00Z", "host": "H1", "type": typ, "user": "u"}
    e.update(kw)
    e["_t"] = parser.parse_ts(e["ts"])
    return e


def test_trusted_run_key_ignored():
    e = ev("registry_set", key=RUN, name="OneDrive", data='"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe"')
    assert detectors.run_keys([e], CFG) == []


def test_encoded_powershell_run_key_is_high():
    e = ev("registry_set", key=RUN, name="x", data="powershell.exe -nop -w hidden -enc AAAA")
    f = detectors.run_keys([e], CFG)
    assert f and f[0]["severity"] == "high" and f[0]["technique"] == "T1547.001"


def test_user_path_run_key_medium():
    f = detectors.run_keys([ev("registry_set", key=RUN, name="n", data="C:\\Users\\a\\AppData\\n.exe")], CFG)
    assert f[0]["severity"] == "medium"


def test_task_system_from_public():
    f = detectors.tasks([ev("schtask_create", task="t", run_as="SYSTEM", command="cmd.exe /c C:\\Users\\Public\\a.bat")], CFG)
    assert f and f[0]["severity"] == "critical"


def test_vendor_task_ignored():
    assert detectors.tasks([ev("schtask_create", task="t", run_as="SYSTEM", command='"C:\\Program Files\\V\\u.exe" /ua')], CFG) == []


def test_service_temp_path():
    assert detectors.services([ev("service_install", name="s", path="C:\\ProgramData\\x\\s.exe")], CFG)


def test_wmi_subscription():
    assert detectors.wmi([ev("wmi_subscription", consumer="c", command="powershell -enc AA")], CFG)[0]["technique"] == "T1546.003"


def test_ifeo_and_winlogon():
    k = "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\"
    a = ev("registry_set", key=k + "Image File Execution Options\\sethc.exe", name="Debugger", data="cmd.exe")
    b = ev("registry_set", key=k + "Winlogon", name="Shell", data="explorer.exe, C:\\x\\sh.exe")
    c = ev("registry_set", key=k + "Winlogon", name="Shell", data="explorer.exe")
    assert len(detectors.hijacks([a, b, c], CFG)) == 2


def test_startup_file():
    e = ev("file_create", path="C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\u.vbs")
    assert detectors.startup_files([e], CFG)


def test_correlation_splits_hosts_and_scores():
    fl = [dict(host="A", _t=parser.parse_ts("2026-12-01T10:00:00Z"), ts="t", mechanism="run_key", technique="T1547.001",
               severity="medium", why="", detail="", user="u")]
    fl.append(dict(fl[0], host="B"))
    assert len(correlate.build_incidents(fl, CFG)) == 2


def test_bad_lines_counted(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text('not json\n{"ts":"2026-12-01T10:00:00Z","host":"H","type":"x"}\n{"a":1}\n')
    events, bad = parser.load_events(str(p))
    assert len(events) == 1 and bad == 2


def test_end_to_end_sample(tmp_path):
    summary, incs = cli.analyze(SAMPLE, CFG)
    assert summary["bad_lines"] == 1
    top = incs[0]
    assert top["host"] == "WS-03" and top["severity"] == "critical" and len(top["mechanisms"]) == 5
    assert {i["host"] for i in incs} == {"WS-03", "SRV-01", "WS-01"}
    srv = [i for i in incs if i["host"] == "SRV-01"][0]
    assert "winlogon" in srv["mechanisms"]


def test_reports_written(tmp_path):
    rc = cli.main([SAMPLE, "-o", str(tmp_path)])
    assert rc == 1
    data = json.load(open(tmp_path / "report.json"))
    assert data["incidents"] and (tmp_path / "report.html").exists()
