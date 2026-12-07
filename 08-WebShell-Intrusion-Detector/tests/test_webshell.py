import json
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest

from webshell import cli, config, correlate, detectors, parser

HERE = os.path.dirname(__file__)
ACCESS = os.path.join(HERE, "..", "samples", "access.log")
EVENTS = os.path.join(HERE, "..", "samples", "events.jsonl")
T = "2026-12-05T10:00:00+05:30"


@pytest.fixture
def cfg():
    return config.load()


def ev(kind, **k):
    d = {"time": T, "host": "H1", "event": kind}
    d.update(k)
    d["_t"] = datetime.fromisoformat(T)
    return d


def req(method="GET", url="/x", status=200, query="", ip="203.0.113.5", host="H1"):
    return {"_t": datetime.fromisoformat(T), "ip": ip, "method": method, "url": url, "query": query, "status": status, "host": host, "ua": "t"}


def names(fs):
    return [f["rule"] for f in fs]


def test_script_in_uploads_is_high(cfg):
    f = list(detectors.script_dropped([ev("file_create", path="/var/www/html/uploads/a.php", user="www-data")], cfg))
    assert f and f[0]["severity"] == "high"


def test_deploy_user_and_images_ignored(cfg):
    a = ev("file_create", path="/var/www/html/themes/f.php", user="deploy_svc")
    b = ev("file_create", path="/var/www/html/uploads/t.jpg", user="www-data")
    assert not list(detectors.script_dropped([a, b], cfg))


def test_web_parent_spawning_shell_is_critical(cfg):
    e = ev("process", parent="/usr/sbin/apache2", image="/bin/sh", command_line="id")
    f = list(detectors.shell_spawn([e], cfg))
    assert f[0]["severity"] == "critical"


def test_allowed_child_ignored(cfg):
    e = ev("process", parent="/usr/sbin/apache2", image="/usr/bin/convert", command_line="convert a b")
    assert not list(detectors.shell_spawn([e], cfg))


def test_non_web_parent_ignored(cfg):
    e = ev("process", parent="/usr/bin/sshd", image="/bin/bash", command_line="id")
    assert not list(detectors.shell_spawn([e], cfg))


def test_post_exploit_classes(cfg):
    def r(cl):
        return names(detectors.post_exploit([ev("process", parent="w3wp.exe", image="cmd.exe", command_line=cl)], cfg))
    assert r("cmd.exe /c whoami") == ["Recon command from web process"]
    assert r("wget http://x/y") == ["Download or encoded payload from web process"]
    assert r("crontab -") == ["Persistence from web process"]


def test_cmd_parameter_and_repeat(cfg):
    one = [req(url="/uploads/s.php", query="cmd=id")]
    assert "Command parameter on an uploaded script" in names(detectors.shell_requests(one, cfg))
    many = [req(method="POST", url="/uploads/s.php") for _ in range(9)]
    assert "Interactive use of one uploaded script" in names(detectors.shell_requests(many, cfg))


def test_normal_page_not_flagged(cfg):
    assert not list(detectors.shell_requests([req(url="/index.php"), req(url="/blog")], cfg))


def test_probe_needs_three(cfg):
    two = [req(url="/c99.php", status=404), req(url="/wso.php", status=404)]
    three = two + [req(url="/shell.php", status=404)]
    assert not list(detectors.shell_probe(two, cfg))
    assert names(detectors.shell_probe(three, cfg)) == ["Probing for known web shell names"]


def test_upload_alone_is_low_incident(cfg):
    fs = list(detectors.upload_request([req(method="POST", url="/upload.php")], cfg))
    inc = correlate.build_incidents(fs, cfg)[0]
    assert inc["severity"] == "low"


def test_implant_plus_execute_is_confirmed(cfg):
    fs = list(detectors.script_dropped([ev("file_create", path="/var/www/html/uploads/a.php", user="www-data")], cfg))
    fs += list(detectors.shell_spawn([ev("process", parent="apache2", image="/bin/sh", command_line="id")], cfg))
    inc = correlate.build_incidents(sorted(fs, key=lambda f: f["_t"]), cfg)[0]
    assert inc["severity"] == "critical" and inc["verdict"].startswith("Confirmed web shell")


def test_end_to_end_on_sample(cfg, tmp_path):
    summary, incs = cli.analyze(ACCESS, EVENTS, cfg)
    assert summary["bad_lines"] == 0
    crit = [i for i in incs if i["severity"] == "critical"]
    assert {i["host"] for i in crit} == {"WEB-01", "IIS-01"}
    assert "203.0.113.45" in crit[0]["attacker_ips"] or "203.0.113.45" in crit[1]["attacker_ips"]
    assert any(i["stages"] == ["probe"] for i in incs)
    assert cli.main([ACCESS, EVENTS, "-o", str(tmp_path)]) == 1
    data = json.load(open(tmp_path / "report.json"))
    assert len(data["incidents"]) == len(incs)
    assert "<html" in (tmp_path / "report.html").read_text().lower() or "<!doctype" in (tmp_path / "report.html").read_text().lower()


def test_bad_lines_counted(tmp_path):
    p = tmp_path / "a.log"
    p.write_text("garbage\n")
    q = tmp_path / "e.jsonl"
    q.write_text("{bad\n")
    assert parser.load_access(str(p))[1] == 1
    assert parser.load_events(str(q))[1] == 1
