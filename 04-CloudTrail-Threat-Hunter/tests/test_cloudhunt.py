import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
from cloudhunt import cli, config, correlate, detectors, parser, report  # noqa: E402

SAMPLES = os.path.join(HERE, "samples")


@pytest.fixture(scope="module")
def cfg():
    return config.load()


@pytest.fixture(scope="module")
def events():
    ev, bad = parser.load(SAMPLES)
    assert bad == 0
    return ev


@pytest.fixture(scope="module")
def data(cfg):
    return cli.run(SAMPLES, cfg)


def rec(name, user="dev-x", ip="198.51.100.9", t="2026-11-28T08:00:00Z", **kw):
    r = {"eventTime": t, "eventName": name, "eventSource": "iam.amazonaws.com", "awsRegion": "ap-south-1",
         "sourceIPAddress": ip, "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/" + user}}
    r.update(kw)
    return parser.to_event(r)


def test_loads_both_formats(events):
    assert len(events) == 711
    assert events == sorted(events, key=lambda e: e.time)


def test_bad_lines_counted(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text('{"eventTime": "2026-11-28T08:00:00Z", "eventName": "ListUsers"}\n{"no_time": 1}\n')
    ev, bad = parser.load(str(p))
    assert len(ev) == 1 and bad == 1


def test_three_incidents(data):
    assert data["summary"]["incidents"] == 3
    assert [i["level"] for i in data["incidents"]] == ["CRITICAL", "CRITICAL", "MEDIUM"]


def test_attack_chain_joined_by_ip(data):
    inc = data["incidents"][0]
    assert any(p.endswith("dev-rahul") for p in inc["principals"])
    assert any(p.endswith("backup-svc") for p in inc["principals"])
    assert inc["ips"] == ["198.51.100.23"]
    assert {"T1110.001", "T1098.001", "T1562.008", "T1535"} <= set(inc["techniques"])
    assert inc["stages"][0] == "Initial Access"


def test_exfil_counts_all_objects(data):
    inc = data["incidents"][1]
    exfil = [a for a in inc["alerts"] if a["rule"] == "S3_EXFIL"][0]
    assert exfil["severity"] == "CRITICAL" and exfil["summary"].startswith("45 objects")


def test_own_key_rotation_is_not_privesc(cfg):
    ev = rec("CreateAccessKey", user="cloud-admin", requestParameters={"userName": "cloud-admin"})
    assert detectors.iam_privesc([ev], cfg) == []


def test_admin_policy_is_critical(cfg):
    ev = rec("AttachUserPolicy", requestParameters={"userName": "a", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})
    al = detectors.iam_privesc([ev], cfg)
    assert al and al[0].severity == "CRITICAL" and al[0].mitre["id"] == "T1098.001"


def test_failed_call_is_not_tamper(cfg):
    ev = rec("StopLogging", errorCode="AccessDenied")
    assert detectors.logging_tamper([ev], cfg) == []


def test_public_policy_string(cfg):
    pol = json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:GetObject"}]})
    ev = rec("PutBucketPolicy", requestParameters={"bucketName": "b", "bucketPolicy": pol})
    assert detectors.s3_public([ev], cfg)[0].rule == "S3_PUBLIC"


def test_brute_without_success(cfg):
    evs = [rec("ConsoleLogin", t="2026-11-28T08:00:%02dZ" % i, responseElements={"ConsoleLogin": "Failure"}) for i in range(6)]
    al = detectors.console_brute(evs, cfg)
    assert len(al) == 1 and al[0].severity == "HIGH"


def test_trusted_ip_does_not_link(cfg):
    a = detectors.Alert("ROOT_USAGE", "HIGH", parser.parse_time("2026-11-28T08:00:00Z"), "p1", "203.0.113.5", "x",
                        mitre={"tactic": "Initial Access", "id": "T1078.004"})
    b = detectors.Alert("ROOT_USAGE", "HIGH", parser.parse_time("2026-11-28T08:01:00Z"), "p2", "203.0.113.5", "y",
                        mitre={"tactic": "Initial Access", "id": "T1078.004"})
    assert len(correlate.build_incidents([a, b], cfg)) == 2


def test_score_capped(cfg):
    assert all(0 < i["score"] <= 100 for i in cli.run(SAMPLES, cfg)["incidents"])


def test_reports(data):
    assert json.loads(report.to_json(data))["summary"]["alerts"] == data["summary"]["alerts"]
    assert "<table>" in report.to_html(data) and "INC-001" in report.to_markdown(data)


def test_cli_exit_codes(tmp_path, capsys):
    assert cli.main(["analyze", SAMPLES, "-o", str(tmp_path)]) == 1
    assert (tmp_path / "report.html").exists()
    assert cli.main(["analyze", "nope"]) == 2
    assert cli.main(["analyze", SAMPLES, "--only", "BAD_RULE"]) == 2
    clean = tmp_path / "clean.jsonl"
    clean.write_text(json.dumps({"eventTime": "2026-11-28T08:00:00Z", "eventName": "ListUsers",
                                 "sourceIPAddress": "203.0.113.5", "awsRegion": "ap-south-1",
                                 "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/a"}}) + "\n")
    assert cli.main(["analyze", str(clean)]) == 0
    assert cli.main(["rules"]) == 0
