import json
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ad_detector import cli, config, correlate, detectors, parser, report  # noqa: E402

SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")
CFG = config.load()


def ev(minute, eid, computer="DC01", sec=0, **data):
    t = "2026-11-30T09:%02d:%02d.000Z" % (minute, sec)
    return parser.to_event({"TimeCreated": t, "EventID": eid, "Computer": computer, "EventData": data})


def asrep(minute, user, ip="10.1.1.5", enc="0x17"):
    return ev(minute, 4768, TargetUserName=user, IpAddress=ip, PreAuthType="0", TicketEncryptionType=enc)


def test_parse_time_and_ip_clean():
    e = ev(5, 4768, IpAddress="::ffff:10.1.1.5")
    assert e.ts == datetime(2026, 11, 30, 9, 5, 0)
    assert e.get("IpAddress") == "10.1.1.5"


def test_load_skips_bad_lines(tmp_path):
    f = tmp_path / "a.jsonl"
    f.write_text('{"TimeCreated":"2026-11-30T09:00:00Z","EventID":4624,"Computer":"X"}\nnot json\n{"EventID":1}\n')
    events, bad = parser.load(str(f))
    assert len(events) == 1 and bad == 2


def test_load_json_array(tmp_path):
    f = tmp_path / "a.json"
    f.write_text(json.dumps([{"TimeCreated": "2026-11-30T09:00:00Z", "EventID": 4624, "Computer": "X"}]))
    events, bad = parser.load(str(f))
    assert len(events) == 1 and bad == 0


def test_asrep_single_is_medium_without_rc4():
    a = detectors.asrep_roast([asrep(1, "bob", enc="0x12")], CFG)
    assert len(a) == 1 and a[0].severity == "MEDIUM"


def test_asrep_rc4_is_high():
    a = detectors.asrep_roast([asrep(1, "bob")], CFG)
    assert a[0].severity == "HIGH"


def test_asrep_sweep_is_critical_and_counts_users():
    events = [asrep(1, "u1"), asrep(2, "u2"), asrep(3, "u3"), asrep(4, "u4")]
    a = detectors.asrep_roast(events, CFG)
    assert len(a) == 1 and a[0].severity == "CRITICAL" and a[0].count == 4


def test_asrep_allowlist_ignored():
    assert detectors.asrep_roast([asrep(1, "svc-legacy-print")], CFG) == []


def test_asrep_preauth_2_ignored():
    e = ev(1, 4768, TargetUserName="bob", IpAddress="10.1.1.5", PreAuthType="2")
    assert detectors.asrep_roast([e], CFG) == []


def test_dcsync_flags_user_but_not_dc_or_sync_account():
    props = "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"
    events = [ev(1, 4662, SubjectUserName="evil", Properties=props),
              ev(2, 4662, SubjectUserName="DC02$", Properties=props),
              ev(3, 4662, SubjectUserName="MSOL_a1b2c3d4e5f6", Properties=props)]
    a = detectors.dcsync(events, CFG)
    assert [x.user for x in a] == ["evil"] and a[0].severity == "CRITICAL"


def test_dcsync_ignores_other_properties():
    e = ev(1, 4662, SubjectUserName="evil", Properties="{bf967a86-0de6-11d0-a285-0800d90f6c91}")
    assert detectors.dcsync([e], CFG) == []


def ntlm(minute, host, ip="10.1.1.9", user="adm"):
    return ev(minute, 4624, host, TargetUserName=user, LogonType="3", AuthenticationPackageName="NTLM",
              LogonProcessName="NtLmSsp", IpAddress=ip, KeyLength="0")


def test_pth_needs_three_hosts():
    assert detectors.pth([ntlm(1, "A"), ntlm(2, "B")], CFG) == []
    a = detectors.pth([ntlm(1, "A"), ntlm(2, "B"), ntlm(3, "C")], CFG)
    assert len(a) == 1 and a[0].rule == "PTH-LATERAL"


def test_pth_allowed_source_skipped():
    events = [ntlm(1, "A", "10.10.5.20"), ntlm(2, "B", "10.10.5.20"), ntlm(3, "C", "10.10.5.20")]
    assert detectors.pth(events, CFG) == []


def test_pth_newcredentials():
    e = ev(1, 4624, "WS1", TargetUserName="x", LogonType="9", AuthenticationPackageName="Negotiate", LogonProcessName="seclogo", KeyLength="0")
    assert detectors.pth([e], CFG)[0].rule == "PTH-NEWCREDS"


def spray_events(n=7):
    return [ev(i, 4625, TargetUserName="user%d" % i, IpAddress="10.9.9.9", LogonType="3") for i in range(n)]


def test_spray_detected_and_success_is_critical():
    events = spray_events() + [ev(20, 4624, TargetUserName="user3", IpAddress="10.9.9.9", LogonType="3")]
    rules = {a.rule: a for a in detectors.spray(events, CFG)}
    assert rules["SPRAY"].severity == "HIGH" and rules["SPRAY-SUCCESS"].severity == "CRITICAL"


def test_spray_below_threshold_quiet():
    assert detectors.spray(spray_events(4), CFG) == []


def test_group_change_business_hours_and_allowed_actor_skipped():
    e = ev(5, 4728, TargetUserName="Domain Admins", MemberName="CN=x", SubjectUserName="it-admin01")
    assert detectors.group_changes([e], CFG) == []


def test_group_change_unknown_actor_high_and_off_hours_critical():
    e = ev(5, 4728, TargetUserName="Domain Admins", MemberName="CN=x,OU=a", SubjectUserName="bob")
    assert detectors.group_changes([e], CFG)[0].severity == "HIGH"
    late = parser.to_event({"TimeCreated": "2026-11-30T23:10:00Z", "EventID": 4728, "Computer": "DC",
                            "EventData": {"TargetUserName": "Domain Admins", "MemberName": "CN=x", "SubjectUserName": "bob"}})
    assert detectors.group_changes([late], CFG)[0].severity == "CRITICAL"


def test_correlation_joins_by_ip_and_scores_stages():
    events = [asrep(1, "u1"), asrep(2, "u2"), asrep(3, "u3")] + [ntlm(10, h, "10.1.1.5") for h in "ABC"]
    alerts = detectors.run_all(events, CFG)
    inc = correlate.build_incidents(alerts, CFG)
    assert len(inc) == 1 and len(inc[0]["tactics"]) == 2
    assert inc[0]["score"] == 100


def test_sample_incidents():
    data = cli.run(SAMPLES, CFG)
    assert data["events_read"] == 750
    top = data["incidents"][0]
    assert top["level"] == "CRITICAL" and "DCSYNC" in top["rules"] + data["incidents"][1]["rules"]
    allrules = {r for i in data["incidents"] for r in i["rules"]}
    assert {"ASREP-ROAST", "DCSYNC", "PTH-LATERAL", "SPRAY", "SPRAY-SUCCESS", "GROUP-PRIV"} <= allrules


def test_reports_contain_name_and_valid_json():
    data = cli.run(SAMPLES, CFG)
    assert json.loads(report.to_json(data))["incidents"]
    assert "Satish R (github.com/Satish-R01)" in report.to_html(data)
    assert "INC-001" in report.to_markdown(data)


def test_cli_exit_codes(tmp_path, capsys):
    assert cli.main(["analyze", SAMPLES, "--json"]) == 1
    assert cli.main(["analyze", str(tmp_path / "nope")]) == 2
    empty = tmp_path / "e.jsonl"
    empty.write_text("")
    assert cli.main(["analyze", str(empty)]) == 0
    capsys.readouterr()


def test_cli_only_and_out(tmp_path, capsys):
    assert cli.main(["analyze", SAMPLES, "--only", "dcsync", "-o", str(tmp_path / "o"), "--json"]) == 1
    capsys.readouterr()
    assert (tmp_path / "o" / "report.html").exists()
