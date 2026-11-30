import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from sysmon_tree import cli, detections, parser, report, scoring
from sysmon_tree.config import load_config
from sysmon_tree.tree import build_trees, render_text

SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "sysmon_events.jsonl")


def ev(guid, image, parent, cmd="", eid=1, **kw):
    d = {"EventID": eid, "UtcTime": "2026-11-27 10:00:00.000", "Computer": "T1", "ProcessGuid": guid,
         "ProcessId": 1, "Image": image, "CommandLine": cmd or image, "ParentProcessGuid": parent}
    d.update(kw)
    return parser.parse_line(json.dumps(d))


@pytest.fixture(scope="module")
def cfg():
    return load_config()


def findings_for(events, cfg):
    roots, nodes = build_trees(events)
    return detections.run_all(list(nodes.values()), cfg), roots


def test_basename_handles_paths():
    assert parser.basename("C:\\Windows\\System32\\CMD.EXE") == "cmd.exe"


def test_parse_ignores_other_event_ids():
    assert parser.parse_line(json.dumps({"EventID": 7, "UtcTime": "2026-11-27 10:00:00"})) is None


def test_parse_bad_time_raises():
    with pytest.raises(ValueError):
        parser.parse_line(json.dumps({"EventID": 1, "UtcTime": "yesterday"}))


def test_load_events_counts_bad_lines():
    events, bad = parser.load_events(SAMPLE)
    assert bad == 1 and len(events) > 300


def test_tree_links_parent_and_child():
    roots, nodes = build_trees([ev("A", "C:\\a\\winword.exe", "X"), ev("B", "C:\\a\\cmd.exe", "A")])
    assert len(roots) == 1 and nodes["B"].parent is nodes["A"]
    assert nodes["B"].chain() == ["winword.exe", "cmd.exe"]


def test_render_text_marks_flagged():
    roots, nodes = build_trees([ev("A", "w.exe", "X"), ev("B", "c.exe", "A")])
    text = "\n".join(render_text(roots[0], mark={"B": "bad"}))
    assert "c.exe" in text and "<-- bad" in text


def test_office_shell_detected(cfg):
    f, _ = findings_for([ev("A", "C:\\o\\winword.exe", "X"), ev("B", "C:\\w\\cmd.exe", "A")], cfg)
    assert any(x.rule == "Office app started a shell" for x in f)


def test_normal_explorer_chrome_is_quiet(cfg):
    f, _ = findings_for([ev("A", "C:\\Windows\\explorer.exe", "X"), ev("B", "C:\\Program Files\\chrome.exe", "A")], cfg)
    assert f == []


def test_encoded_powershell_detected(cfg):
    blob = "A" * 40
    f, _ = findings_for([ev("A", "C:\\w\\powershell.exe", "X", "powershell -enc " + blob)], cfg)
    assert any(x.rule == "Encoded PowerShell" for x in f)


def test_masquerade_in_user_folder(cfg):
    f, _ = findings_for([ev("A", "C:\\Users\\bob\\AppData\\Local\\Temp\\svchost.exe", "X")], cfg)
    assert any("System binary name" in x.rule for x in f)


def test_unexpected_parent_for_lsass(cfg):
    f, _ = findings_for([ev("A", "C:\\w\\cmd.exe", "X"), ev("B", "C:\\w\\lsass.exe", "A")], cfg)
    assert any(x.rule == "Unexpected parent process" for x in f)


def test_dropped_file_executed(cfg):
    events = [ev("A", "C:\\w\\powershell.exe", "X"),
              ev("A", "C:\\w\\powershell.exe", "X", eid=11, TargetFilename="C:\\Users\\Public\\a.exe"),
              ev("B", "C:\\Users\\Public\\a.exe", "A")]
    f, _ = findings_for(events, cfg)
    assert any(x.rule == "Dropped file executed" for x in f)


def test_network_from_office_chain(cfg):
    events = [ev("A", "C:\\o\\winword.exe", "X"), ev("B", "C:\\w\\powershell.exe", "A"),
              ev("B", "C:\\w\\powershell.exe", "A", eid=3, DestinationIp="203.0.113.5", DestinationPort=4444)]
    f, _ = findings_for(events, cfg)
    net = [x for x in f if x.rule.startswith("Network connection")]
    assert net and net[0].severity == "HIGH"


def test_scoring_is_capped_and_sorted(cfg):
    events, _ = parser.load_events(SAMPLE)
    roots, nodes = build_trees(events)
    chains = scoring.score_chains(roots, detections.run_all(list(nodes.values()), cfg), cfg)
    scores = [c["score"] for c in chains]
    assert scores == sorted(scores, reverse=True) and max(scores) <= 100


def test_sample_finds_four_chains_and_no_normal_hosts_noise(cfg):
    events, bad = parser.load_events(SAMPLE)
    roots, nodes = build_trees(events)
    chains = scoring.score_chains(roots, detections.run_all(list(nodes.values()), cfg), cfg)
    assert {c["host"] for c in chains} == {"WS-01", "WS-02", "WS-03", "SRV-01"}
    assert len(chains) == 4


def test_json_report_has_author_and_summary(cfg):
    events, bad = parser.load_events(SAMPLE)
    roots, nodes = build_trees(events)
    f = detections.run_all(list(nodes.values()), cfg)
    data = json.loads(report.to_json(events, f, scoring.score_chains(roots, f, cfg), bad))
    assert data["prepared_by"].startswith("Satish R") and data["summary"]["bad_lines"] == 1


def test_html_report_has_name(cfg):
    events, bad = parser.load_events(SAMPLE)
    roots, nodes = build_trees(events)
    f = detections.run_all(list(nodes.values()), cfg)
    assert "Prepared by: Satish R" in report.to_html(events, f, scoring.score_chains(roots, f, cfg), bad)


def test_config_missing_key_fails(tmp_path):
    p = tmp_path / "c.json"
    p.write_text("{}")
    with pytest.raises(ValueError):
        load_config(str(p))


def test_cli_exit_codes(capsys):
    assert cli.main(["analyze", SAMPLE]) == 1
    assert cli.main(["analyze", SAMPLE, "--host", "NOPE"]) == 0
    assert cli.main(["analyze", "missing.jsonl"]) == 2


def test_cli_writes_reports(tmp_path):
    cli.main(["analyze", SAMPLE, "-o", str(tmp_path)])
    assert {p.name for p in tmp_path.iterdir()} == {"report.json", "report.md", "report.html"}


def test_cli_rules_lists(capsys):
    assert cli.main(["rules"]) == 0
    assert "Encoded PowerShell" in capsys.readouterr().out
