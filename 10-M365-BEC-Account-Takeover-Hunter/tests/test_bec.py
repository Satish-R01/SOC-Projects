import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from bec import cli, config, correlate, detectors, parser  # noqa: E402

CFG = config.load()
SAMPLE = os.path.join(ROOT, "samples", "audit.jsonl")


def ev(op, t="2026-12-03T01:00:00Z", user="u", **kw):
    e = {"time": t, "user": user + "@contoso-lab.example", "op": op, "ip": "198.51.100.1", "country": "NG", "result": "Success", "params": kw.pop("params", {})}
    e.update(kw)
    e["_t"] = parser.parse_ts(t)
    return e


def test_external_forward_rule_is_critical():
    f = detectors.inbox_rules([ev("New-InboxRule", params={"Name": ".", "ForwardTo": "x@evil-lab.example"})], CFG)
    assert f and f[0]["severity"] == "critical" and f[0]["technique"] == "T1114.003"


def test_internal_forward_not_flagged():
    assert detectors.inbox_rules([ev("New-InboxRule", params={"Name": "n", "ForwardTo": "b@contoso-lab.example"})], CFG) == []


def test_hidden_folder_rule_high():
    f = detectors.inbox_rules([ev("New-InboxRule", params={"Name": "a", "MoveToFolder": "RSS Feeds"})], CFG)
    assert f[0]["severity"] == "high"


def test_mailbox_forwarding():
    assert detectors.mailbox_forwarding([ev("Set-Mailbox", params={"ForwardingSmtpAddress": "smtp:a@evil-lab.example"})], CFG)


def test_oauth_unverified_many_scopes_critical():
    p = {"app": "X", "scopes": ["Mail.Read", "Mail.Send", "offline_access"], "publisher_verified": False}
    assert detectors.oauth_consent([ev("Consent to application", params=p)], CFG)[0]["severity"] == "critical"


def test_oauth_harmless_scope_ignored():
    assert detectors.oauth_consent([ev("Consent to application", params={"scopes": ["User.Read"]})], CFG) == []


def test_impossible_travel_and_slow_travel():
    a = ev("UserLoggedIn", "2026-12-04T05:00:00Z", country="IN")
    b = ev("UserLoggedIn", "2026-12-04T05:50:00Z", country="RO")
    c = ev("UserLoggedIn", "2026-12-04T20:00:00Z", country="SG")
    f = detectors.impossible_travel([a, b], CFG)
    assert any(x["title"] == "Impossible travel sign-in" for x in f)
    assert not any(x["title"] == "Impossible travel sign-in" for x in detectors.impossible_travel([a, c], CFG))


def test_brute_then_success():
    es = [ev("UserLoggedIn", result="Failed") for _ in range(5)] + [ev("UserLoggedIn")]
    assert detectors.brute_then_success(es, CFG)


def test_fraud_mail_needs_external_and_money_words():
    ok = ev("Send", params={"to": ["a@vendor-lab.example"], "subject": "new bank details"})
    no = ev("Send", params={"to": ["a@contoso-lab.example"], "subject": "new bank details"})
    assert detectors.fraud_mail([ok], CFG) and not detectors.fraud_mail([no], CFG)


def test_mass_access_threshold():
    assert detectors.mass_mail_access([ev("MailItemsAccessed", params={"count": 400})], CFG)
    assert not detectors.mass_mail_access([ev("MailItemsAccessed", params={"count": 5})], CFG)


def test_score_capped_and_split_by_window():
    f = detectors.run_all([ev("Set-Mailbox", "2026-12-01T01:00:00Z", params={"ForwardingSmtpAddress": "a@evil-lab.example"}),
                           ev("Set-Mailbox", "2026-12-09T01:00:00Z", params={"ForwardingSmtpAddress": "a@evil-lab.example"})], CFG)
    incs = correlate.build_incidents(f, CFG)
    assert len(incs) == 2 and all(i["score"] <= 100 for i in incs)


def test_bad_lines_counted(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text("{oops\n" + json.dumps({"time": "2026-12-03T01:00:00Z", "user": "A@x", "op": "Send"}) + "\n")
    events, bad = parser.load_events(str(p))
    assert len(events) == 1 and bad == 1


def test_sample_end_to_end(tmp_path):
    summary, incs = cli.analyze(SAMPLE, CFG)
    assert summary["bad_lines"] == 1 and len(incs) == 3
    assert incs[0]["user"].startswith("meera") and incs[0]["stages"] == ["initial_access", "persistence", "collection", "fraud"]
    assert cli.main([SAMPLE, "-o", str(tmp_path)]) == 1
    for n in ("report.json", "report.html", "report.md"):
        assert (tmp_path / n).exists()
