import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from phishhunt import config, analyzer, cli

CFG = config.load()
SAMPLES = Path(__file__).resolve().parent.parent / "samples" / "emails"


def mail(**kw):
    e = {"id": "x", "from": "a@corp.example", "reply_to": "", "return_path": "", "to": "u@corp.example", "subject": "hi",
         "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"}, "urls": [], "links": [], "attachments": [], "text": ""}
    e.update(kw)
    return e


def rules(e):
    return {h["rule"] for h in analyzer.score_email(e, CFG)[1]}


def test_levenshtein():
    assert analyzer.lev("paypal", "paypa1") == 1


def test_lookalike_homoglyph():
    assert analyzer.lookalike("micr0soft-support.example", CFG)[0] == "microsoft"


def test_real_brand_domain_not_lookalike():
    assert analyzer.lookalike("microsoft.com", CFG) is None
    assert analyzer.lookalike("login.microsoft.com", CFG) is None


def test_auth_fail_and_reply_to():
    r = rules(mail(auth={"spf": "fail", "dkim": "fail", "dmarc": "fail"}, reply_to="z@evil.example"))
    assert {"spf_fail", "dkim_fail", "dmarc_fail", "reply_to_mismatch"} <= r


def test_display_name_spoof():
    assert "display_spoof" in rules(mail(**{"from": '"PayPal" <x@random.example>'}))


def test_link_text_mismatch_and_ip():
    e = mail(urls=["http://203.0.113.9/a"], links=[("http://203.0.113.9/a", "https://office.com/login")])
    assert {"ip_url", "link_text_mismatch"} <= rules(e)


def test_double_extension_attachment():
    assert "double_extension" in rules(mail(attachments=[{"name": "invoice.pdf.html", "sha256": "1"}]))


def test_clean_mail_scores_low():
    assert analyzer.score_email(mail(), CFG)[0] == 0


def test_clustering_groups_same_domain():
    a = mail(id="1", **{"from": "x@bad.example"}, score=60, hits=[{"rule": "r", "mitre": "T1566"}])
    b = mail(id="2", **{"from": "y@bad.example"}, score=70, hits=[{"rule": "r", "mitre": "T1566"}], to="v@corp.example", subject="other")
    c = mail(id="3", score=0, hits=[])
    camps = analyzer.cluster([a, b, c], CFG)
    assert len(camps) == 1 and camps[0]["kind"] == "campaign" and camps[0]["score"] > 70


def test_sample_finds_three_campaigns_and_no_benign():
    findings, meta, emails, camps = cli.analyze(SAMPLES, CFG)
    assert meta["emails"] == 14 and meta["campaigns"] == 3
    benign = [e for e in emails if e["from"].endswith(("news.vendor.example>", "hr@corp.example")) or "microsoft.com" in e["from"]]
    assert benign and all(e["score"] < 30 for e in benign)


def test_cli_exit_code(tmp_path):
    assert cli.main([str(SAMPLES), "-o", str(tmp_path)]) == 2
    assert (tmp_path / "report.html").exists() and (tmp_path / "findings.csv").exists()
