import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from datetime import datetime, timezone, timedelta
from exfilhunt import config, detectors, correlate, cli

CFG = config.load()
T = datetime(2026, 11, 21, 2, 0, tzinfo=timezone.utc)
SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def px(host, dest, b, method="PUT", t=T):
    return {"host": host, "dest": dest, "bytes_out": b, "method": method, "_ts": t}


def test_entropy():
    assert detectors.entropy("aaaa") == 0
    assert detectors.entropy("abcdefgh") == 3


def test_large_upload_positive_negative():
    assert detectors.large_upload([px("h", "x.example", 60_000_000)], CFG)
    assert not detectors.large_upload([px("h", "x.example", 1000)], CFG)


def test_cloud_upload_only_personal_domains():
    assert detectors.cloud_upload([px("h", "mega.example", 6_000_000)], CFG)
    assert not detectors.cloud_upload([px("h", "mail.corp.example", 6_000_000)], CFG)
    assert not detectors.cloud_upload([px("h", "mega.example", 6_000_000, method="GET")], CFG)


def test_dns_tunnel_and_normal():
    tun = [{"host": "h", "qname": f"{chr(97 + i % 26)}k3j9x0q8w7e6r5t4y3u2i1o0p9a8s7d{i}.zz.t.tunnel-lab.example", "_ts": T} for i in range(40)]
    norm = [{"host": "h", "qname": "www.corp.example", "_ts": T}] * 100
    assert detectors.dns_tunnel(tun, CFG)
    assert not detectors.dns_tunnel(norm, CFG)


def test_off_hours():
    assert detectors.off_hours([px("h", "mega.example", 3_000_000)], CFG)
    noon = T.replace(hour=12)
    assert not detectors.off_hours([px("h", "mega.example", 3_000_000, t=noon)], CFG)


def test_mass_download_and_staging():
    a = [{"host": "h", "action": "download", "_ts": T} for _ in range(250)]
    assert detectors.mass_download(a, CFG)
    assert not detectors.mass_download(a[:10], CFG)
    e = [{"host": "h", "image": "C:\\x\\7z.exe", "cmd": "7z.exe a -hpX out.7z in", "_ts": T}]
    assert detectors.staging(e, CFG)
    assert not detectors.staging([{"host": "h", "image": "notepad.exe", "cmd": "notepad", "_ts": T}], CFG)


def test_chain_bonus_and_confirmation():
    f = [detectors._f("EXF006", "h", T, "x"), detectors._f("EXF002", "h", T + timedelta(minutes=10), "y")]
    inc = correlate.correlate(f, CFG)
    assert inc[0]["confirmed_exfiltration"]
    assert inc[0]["score"] == 30 + 25 + 25


def test_window_split():
    f = [detectors._f("EXF002", "h", T, "x"), detectors._f("EXF002", "h", T + timedelta(hours=10), "y")]
    assert len(correlate.correlate(f, CFG)) == 2


def test_low_score_dropped():
    assert correlate.correlate([detectors._f("EXF004", "h", T, "x")], CFG) == []


def test_full_sample(tmp_path):
    inc, meta = cli.analyze(SAMPLES, CFG)
    assert meta["bad_lines"] == 1
    top = inc[0]
    assert top["host"] == "WS-FIN-03" and top["confirmed_exfiltration"] and top["severity"] == "CRITICAL"
    assert any(i["host"] == "WS-DEV-02" and "EXF003" in i["rules"] for i in inc)


def test_cli_exit_and_files(tmp_path):
    rc = cli.main([str(SAMPLES), "-o", str(tmp_path)])
    assert rc == 2
    assert (tmp_path / "report.json").exists() and (tmp_path / "report.html").exists()
