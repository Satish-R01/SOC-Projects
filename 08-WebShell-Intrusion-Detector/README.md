# 08 - Web Shell Intrusion Detector

A web shell is a small script an attacker uploads to a web server so they can run commands through the browser. This tool reads a saved web server access log and saved host events (file creation and process start), finds each step of the intrusion, joins the steps per host into one incident and tells you if a web shell is confirmed.

Everything runs on saved sample data. No real web shell, no real server and no live system are touched. Lab use only (permission ke bina use mat karo).

## What it does

- File upload endpoint used with a successful POST (T1190).
- Script file (`.php`, `.aspx`, `.jsp` ...) written to the web root by the web user, higher when it lands in an uploads folder; the deploy account is ignored (T1505.003).
- Web server process (apache2, w3wp.exe, php-fpm, tomcat) starting a shell or an unusual child; allowed helpers like `convert` are ignored (T1505.003).
- Commands from the web process: recon (`whoami`, `net user`), download or encoded payload (`wget`, `-enc`, T1105), persistence (`crontab`, `schtasks`, T1053).
- Requests with `cmd=` style parameters or many hits on one script inside an uploads folder.
- Probing for known web shell names (3+ 404s, T1595.002).
- Correlation: findings on one host become one incident (split on a quiet gap). Stages: probe > upload > implant > access > execute > recon > payload > persist. Score = severity points + 10 per stage + 20 when a file was dropped and commands ran from the web server. Attacker IPs come from the log findings.
- Output: terminal summary, JSON and HTML report. Exit code 1 for high or critical incidents.

## Architecture

- `webshell/parser.py`: access log (combined format + `host=`) and JSON line events, counts bad lines.
- `webshell/detectors.py`: six detection groups with MITRE mapping.
- `webshell/correlate.py`: grouping, stages, score, verdict.
- `webshell/report.py`: JSON and HTML. `webshell/cli.py`: command line.
- `config.yaml`: web server processes, shell images, allowed helpers, deploy users, web roots, keywords, window, points.
- `make_samples.py`: builds the fake sample data (documentation IP ranges only).

## How to run

```bash
git clone https://github.com/Satish-R01/SOC-Projects.git
cd SOC-Projects/08-WebShell-Intrusion-Detector
pip install -r requirements.txt
python -m webshell samples/access.log samples/events.jsonl -o output
```

## Output on the sample data

The sample has 291 requests and 15 host events: normal traffic, a legitimate image upload, a deploy, an allowed `convert` run, and three scenarios (Linux web shell, IIS aspx web shell, a scanner probing shell names).

```
291 requests, 15 events, 49 findings, 4 incidents
INC-001 score=100 critical Confirmed web shell: file dropped and commands ran from the web server - isolate host
    host: WEB-01   attacker: 203.0.113.45   stages: upload > implant > access > execute > recon > payload > persist   MITRE: T1053, T1082, T1105, T1190, T1505.003
INC-002 score=100 critical Confirmed web shell: file dropped and commands ran from the web server - isolate host
    host: IIS-01   attacker: 198.51.100.77   stages: upload > implant > access > execute > recon > payload   MITRE: T1082, T1105, T1190, T1505.003
INC-003 score= 15 low      Probe or normal upload only - no web shell evidence
    host: WEB-01   attacker: 10.20.0.15   stages: upload   MITRE: T1190
INC-004 score= 15 low      Probe or normal upload only - no web shell evidence
    host: WEB-01   attacker: 192.0.2.50   stages: probe   MITRE: T1595.002
```

## What I'd do as L1 after an alert

1. INC-001 and INC-002: escalate as critical, isolate WEB-01 and IIS-01, keep `img_cache.php` and `help.aspx` as evidence, block the attacker IPs, check the cron entry and the downloaded `/tmp/.x`.
2. Find the vulnerable upload plugin or page that let the file in and ask for it to be patched.
3. INC-003: normal image upload by an internal IP, close.
4. INC-004: scanner noise, block the IP if it keeps coming back.

## Limitations

- Needs process creation events with the parent image; without them only the log rules work.
- The access log has no request body, so commands sent by POST are only seen through the process events.
- Keyword lists are hand written; a renamed shell in a non-upload folder needs the process rules to be caught.

## Next steps

- Hash new script files against a known-good deploy manifest, add YARA style content checks on dropped files.

## Tests

```bash
python -m pytest -q
```
13 tests: each detection, false-positive cases (deploy user, images, allowed helper, non-web parent), probe threshold, low upload incident, confirmed web shell, end to end on the sample, reports, bad lines.

---
Satish R - https://www.linkedin.com/in/cybersatish
