# 09 - Windows Persistence Hunter

After an attacker gets in, the first thing they do is make sure they can come back after a reboot. This tool reads saved Windows host events (registry, scheduled tasks, services, WMI, files), finds every persistence mechanism, joins them per host into one incident and scores how likely it is a real intrusion.

Everything runs on saved sample data. No live system, registry or real malware is touched. Lab use only (permission ke bina use mat karo).

## What it does

- Run / RunOnce keys that start a script, a LOLBin or a program from a user-writable folder (T1547.001).
- Scheduled tasks, higher when they run as SYSTEM from Public/Temp/ProgramData (T1053.005).
- New services whose binary sits outside Program Files or System32 (T1543.003).
- WMI permanent event subscriptions (T1546.003).
- Image File Execution Options "Debugger" (sticky-keys style hijack, T1546.012) and Winlogon Shell/Userinit changed from default (T1547.004).
- Scripts dropped in the Startup folder (T1547.001).
- Allowlist: trusted vendor paths and known values (OneDrive, SecurityHealth, GoogleUpdate) are ignored.
- Correlation: findings on one host inside a quiet-gap window become one incident. Score = severity points + 10 per stage + 20 when 3 or more mechanisms are used. Exit code 1 for high or critical incidents.
- Output: terminal summary, JSON and HTML report.

## Architecture

- `persist/parser.py`: JSON line events, counts bad lines.
- `persist/detectors.py`: six detector groups with MITRE mapping.
- `persist/correlate.py`: grouping, stages, score, verdict.
- `persist/report.py`: JSON and HTML. `persist/cli.py`: command line.
- `config.yaml`: writable paths, LOLBins, suspicious arguments, allowlist, window, points.
- `make_samples.py`: builds the fake sample data.

## How to run

```bash
git clone https://github.com/Satish-R01/SOC-Projects.git
cd SOC-Projects/09-Windows-Persistence-Hunter
pip install -r requirements.txt
python -m persist samples/events.jsonl -o output
```

## Output on the sample data

The sample has normal installer noise on 4 hosts and three scenarios: a full persistence chain on WS-03, an IFEO plus Winlogon hijack on SRV-01, and one user-installed portable tool on WS-01.

```
25 events, 8 findings, 3 incidents
INC-001 score=100 critical Multiple persistence mechanisms planted - assume compromise, isolate host and rebuild
    host: WS-03   mechanisms: run_key, scheduled_task, service, startup_folder, wmi_subscription   MITRE: T1053.005, T1543.003, T1546.003, T1547.001
INC-002 score=100 critical Multiple persistence mechanisms planted - assume compromise, isolate host and rebuild
    host: SRV-01   mechanisms: ifeo_debugger, winlogon   MITRE: T1546.012, T1547.004
INC-003 score= 25 medium   Single weak signal - check with the owner, probably a software installer
    host: WS-01   mechanisms: run_key   MITRE: T1547.001
```

## What I'd do as L1 after an alert

1. INC-001 (WS-03): escalate as critical, isolate the host, collect the VBS, BAT, service binary and WMI consumer as evidence, find the first entry (startup VBS) to see the initial access.
2. INC-002 (SRV-01): sethc.exe debugger gives a SYSTEM shell at the login screen. Escalate, check who used account svc_bk.
3. INC-003 (WS-01): ask the user about the tool, close if legitimate.

## Limitations

Sample events are simplified (real Sysmon IDs 12/13/19-21 need mapping first). No signature check of binaries. Allowlist is manual.

## Tests

13 tests: each detector, allowlist, severity levels, host split, bad lines, end to end on the sample, reports.

---
Satish R - https://www.linkedin.com/in/cybersatish
