# 05 - Ransomware Behavior Detector

Ransomware is loud only for the last few minutes. Before files are encrypted, the attacker usually stops backup services, deletes shadow copies and turns off the antivirus. This tool reads saved host events (Sysmon-style JSON lines), finds each of those steps, joins them per host into incidents and tells the analyst whether encryption has started or is about to start.

Everything runs on saved sample data. No real malware is used or created.

## What it does

- Inhibit recovery: `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit recoveryenabled no`, `wbadmin delete` (MITRE T1490).
- Service stop: only for protected services like VSS, Veeam, SQL Server and Defender, so `net stop spooler` is ignored (T1489).
- Defender tampering and exclusions (T1562.001).
- Initial access: Office app starting a script host, encoded PowerShell (T1204.002, T1059.001).
- Lateral movement: admin share access and PsExec service (T1021.002).
- Impact: many files renamed to one new extension inside a time window, and the same ransom note dropped in many folders (T1486).
- Correlation: findings on one host close in time become one incident. The score uses the kill-chain stages seen plus severity. Verdicts: "Likely ransomware", "Pre-encryption", "Suspicious multi-stage".
- Output: terminal summary, JSON and HTML report. Exit code 1 for high or critical incidents.

## Architecture

- `ransomhunt/parser.py`: reads JSON lines, counts bad lines.
- `ransomhunt/detectors.py`: seven detections with MITRE mapping.
- `ransomhunt/correlate.py`: incidents, stage order, score, verdict.
- `ransomhunt/report.py`: JSON and HTML.
- `ransomhunt/cli.py`: command line.
- `config.yaml`: thresholds, protected services, weights.

## How to run

```bash
git clone https://github.com/Satish-R01/SOC-Projects.git
cd SOC-Projects/05-Ransomware-Behavior-Detector
pip install -r requirements.txt
python -m ransomhunt samples/events-ransomware.jsonl -o output
```

## Output on the sample logs

The sample has 214 events: normal noise on three hosts plus a staged attack (Word macro, Defender off, PsExec to the file server, backups killed, 60 files renamed to `.locked`) and a second host where only shadow copies were deleted.

```
214 events, 12 findings, 3 incidents
INC-001 SRV-FILE-01 score=100 critical Likely ransomware - encryption started
    stages: lateral_movement > inhibit_recovery > impact   MITRE: T1021.002, T1486, T1489, T1490
INC-002 WS-FIN-01  score= 65 high     Pre-encryption: recovery being destroyed - act now
    stages: inhibit_recovery   MITRE: T1489, T1490
INC-003 WS-HR-02   score= 55 high     Suspicious multi-stage activity
    stages: initial_access > defense_evasion   MITRE: T1204.002, T1562.001
```

## What I'd do as L1 after an alert

1. INC-001: isolate SRV-FILE-01 from the network, do not reboot (memory may hold the key).
2. Escalate to L2 and incident response as critical.
3. Trace back: the PsExec came from 10.20.1.22 (WS-HR-02) with a Word macro, so isolate that host and reset the `jsmith` account.
4. INC-002: shadow copies deleted at 02:10 by a service account, check with IT if planned, if not treat as pre-encryption and isolate.

## Limitations

- Rules are string based, so a renamed `vssadmin.exe` can be missed.
- Mass rename needs file events from Sysmon (or EDR) with a rename source.
- Thresholds are set for the small sample and need tuning on a real network.

## Next steps

- Add entropy of written files, canary file monitoring and a Sigma export.

## Tests

```bash
python -m pytest -q
```
10 tests: each detection, false-positive cases, incident splitting, end to end on the sample, reports.

---
Satish R - https://www.linkedin.com/in/cybersatish
