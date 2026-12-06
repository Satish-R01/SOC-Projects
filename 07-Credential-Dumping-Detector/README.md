# 07 - Credential Dumping Detector

Once an attacker has admin on a machine, the next move is usually to steal passwords: dump LSASS memory, save the SAM hive or copy `ntds.dit` from a domain controller. This tool reads saved Sysmon style events (JSON lines), finds each credential theft step, joins the steps per host into an incident, and says whether passwords were really stolen.

Everything runs on saved sample data. No real malware, no real dumps and no live system are touched.

## What it does

- LSASS access (Sysmon 10) with memory-read masks from a reader that is not allow-listed; critical when the call trace shows dbgcore or an unknown module (T1003.001).
- `rundll32 comsvcs.dll MiniDump` and procdump/nanodump style tools pointed at lsass (T1003.001).
- `reg save` of SAM, SECURITY, SYSTEM hives (T1003.002).
- `ntdsutil ifm`, `vssadmin create shadow`, copy of `ntds.dit` (T1003.003); an approved backup account is downgraded to "verify the change ticket".
- Dump files written to Temp / Public (`.dmp`, `.save`, `.dit`).
- WDigest `UseLogonCredential=1` preparation (T1112).
- Credential store queries such as `cmdkey /list` and `vaultcmd` (T1555).
- Correlation: findings on one host become one incident (split on a quiet gap), stages go prep > access > dump > stage, score = severity points + kill-chain progress + domain controller bonus.
- Output: terminal summary, JSON and HTML report. Exit code 1 for high or critical incidents.

## Architecture

- `creddump/parser.py`: reads JSON lines, counts bad lines.
- `creddump/detectors.py`: eight detections with MITRE mapping.
- `creddump/correlate.py`: grouping, stages, score, verdict.
- `creddump/report.py`: JSON and HTML.
- `creddump/cli.py`: command line.
- `config.yaml`: allowed LSASS readers, access masks, backup accounts, domain controllers, window, points.

## How to run

```bash
git clone https://github.com/Satish-R01/SOC-Projects.git
cd SOC-Projects/07-Credential-Dumping-Detector
pip install -r requirements.txt
python -m creddump samples/events-creddump.jsonl -o output
```

## Output on the sample logs

The sample has 134 events: noisy normal activity (including EDR and svchost reading lsass), an approved backup run, and four scenarios (comsvcs MiniDump chain, procdump + SAM save, NTDS theft on the DC, one lone `cmdkey /list`).

```
134 events, 13 findings, 5 incidents
INC-001 score=100 critical Domain credential database stolen - assume all passwords exposed
    host: DC-01   stages: dump   MITRE: T1003.002, T1003.003
INC-002 score=100 critical Credentials dumped from memory - reset every account seen on this host
    host: SRV-APP-01   stages: access > dump > stage   MITRE: T1003.001, T1003.002
INC-003 score=100 critical Credentials dumped from memory - reset every account seen on this host
    host: WS-HR-01   stages: prep > access > dump > stage   MITRE: T1003.001, T1112
INC-004 score= 20 low      Approved backup account ran ntdsutil - confirm the change ticket
    host: DC-01   stages: dump   MITRE: T1003.003
INC-005 score= 15 low      Suspicious credential access
    host: WS-FIN-02   stages: access   MITRE: T1555
```

## What I'd do as L1 after an alert

1. INC-001: escalate as critical, treat the whole domain as exposed, plan a krbtgt double reset and find who is `svc_web`.
2. INC-002 and INC-003: isolate the hosts, reset `svc_app`, `hr_admin` and every user who logged on there, collect the dump file as evidence.
3. INC-004: check the backup change ticket, close if it matches.
4. INC-005: ask user3 why they list stored credentials; low priority.

## Limitations

- Needs Sysmon event 10 and command line logging; without them half of the rules go blind.
- Allow-lists are hand written; a new security product will trigger LSASS rules until added.
- Hostname based grouping only, no link between hosts (see 06-Lateral-Movement-Detector).

## Next steps

- Join incidents with lateral movement paths, add DPAPI and browser credential file rules.

## Tests

```bash
python -m pytest -q
```
11 tests: each detection, false-positive cases (allowed reader, low mask, backup account), incident split, DC bonus, end to end, bad lines, reports.

---
Satish R - https://www.linkedin.com/in/cybersatish
