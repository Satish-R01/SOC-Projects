# 06 - Lateral Movement Detector

After the first foothold, an attacker hops from machine to machine (SMB, RDP, PsExec, WMI, scheduled tasks) until they reach something valuable like a domain controller. One hop looks like admin work; the chain of hops is the attack. This tool reads saved host events (JSON lines), finds each remote-execution step, joins them into a movement graph per incident, and says how far the attacker got and whether tier 0 was reached.

Everything runs on saved sample data. No real malware or real network is used.

## What it does

- Remote logons (type 3 and 10) from non-approved sources, extra weight for privileged accounts (T1021.001, T1021.002).
- Admin share use (`ADMIN$`, `C$`) from hosts that are not jump hosts (T1021.002).
- Remote service install, PsExec style (T1569.002).
- Remote scheduled task creation (T1053.005) and WMI process creation (T1047).
- Fan-out: one account from one source reaching many hosts in a short window (T1021).
- New edge: privileged account on a host it is not baselined for (T1078.002).
- Correlation: findings that share hosts become one incident, split on long quiet gaps. The longest time-ordered hop chain is the movement path. Score = severity points + 10 per hop + bonus for tier 0 hosts.
- Output: terminal summary, JSON and HTML report. Exit code 1 for high or critical incidents.

## Architecture

- `latmove/parser.py`: reads JSON lines, counts bad lines.
- `latmove/detectors.py`: seven detections with MITRE mapping.
- `latmove/correlate.py`: host grouping, path finding, score, verdict.
- `latmove/report.py`: JSON and HTML.
- `latmove/cli.py`: command line.
- `config.yaml`: jump hosts, tier 0 hosts, privileged users, baseline pairs, thresholds.

## How to run

```bash
git clone https://github.com/Satish-R01/SOC-Projects.git
cd SOC-Projects/06-Lateral-Movement-Detector
pip install -r requirements.txt
python -m latmove samples/events-lateral.jsonl -o output
```

## Output on the sample logs

The sample has 165 events: normal logons, an admin working from a jump host, a baselined backup account, and three scenarios (a full chain to the domain controller, a service account fanning out, one lone RDP).

```
165 events, 20 findings, 3 incidents
INC-001 score=100 critical Domain compromise path - reached tier 0
    path: WS-HR-02 > SRV-APP-01 > SRV-FILE-01 > DC-01   MITRE: T1021.001, T1021.002, T1047, T1053.005, T1078.002, T1569.002
INC-002 score= 69 high     Likely lateral movement
    path: WS-FIN-02 > SRV-BACKUP-01   MITRE: T1021, T1021.002, T1078.002
INC-003 score= 18 low      Suspicious remote activity
    path: WS-HR-01 > WS-HR-03   MITRE: T1021.001
```

## What I'd do as L1 after an alert

1. INC-001: escalate as critical, isolate WS-HR-02 (patient zero), SRV-APP-01, SRV-FILE-01 and start DC-01 compromise checks.
2. Reset `helpdesk_admin` and `administrator`, the accounts used on the path.
3. INC-002: ask the SQL team if `svc_sql` really runs from WS-FIN-02, if not it is a stolen service account.
4. INC-003: confirm with the user (bob) and close if it is a known RDP habit.

## Limitations

- Needs source host in logon events (4624 enriched with workstation name or IP).
- Baselines and jump host lists are hand written in config.
- Path finding is a small depth-first search, fine for incidents but not for huge graphs.

## Next steps

- Build a BloodHound-style graph export and add Kerberos ticket (4768/4769) hops.

## Tests

```bash
python -m pytest -q
```
12 tests: each detection, false-positive cases (jump host, baseline pair, normal service), path order, incident split, end to end, reports.

---
Satish R - https://www.linkedin.com/in/cybersatish
