# AD Attack Detector

Python tool that reads Windows Security events from a domain controller and member servers and finds common Active Directory attacks: AS-REP roasting, DCSync, pass-the-hash, password spray and sneaky privileged group changes. I made it because one event ID alone says little, and I wanted to see how alerts from different events join into one attack story.

## What it does
- Reads JSON lines or JSON array files, one file or a whole folder, from several machines
- Runs 5 detections on event IDs 4768, 4624, 4625, 4662, 4728, 4732 and 4756
- AS-REP roasting: accounts with no pre-auth, and a sweep alert when one IP asks for many users in a short time
- DCSync: replication rights used by an account that is not a domain controller
- Pass-the-hash: NTLM network logons from one source to many hosts, and NewCredentials logons with no session key
- Password spray: failed logons for many users from one IP, and a CRITICAL alert if one of those accounts then logs in
- Privileged group changes by people who should not do it, and any change outside business hours
- Joins alerts that share an IP or an account into incidents, then scores each incident and lists the attack stages
- Maps every alert to MITRE ATT&CK
- All thresholds, allowlists and weights are in `config.yaml`
- Writes JSON, Markdown and HTML reports
- Exit code is 1 when there are incidents, 0 when clean, 2 on a bad path

## Architecture
```
events (.jsonl) -> parser.py -> detectors.py -> correlate.py -> report.py
                                     ^
                                config.yaml
```
- `parser.py` turns each line into an Event and cleans IPs like `::ffff:10.1.1.5`
- `detectors.py` has one function per attack and returns Alert objects
- `correlate.py` joins alerts by shared IP or account (within a time window) and scores the incident
- `report.py` makes JSON, Markdown, HTML and the terminal text
- `cli.py` has the subcommands `analyze`, `timeline` and `rules`

## How to run
```
git clone https://github.com/Satish-R01/SOC-Projects.git
cd SOC-Projects/03-AD-Attack-Detector
pip install -r requirements.txt

python3 -m ad_detector analyze samples
python3 -m ad_detector analyze samples -o output
python3 -m ad_detector analyze samples --only DCSYNC SPRAY --json
python3 -m ad_detector analyze samples --min-level HIGH
python3 -m ad_detector timeline samples --incident INC-001
python3 -m ad_detector rules
```

Options:
- `-c` use another rules file
- `--only` run only some rules
- `--min-level` hide incidents below LOW, MEDIUM, HIGH or CRITICAL
- `-o` folder for report.json, report.md and report.html
- `--json` print JSON
- `--top` how many incidents to list

## Screenshots
Terminal output on the sample events:

![terminal](docs/images/terminal-analyze.png)

HTML report made from the same events:

![report](docs/images/report-html.png)

Alerts by rule:

![chart](docs/images/chart-alerts.png)

## Output on the sample events
```
Events read: 750   Alerts: 9   Incidents: 4

ID       SCORE  LEVEL     SOURCE IP        STAGES
INC-001  100    CRITICAL  10.20.30.77      Credential Access > Lateral Movement > Persistence
INC-002  100    CRITICAL  10.20.40.9       Initial Access > Credential Access > Persistence
INC-003  25     MEDIUM    10.20.30.12      Credential Access
INC-004  25     MEDIUM    -                Defense Evasion
```
The samples have 750 fake events from two files, `dc-security.jsonl` and `member-security.jsonl`. Most of it is normal: Kerberos logons with pre-auth, a few wrong passwords, a patch server that uses NTLM on purpose, domain controllers and the Azure AD Connect account replicating, and an admin adding a user in business hours. On top I made up three attacks. A workstation at 10.20.30.77 asks for AS-REP tickets for 5 users, uses one of them with NTLM on 4 servers, runs DCSync from it and adds a new account to Domain Admins. An IP at 10.20.40.9 sprays 10 users, logs in as one of them and adds that user to Administrators late at night. Two lone alerts (one old account without pre-auth and one NewCredentials logon) stay as small incidents. All IPs and names are fake.

## What I'd do as L1 after an alert
- Open the incident timeline and check the first alert, because the source IP is the start of the story
- Find the machine behind the IP and isolate it
- Disable or reset the accounts listed, starting with any that got a CRITICAL alert
- Check if the new group member is a real person and remove them if not
- Escalate to L2 with the report, since a DCSync means all password hashes can be considered stolen

MITRE ATT&CK: T1558.004, T1003.006, T1550.002, T1110.003, T1078, T1098.

To prevent it: turn on pre-auth for all accounts, limit replication rights to domain controllers, block NTLM where possible, use account lockout and MFA, and alert on every change to privileged groups.

## Limitations
- Works on saved JSON events, not on a live event log
- I did not add Kerberoasting here, it is in my other repo (27 Kerberoasting Detector)
- DCSync alert depends on audit policy for directory service access, otherwise 4662 is never logged
- The NTLM rule can alert on real admin tools, so the allowlist needs tuning for each company
- Correlation is only by IP and account, a change of IP breaks the link
- Sample data is small and made by me, real logs are much noisier

## Next steps
- Add a Golden Ticket check (TGS without a TGT) and Kerberos ticket age
- Read .evtx files directly
- Add a baseline of normal NTLM sources per server

## Tests
```
pip install pytest
python3 -m pytest tests
```

Satish R - https://www.linkedin.com/in/cybersatish
