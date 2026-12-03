# CloudTrail Threat Hunter

Python tool that reads saved AWS CloudTrail logs and hunts for attacker behaviour: console brute force, logins without MFA, cloud recon, IAM privilege escalation, turning off CloudTrail and GuardDuty, public S3 buckets, bulk S3 downloads and work in regions the company never uses. I made it because more and more SOC alerts come from the cloud, and one CloudTrail event alone (like `CreateAccessKey`) is normal admin work, so I wanted to see how events from one attacker join into one story.

## What it does
- Reads CloudTrail files the way AWS writes them (`{"Records": [...]}`, also `.json.gz`), JSON arrays and JSON lines, one file or a whole folder
- Runs 9 detections:
  - `ROOT_USAGE` root account used for API calls
  - `CONSOLE_NO_MFA` console login without MFA (HIGH from an untrusted IP or for root)
  - `CONSOLE_BRUTE` many failed console logins from one IP, CRITICAL if a success follows
  - `RECON_BURST` many List/Describe/Get calls from one principal and IP in a short time, with the share of AccessDenied answers
  - `IAM_PRIVESC` admin policy attached, keys or console password made for another user, trust policy changed
  - `LOGGING_TAMPER` StopLogging, DeleteTrail, DeleteDetector, DeleteFlowLogs and more
  - `S3_PUBLIC` bucket policy with `Principal: *`, public ACL, public access block removed
  - `S3_EXFIL` many GetObject calls on one bucket in a short time
  - `UNUSUAL_REGION` calls in a region that is not in the allowed list
- Joins alerts that share a principal or an outside IP (close in time) into incidents, so a new user made by the attacker is still linked by IP
- Scores each incident 0 to 100 from alert severity plus a bonus for every extra attack stage
- Maps every alert to MITRE ATT&CK (cloud matrix)
- Thresholds, trusted IP ranges, allowed regions and admin allowlist are in `config.yaml`
- Writes JSON, Markdown and HTML reports
- Exit code is 1 when there are incidents, 0 when clean, 2 on a bad path or rule name

## Architecture
```
CloudTrail (.json/.jsonl/.gz) -> parser.py -> detectors.py -> correlate.py -> report.py
                                                   ^
                                              config.yaml
```
- `parser.py` turns each record into an Event and gives one stable principal name (IAM user, assumed role session, root)
- `detectors.py` has one function per detection and returns Alert objects
- `correlate.py` joins alerts by principal or outside IP inside a time window and scores the incident
- `report.py` makes JSON, Markdown, HTML and the terminal text
- `cli.py` has the subcommands `analyze`, `timeline` and `rules`

## How to run
```
git clone https://github.com/Satish-R01/SOC-Projects.git
cd SOC-Projects/04-CloudTrail-Threat-Hunter
pip install -r requirements.txt

python3 -m cloudhunt analyze samples
python3 -m cloudhunt analyze samples -o output
python3 -m cloudhunt analyze samples --only IAM_PRIVESC LOGGING_TAMPER --json
python3 -m cloudhunt analyze samples --min-level HIGH
python3 -m cloudhunt timeline samples --incident INC-001
python3 -m cloudhunt rules
```

Options:
- `-c` use another rules file
- `--only` run only some rules
- `--min-level` hide incidents below LOW, MEDIUM, HIGH or CRITICAL
- `-o` folder for report.json, report.md and report.html
- `--json` print JSON
- `--top` how many incidents to list

## Output on the sample logs
```
Events read: 711   Alerts: 12   Incidents: 3

ID       SCORE  LEVEL     PRINCIPAL              STAGES
INC-001  100    CRITICAL  backup-svc, dev-rahul  Initial Access > Credential Access > Discovery > Persistence > Defense Evasion
INC-002  100    CRITICAL  ci-deployer            Collection > Exfiltration
INC-003  45     MEDIUM    root:111122223333      Initial Access
```
Timeline of the first incident:
```
INC-001  score 100  CRITICAL  (T1078.004, T1098.001, T1110.001, T1535, T1562.008, T1580)
  2026-11-28T08:16:00  HIGH     CONSOLE_NO_MFA  T1078.004  console login without MFA from untrusted IP
  2026-11-28T08:16:00  CRITICAL CONSOLE_BRUTE   T1110.001  7 failed console logins then a success from 198.51.100.23
  2026-11-28T08:16:15  HIGH     RECON_BURST     T1580      25 discovery calls on 9 services in 15 min, 40% denied
  2026-11-28T08:30:00  HIGH     IAM_PRIVESC     T1098.001  dev-rahul gave credentials for another user to backup-svc
  2026-11-28T08:31:00  CRITICAL IAM_PRIVESC     T1098.001  dev-rahul gave admin rights to backup-svc
  2026-11-28T08:33:00  CRITICAL LOGGING_TAMPER  T1562.008  StopLogging called by backup-svc
  2026-11-28T08:34:00  CRITICAL LOGGING_TAMPER  T1562.008  DeleteDetector called by backup-svc
  2026-11-28T08:39:00  HIGH     UNUSUAL_REGION  T1535      ImportKeyPair in unused region eu-north-1
```
The samples have 711 fake events in two files. `cloudtrail-normal.json` is a normal day: developers log in with MFA from the office range, read EC2, S3, IAM and Lambda, a CI role uploads build files, the admin rotates his own access key and someone types a wrong password twice. `cloudtrail-suspicious.jsonl` has two made up attacks. In the first one an outside IP guesses the console password of `dev-rahul`, logs in without MFA, probes many services, makes an access key for `backup-svc`, gives it AdministratorAccess, turns off CloudTrail and GuardDuty with it and starts GPU instances in `eu-north-1`. In the second one a leaked key of `ci-deployer` removes the public access block of `fin-reports-prod`, makes it public and downloads 45 files. The root login from the office stays as a small incident. Account ID 111122223333 and all IPs are documentation examples, nothing is real.

## What I'd do as L1 after an alert
- Check the timeline and find the first event, the IP there is where the attacker came from
- Disable the access keys and console password of every principal in the incident, and any new key made during it
- Turn CloudTrail and GuardDuty back on and look for gaps in the logs
- Put the public access block back on the bucket and check what was downloaded
- Stop and snapshot instances started in unused regions, then escalate to L2 with the report

MITRE ATT&CK: T1078.004, T1110.001, T1580, T1098.001, T1562.008, T1537, T1530, T1535.

To prevent it: force MFA for every console user, use SSO instead of long lived keys, block unused regions with an SCP, protect CloudTrail with an SCP so nobody can stop it, and keep S3 Block Public Access on at account level.

## Limitations
- Works on saved logs, not on a live CloudTrail or EventBridge stream
- Only management events and S3 data events, no VPC Flow Logs or GuardDuty findings
- Recon rule can fire on real admin scripts, the trusted range and thresholds need tuning
- Correlation is by principal and IP only, an attacker who changes IP and user at the same time breaks the link
- Sample data is small and made by me, real accounts have far more noise

## Next steps
- Read logs straight from an S3 bucket with boto3 (read only)
- Add a baseline of normal IPs and user agents per principal
- Export alerts as Sigma rules

## Tests
```
pip install pytest
python3 -m pytest tests
```

Satish R - https://www.linkedin.com/in/cybersatish
