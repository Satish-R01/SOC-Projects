# 10 - M365 BEC Account Takeover Hunter

## What it does

Reads a saved Microsoft 365 audit log (JSON lines) and hunts for business email compromise: password guessing then login, impossible travel, malicious inbox rules, external mailbox forwarding, risky OAuth app consent, new MFA methods, mass mailbox reads and payment-change mails sent to outsiders. Findings are joined per user into scored incidents that follow the kill chain (initial access > persistence > collection > fraud) and mapped to MITRE ATT&CK.

## Why

BEC is the most costly cyber crime for most companies and a very common SOC alert. One alert alone ("new inbox rule") is weak, but the chain is not. This tool shows how to join them.

## Architecture

```
audit.jsonl -> parser -> detectors (8 rules, BEC001-BEC008) -> correlate (per user, 48 h window, stage bonus) -> report (JSON, HTML, MD)
```

All thresholds, safe domains, risky scopes and keywords are in `config.yaml`.

## How to run

```
pip install -r requirements.txt
python make_samples.py              # optional, rebuilds the fake data
python -m bec samples/audit.jsonl -o output
python -m pytest -q
```

Exit code is 1 when a high or critical incident is found.

## Output on the sample

The sample has normal staff noise, a full BEC chain on meera, impossible travel plus forwarding on ravi, and one weak archive rule on asha. One bad line is counted and skipped.

```
37 events, 10 findings, 3 incidents
INC-001 score=100 critical Confirmed BEC chain - block sign-in, revoke sessions, call finance to stop payments
    user: meera@contoso-lab.example   stages: initial_access > persistence > collection > fraud   MITRE: T1098.005, T1110, T1114.002, T1114.003, T1528, T1534
INC-002 score=100 critical Account takeover with persistence - reset password, remove rules/apps/MFA, revoke tokens
    user: ravi@contoso-lab.example   stages: initial_access > persistence   MITRE: T1078.004, T1114.003
INC-003 score= 45 medium   Suspicious mailbox activity - investigate sign-ins and rules
    user: asha@contoso-lab.example   stages: persistence   MITRE: T1114.003
```

## What I'd do as L1 after an alert

1. INC-001 (meera): critical. Block sign-in, revoke sessions, remove the rule, OAuth app and new MFA device, call finance to stop the payment to the vendor.
2. INC-002 (ravi): reset password, remove the forwarding address, check what was read from the RO sign-in.
3. INC-003 (asha): ask the user about the Archive rule, probably an AP mailbox filter.

## Limitations

Simplified event format (real Unified Audit Log fields need mapping first). Country comes from the log, no geo-IP lookup. Domains, IPs and scores are lab sample values.

## Tests

13 tests: every detector, internal forward ignored, slow travel ignored, threshold checks, window split, score cap, bad lines, end to end and reports.

---
Satish R - https://www.linkedin.com/in/cybersatish
