# 13 - AD Attack Path Auditor

## What it does

Reads an offline Active Directory snapshot (users, groups, computers, ACLs, GPOs and logon sessions as JSON, like a SharpHound / ldapdomaindump export) and finds the misconfigurations attackers use, then builds an attack graph and finds the shortest path from every normal user to **Domain Admins** (a tiny BloodHound in pure Python). Each finding is scored and mapped to MITRE ATT&CK.

Project 03 detects AD attacks **after** they happen (event logs). This one finds the weaknesses **before** an attacker does.

## Checks

| Rule | Finding | MITRE |
|---|---|---|
| ADP001 | Kerberoastable privileged account (SPN on admin) | T1558.003 |
| ADP002 | AS-REP roastable account (pre-auth disabled) | T1558.004 |
| ADP003 | Unconstrained delegation on a non-DC | T1558 |
| ADP004 | DCSync rights given to a non-admin | T1003.006 |
| ADP005 | GPP cpassword left in SYSVOL | T1552.006 |
| ADP006 | Dangerous ACL (GenericAll, WriteDacl, AddMember...) on a tier 0 object | T1222.001 |
| ADP007 | Privileged password very old or never expires | T1078.002 |
| ADP008 | krbtgt password not rotated (golden ticket risk) | T1558.001 |
| ADP009 | Stale enabled account | T1078 |
| ADP010 | Computer without LAPS | T1078.003 |
| ADP011 | Attack path from a normal user to Domain Admins | TA0004 |

Nested group membership is resolved recursively, so a user inside a group inside Domain Admins counts as tier 0.

## Architecture

```
users/groups/computers/acls/gpos/sessions.json -> loader -> checks (ADP001-ADP010)
                                               -> graph (MemberOf, AdminTo, HasSession, ACL edges) -> BFS to Domain Admins (ADP011)
                                               -> report (JSON, HTML, domain risk score, exit code)
```

Edges: `MemberOf` (group), `AdminTo` (local admin on a computer), `HasSession` (a user is logged on, so credentials can be stolen from that computer) and ACL rights such as `AddMember` and `ForceChangePassword`. All thresholds and weights are in `config.yaml`.

## How to run

```
pip install -r requirements.txt
python make_samples.py                 # optional, rebuilds the fake lab.example domain
python -m adpath samples -o output
python -m pytest -q
```

Exit code is 2 when a HIGH or CRITICAL finding exists, so it can run in a scheduled job.

## Output on the sample

```
users=11 computers=5 findings=14 paths_to_da=3 domain_score=100/100
  [CRITICAL] ADP011 helpdesk.anil    helpdesk.anil -[MemberOf]-> helpdesk -[AddMember]-> it-tier0 -[MemberOf]-> domain admins
  [CRITICAL] ADP011 intern.priya     intern.priya -[MemberOf]-> interns -[AdminTo]-> ws-it-02 -[HasSession]-> da.ravi -[MemberOf]-> domain admins
  [CRITICAL] ADP011 hr.meena         hr.meena -[MemberOf]-> hr -[ForceChangePassword]-> intern.priya -[MemberOf]-> interns -[AdminTo]-> ws-it-02 -[HasSession]-> da.ravi -[MemberOf]-> domain admins
  [CRITICAL] ADP005 Map-Drives-2019  Groups.xml in SYSVOL has cpassword for LAB\localsupport, AES key is public
  [HIGH    ] ADP004 svc_sync         DS-Replication-Get-Changes on lab.example, can dump every hash
  [HIGH    ] ADP001 svc_sql          SPN MSSQLSvc/sql01.lab.example:1433 on a privileged account, TGS can be cracked offline
  [HIGH    ] ADP003 FILE01           any user who logs in leaves a TGT in memory, can be abused with printer bug
  [MEDIUM  ] ADP002 svc_backup       Kerberos pre-auth disabled, AS-REP hash can be requested without a password
  [MEDIUM  ] ADP008 krbtgt           krbtgt password is 1791 days old, golden tickets stay valid
  [MEDIUM  ] ADP006 Helpdesk         AddMember on tier 0 object IT-Tier0
  [LOW     ] ADP007 Administrator    privileged, password age 1349 days, never_expires=True
  [LOW     ] ADP007 svc_sql          privileged, password age 1035 days, never_expires=True
  [LOW     ] ADP009 old.vendor       enabled but no logon for 285 days
  [LOW     ] ADP010 WS-HR-01         no LAPS, local admin password likely shared across hosts
```

The interesting one is `hr.meena`: HR can reset the intern's password, the intern's group is local admin on WS-IT-02, and a Domain Admin (da.ravi) is logged on there. Five hops, no exploit, just bad permissions.

## What I'd do as L1 / AD admin

1. Log Domain Admins out of workstations, use tier 0 admin hosts only (breaks most paths).
2. Remove AddMember from Helpdesk on IT-Tier0 and ForceChangePassword from HR.
3. Delete the old GPP Groups.xml and change the localsupport password everywhere.
4. Remove DCSync rights from svc_sync unless it is a real sync account, then monitor event 4662.
5. Give svc_sql a gMSA or a 25+ char password, enable pre-auth on svc_backup, rotate krbtgt twice, roll out LAPS.

## Limitations

- Sample domain is fake (`lab.example`), no real data and no real cpassword.
- Only reads exported JSON, it does not query LDAP itself.
- Shortest path only (one path per user), real BloodHound shows all of them.

## Next steps

Add ADCS template checks (ESC1-ESC8), RBCD and shadow credentials edges, and a graph picture in the HTML report.

## Tests

`python -m pytest -q` runs 12 tests: each check (positive and negative), nested tier 0 groups, DCSync dedupe, BFS shortest path, path through a logged-on session, no path for an isolated user, broken JSON handling, the full sample and the CLI exit code.

Satish R - https://www.linkedin.com/in/cybersatish
