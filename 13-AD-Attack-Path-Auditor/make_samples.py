"""Build a fake lab.example AD snapshot with planted weaknesses."""
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent / "samples"


def u(name, **kw):
    d = {"name": name, "enabled": True, "pwd_last_set": "2026-10-01", "last_logon": "2026-12-09"}
    d.update(kw)
    return d


users = [
    u("Administrator", admincount=True, pwd_last_set="2023-04-02", pwd_never_expires=True),
    u("krbtgt", enabled=True, pwd_last_set="2022-01-15", last_logon=None),
    u("da.ravi", admincount=True),
    u("svc_sql", spn=["MSSQLSvc/sql01.lab.example:1433"], admincount=True, pwd_last_set="2024-02-10", pwd_never_expires=True),
    u("svc_backup", dont_req_preauth=True),
    u("helpdesk.anil"),
    u("intern.priya"),
    u("hr.meena"),
    u("old.vendor", last_logon="2026-03-01"),
    u("ex.employee", enabled=False, last_logon="2025-01-01"),
    u("svc_sync"),
]
groups = [
    {"name": "Domain Admins", "members": ["Administrator", "da.ravi", "IT-Tier0"]},
    {"name": "IT-Tier0", "members": ["svc_sql"]},
    {"name": "Enterprise Admins", "members": ["Administrator"]},
    {"name": "Administrators", "members": ["Domain Admins", "Enterprise Admins"]},
    {"name": "Helpdesk", "members": ["helpdesk.anil"]},
    {"name": "Interns", "members": ["intern.priya"]},
    {"name": "HR", "members": ["hr.meena"]},
]
computers = [
    {"name": "DC01", "is_dc": True, "laps": False, "unconstrained_delegation": True},
    {"name": "SQL01", "laps": True, "local_admins": ["IT-Tier0"]},
    {"name": "FILE01", "laps": True, "unconstrained_delegation": True, "local_admins": ["Helpdesk"]},
    {"name": "WS-HR-01", "laps": False, "local_admins": ["Helpdesk"]},
    {"name": "WS-IT-02", "laps": True, "local_admins": ["Interns"]},
]
acls = [
    {"principal": "svc_sync", "target": "lab.example", "right": "DS-Replication-Get-Changes"},
    {"principal": "svc_sync", "target": "lab.example", "right": "DS-Replication-Get-Changes-All"},
    {"principal": "Helpdesk", "target": "IT-Tier0", "right": "AddMember"},
    {"principal": "HR", "target": "intern.priya", "right": "ForceChangePassword"},
    {"principal": "Domain Admins", "target": "lab.example", "right": "GenericAll"},
]
gpos = [
    {"name": "Map-Drives-2019", "cpassword": "FAKE-LAB-VALUE-NOT-A-REAL-CPASSWORD", "cpassword_user": "LAB\\localsupport"},
    {"name": "Default Domain Policy"},
]
sessions = [
    {"computer": "WS-IT-02", "user": "da.ravi"},
    {"computer": "WS-HR-01", "user": "hr.meena"},
]

if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for n, v in (("users", users), ("groups", groups), ("computers", computers), ("acls", acls), ("gpos", gpos), ("sessions", sessions)):
        (OUT / f"{n}.json").write_text(json.dumps(v, indent=2), encoding="utf-8")
    print("samples written to", OUT)
