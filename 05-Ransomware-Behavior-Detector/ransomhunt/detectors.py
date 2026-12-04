"""Detections. Each returns finding dicts with rule, stage, technique, severity, host, time, evidence."""
import re
from collections import defaultdict
from datetime import timedelta
import os

MITRE = {
    "T1490": "Inhibit System Recovery",
    "T1489": "Service Stop",
    "T1486": "Data Encrypted for Impact",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1204.002": "User Execution: Malicious File",
    "T1059.001": "PowerShell",
}


def _f(e, rule, stage, tech, sev, evidence, **extra):
    d = {"rule": rule, "stage": stage, "technique": tech, "technique_name": MITRE[tech],
         "severity": sev, "host": e["host"], "time": e["_t"].isoformat(), "_t": e["_t"],
         "user": e.get("user", ""), "evidence": evidence}
    d.update(extra)
    return d


SHADOW = re.compile(r"(vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|"
                    r"bcdedit.*recoveryenabled\s+no|wbadmin\s+delete\s+(catalog|backup)|"
                    r"resize\s+shadowstorage)", re.I)
DEFENDER = re.compile(r"(Set-MpPreference.*-Disable\w+\s+\$?(true|1)|sc\s+(stop|config)\s+windefend|"
                      r"Add-MpPreference.*-ExclusionPath)", re.I)
SVC_STOP = re.compile(r"(net1?\s+stop\s+\"?(\w+)\"?|sc(\.exe)?\s+(stop|config)\s+(\w+))", re.I)
OFFICE = {"winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe"}
SCRIPT = {"powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe"}


def detect_inhibit_recovery(events, cfg):
    out = []
    for e in events:
        if e.get("event") == "process_create" and SHADOW.search(e.get("cmd", "")):
            out.append(_f(e, "Shadow copy / backup deletion", "inhibit_recovery", "T1490", "critical", e["cmd"]))
    return out


def detect_service_stop(events, cfg):
    prot = {s.lower() for s in cfg["protected_services"]}
    out = []
    for e in events:
        if e.get("event") != "process_create":
            continue
        m = SVC_STOP.search(e.get("cmd", ""))
        if not m:
            continue
        name = (m.group(2) or m.group(5) or "").lower()
        if name in prot:
            sev = "high" if name in ("vss", "swprv", "veeambackupsvc") else "medium"
            out.append(_f(e, "Protected service stopped", "inhibit_recovery", "T1489", sev, e["cmd"], service=name))
    return out


def detect_defender_tamper(events, cfg):
    return [_f(e, "Defender disabled or excluded", "defense_evasion", "T1562.001", "high", e["cmd"])
            for e in events if e.get("event") == "process_create" and DEFENDER.search(e.get("cmd", ""))]


def detect_office_script(events, cfg):
    out = []
    for e in events:
        if e.get("event") == "process_create" and e.get("parent", "").lower() in OFFICE \
                and e.get("image", "").lower() in SCRIPT:
            out.append(_f(e, "Office app spawned a script host", "initial_access", "T1204.002", "high",
                          "%s -> %s %s" % (e["parent"], e["image"], e.get("cmd", "")[:120])))
        elif e.get("event") == "process_create" and e.get("image", "").lower() == "powershell.exe" \
                and re.search(r"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}", e.get("cmd", ""), re.I):
            out.append(_f(e, "Encoded PowerShell", "execution", "T1059.001", "medium", e["cmd"][:140]))
    return out


def detect_lateral(events, cfg):
    out = []
    for e in events:
        if e.get("event") == "process_create" and (
                e.get("image", "").lower().startswith("psexe") or e.get("parent", "").lower() == "services.exe"
                and e.get("image", "").lower().startswith("psexe")):
            out.append(_f(e, "PsExec service started remotely", "lateral_movement", "T1021.002", "high",
                          "%s from %s" % (e["image"], e.get("src_ip", "?"))))
        elif e.get("event") == "share_access" and e.get("share", "").upper() in ("ADMIN$", "C$"):
            out.append(_f(e, "Admin share access", "lateral_movement", "T1021.002", "medium",
                          "%s accessed %s from %s" % (e.get("user", "?"), e["share"], e.get("src_ip", "?"))))
    return out


def detect_mass_rename(events, cfg):
    c = cfg["mass_rename"]
    win = timedelta(seconds=c["window_seconds"])
    bad_ext = {x.lower() for x in cfg["suspicious_extensions"]}
    by = defaultdict(list)
    for e in events:
        if e.get("event") == "file_rename":
            ext = os.path.splitext(e.get("new_path", ""))[1].lower()
            if ext:
                by[(e["host"], ext)].append(e)
    out = []
    for (host, ext), evs in by.items():
        i = 0
        for j in range(len(evs)):
            while evs[j]["_t"] - evs[i]["_t"] > win:
                i += 1
            if j - i + 1 >= c["min_files"]:
                n = len(evs)
                known = ext in bad_ext
                out.append(_f(evs[i], "Mass file rename to one extension", "impact", "T1486",
                              "critical", "%d files renamed to %s%s (e.g. %s)" % (
                                  n, ext, " (known ransomware extension)" if known else "", evs[i]["new_path"]),
                              count=n, extension=ext, process=evs[i].get("image", "")))
                break
    return out


def detect_ransom_note(events, cfg):
    names = {n.lower() for n in cfg["ransom_note"]["names"]}
    by = defaultdict(list)
    for e in events:
        if e.get("event") == "file_create":
            base = os.path.basename(e.get("path", "").replace("\\", "/")).lower()
            if base in names:
                by[(e["host"], base)].append(e)
    out = []
    for (host, base), evs in by.items():
        dirs = {os.path.dirname(e["path"].replace("\\", "/")) for e in evs}
        if len(dirs) >= cfg["ransom_note"]["min_dirs"]:
            out.append(_f(evs[0], "Ransom note dropped in many folders", "impact", "T1486", "critical",
                          "%s created in %d folders" % (base, len(dirs)), count=len(dirs)))
    return out


ALL = [detect_inhibit_recovery, detect_service_stop, detect_defender_tamper, detect_office_script,
       detect_lateral, detect_mass_rename, detect_ransom_note]


def run_all(events, cfg):
    findings = []
    for d in ALL:
        findings.extend(d(events, cfg))
    findings.sort(key=lambda f: f["_t"])
    return findings
