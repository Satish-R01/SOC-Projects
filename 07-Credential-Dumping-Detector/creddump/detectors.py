"""Eight credential access detections on Sysmon style events.
Sysmon IDs used: 1 process create, 10 process access, 11 file create, 13 registry value set."""
import re

# MITRE ATT&CK: T1003.001 LSASS memory, T1003.002 SAM, T1003.003 NTDS, T1555 credential stores, T1112 registry


def _f(e, rule, sev, tech, tactic, msg, stage):
    return {"rule": rule, "severity": sev, "technique": tech, "tactic": tactic, "message": msg,
            "stage": stage, "time": e["time"], "_t": e["_t"], "host": e.get("host", "?"),
            "user": e.get("user", "?"), "image": e.get("image", "")}


def _cmd(e):
    return (e.get("command_line") or "").lower()


def lsass_access(events, cfg):
    for e in events:
        if e["event_id"] != 10 or not (e.get("target_image") or "").lower().endswith("\\lsass.exe"):
            continue
        img = (e.get("image") or "").lower()
        mask = (e.get("granted_access") or "").lower()
        if img in cfg["allowed_lsass_readers"] or mask not in cfg["suspicious_access_masks"]:
            continue
        trace = (e.get("call_trace") or "").lower()
        sev = "critical" if ("unknown" in trace or "dbgcore" in trace or "dbghelp" in trace) else "high"
        yield _f(e, "LSASS memory access", sev, "T1003.001", "Credential Access",
                 "%s opened lsass.exe with %s%s" % (e.get("image"), mask,
                                                    " (MiniDump / unknown module in call trace)" if sev == "critical" else ""), "access")


def comsvcs_minidump(events, cfg):
    for e in events:
        if e["event_id"] == 1 and "comsvcs" in _cmd(e) and "minidump" in _cmd(e):
            yield _f(e, "comsvcs MiniDump", "critical", "T1003.001", "Credential Access",
                     "rundll32 comsvcs.dll MiniDump used to dump a process: " + e["command_line"][:90], "dump")


def procdump_lsass(events, cfg):
    for e in events:
        c = _cmd(e)
        if e["event_id"] == 1 and "lsass" in c and re.search(r"procdump|sqldumper|-ma\b|nanodump|createdump", c) \
                and "comsvcs" not in c:
            yield _f(e, "Dump tool against lsass", "critical", "T1003.001", "Credential Access",
                     "Dump tool pointed at lsass: " + e["command_line"][:90], "dump")


def hive_save(events, cfg):
    for e in events:
        c = _cmd(e)
        if e["event_id"] == 1 and re.search(r"reg(\.exe)?\s+save\s+hklm\\(sam|security|system)", c):
            yield _f(e, "Registry hive save", "high", "T1003.002", "Credential Access",
                     "SAM/SECURITY/SYSTEM hive exported: " + e["command_line"][:80], "dump")


def ntds_theft(events, cfg):
    for e in events:
        c = _cmd(e)
        if e["event_id"] != 1:
            continue
        who = (e.get("user") or "").lower()
        ok = who in [b.lower() for b in cfg["backup_admins"]]
        if "ntdsutil" in c and ("ifm" in c or "snapshot" in c):
            sev = "high" if ok else "critical"
            f = _f(e, "NTDS.dit extraction", sev, "T1003.003", "Credential Access",
                   "ntdsutil IFM/snapshot%s: %s" % (" by backup account (verify change ticket)" if ok else "", e["command_line"][:80]), "dump")
            f["expected"] = ok
            yield f
        elif "vssadmin" in c and "create shadow" in c and not ok:
            yield _f(e, "Shadow copy for NTDS", "high", "T1003.003", "Credential Access",
                     "vssadmin create shadow by non-backup account: " + e["command_line"][:80], "dump")
        elif "ntds.dit" in c and re.search(r"copy|xcopy|robocopy", c):
            yield _f(e, "NTDS.dit extraction", "critical", "T1003.003", "Credential Access",
                     "ntds.dit copied: " + e["command_line"][:80], "dump")


def dump_file_drop(events, cfg):
    for e in events:
        if e["event_id"] != 11:
            continue
        p = (e.get("target_filename") or "").lower()
        if re.search(r"(lsass|sam|system|security|ntds)[^\\]*\.(dmp|hiv|save|dit)$", p) or \
                (p.endswith(".dmp") and re.search(r"\\(temp|users\\public|programdata)\\", p)):
            yield _f(e, "Credential dump file written", "high", "T1003.001", "Credential Access",
                     "Dump-like file created: " + e["target_filename"], "stage")


def wdigest_enable(events, cfg):
    for e in events:
        if e["event_id"] == 13 and "wdigest" in (e.get("target_object") or "").lower() \
                and "uselogoncredential" in (e.get("target_object") or "").lower() and str(e.get("details")) in ("1", "DWORD (0x00000001)"):
            yield _f(e, "WDigest cleartext enabled", "high", "T1112", "Defense Evasion",
                     "UseLogonCredential set to 1, passwords will be stored in cleartext in memory", "prep")


def credential_store_query(events, cfg):
    for e in events:
        c = _cmd(e)
        if e["event_id"] == 1 and (re.search(r"cmdkey\s+/list", c) or "vaultcmd" in c and "/list" in c
                                    or "laZagne".lower() in c or "logins.json" in c or "login data" in c):
            yield _f(e, "Credential store query", "medium", "T1555", "Credential Access",
                     "Stored credentials enumerated: " + e["command_line"][:80], "access")


RULES = [lsass_access, comsvcs_minidump, procdump_lsass, hive_save, ntds_theft, dump_file_drop,
         wdigest_enable, credential_store_query]


def run_all(events, cfg):
    out = []
    for r in RULES:
        out.extend(r(events, cfg))
    out.sort(key=lambda f: f["_t"])
    return out
