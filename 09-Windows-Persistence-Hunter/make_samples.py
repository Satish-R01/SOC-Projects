"""Builds fake sample events (lab data only). Run: python make_samples.py"""
import json
import random

random.seed(9)
R = r"HKU\S-1-5-21-1111111111-222222222-333333333-1001\Software\Microsoft\Windows\CurrentVersion\Run"
ev = []


def add(ts, host, typ, user="corp\\user", **kw):
    ev.append(dict(ts=ts, host=host, type=typ, user=user, **kw))


# normal noise: installers and updaters
for h in ["WS-01", "WS-02", "WS-03", "SRV-01"]:
    add("2026-12-01T09:10:00Z", h, "registry_set", key=R, name="OneDrive",
        data='"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe" /background')
    add("2026-12-01T09:12:00Z", h, "registry_set", key=R, name="SecurityHealth", data="C:\\Windows\\System32\\SecurityHealthSystray.exe")
    add("2026-12-01T10:00:00Z", h, "schtask_create", task="\\GoogleUpdateTaskMachine", run_as="SYSTEM",
        command='"C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe" /ua')
    add("2026-12-01T10:05:00Z", h, "service_install", name="Spooler", path="C:\\Windows\\System32\\spoolsv.exe")
add("2026-12-01T11:00:00Z", "WS-02", "registry_set", key="HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", name="Shell", data="explorer.exe")

# scenario 1: WS-03 full chain
h, u = "WS-03", "corp\\ravi"
add("2026-12-03T14:02:11Z", h, "file_create", u, path="C:\\Users\\ravi\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\update.vbs")
add("2026-12-03T14:03:40Z", h, "registry_set", u, key=R, name="WinUpdateSvc",
    data="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AA==")
add("2026-12-03T14:05:02Z", h, "schtask_create", "NT AUTHORITY\\SYSTEM", task="\\MicrosoftEdgeUpdateCore", run_as="SYSTEM",
    command="cmd.exe /c C:\\Users\\Public\\edge_upd.bat")
add("2026-12-03T14:09:30Z", h, "service_install", "NT AUTHORITY\\SYSTEM", name="WinDefendHelper",
    path="C:\\ProgramData\\wdh\\svc.exe")
add("2026-12-03T14:12:00Z", h, "wmi_subscription", u, consumer="CommandLineEventConsumer:Updater",
    command="powershell.exe -nop -enc SQBFAFgA")

# scenario 2: SRV-01 IFEO sticky-keys style hijack + winlogon
add("2026-12-04T02:30:00Z", "SRV-01", "registry_set", "corp\\svc_bk",
    key="HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe", name="Debugger",
    data="C:\\Windows\\System32\\cmd.exe")
add("2026-12-04T02:31:10Z", "SRV-01", "registry_set", "corp\\svc_bk",
    key="HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", name="Shell",
    data="explorer.exe, C:\\Users\\Public\\sh.exe")

# scenario 3: WS-01 one weak signal (user installs a portable tool)
add("2026-12-05T08:20:00Z", "WS-01", "registry_set", "corp\\anita", key=R, name="PortableNotes",
    data="C:\\Users\\anita\\AppData\\Local\\Notes\\notes.exe")

ev.sort(key=lambda e: e["ts"])
with open("samples/events.jsonl", "w") as f:
    for e in ev:
        f.write(json.dumps(e) + "\n")
    f.write("this line is not json\n")
print(len(ev), "events")
