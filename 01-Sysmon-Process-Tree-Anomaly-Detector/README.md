# Sysmon Process Tree Anomaly Detector

Python tool that reads Sysmon logs, builds the process tree and finds chains that look wrong, like Word starting cmd, or a fake svchost.exe running from a user folder. I made it because one process alone often looks fine. The parent, the command line and the network connection together tell the real story.

## What it does
- Reads Sysmon events as JSON lines (event 1 process create, event 3 network, event 11 file create)
- Builds a process tree for every host using ProcessGuid and ParentProcessGuid
- Runs 7 detections: bad parent and child pairs, command line patterns, system names in user folders, wrong parent for lsass/services, network from office or script chains, deep or wide chains, dropped file that gets executed
- Gives each chain a score from 0 to 100, so I can look at the worst one first
- Maps findings to MITRE ATT&CK
- All rules and thresholds are in `config.yaml`, no code change needed
- Writes JSON, Markdown and HTML reports
- Exit code is 1 when a suspicious chain is found

## Architecture
```
sysmon_events.jsonl -> parser.py -> tree.py -> detections.py -> scoring.py -> report.py
                                                   ^
                                              config.yaml
```
- `parser.py` reads lines into Event objects and counts bad lines
- `tree.py` links parents and children and draws the tree
- `detections.py` has one function per detection
- `scoring.py` adds up severity weights per chain
- `report.py` makes JSON, Markdown and HTML
- `cli.py` has the subcommands `analyze`, `tree` and `rules`

## How to run
```
git clone https://github.com/Satish-R01/SOC-Projects.git
cd SOC-Projects/01-Sysmon-Process-Tree-Anomaly-Detector
pip install -r requirements.txt

python3 -m sysmon_tree analyze samples/sysmon_events.jsonl
python3 -m sysmon_tree analyze samples/sysmon_events.jsonl -o output
python3 -m sysmon_tree analyze samples/sysmon_events.jsonl --host WS-02 --json
python3 -m sysmon_tree tree samples/sysmon_events.jsonl --root wmiprvse.exe
python3 -m sysmon_tree rules
```

Options:
- `-c` use another rules file
- `--host` only one computer
- `--min-severity` LOW, MEDIUM or HIGH
- `-o` folder for report.json, report.md and report.html
- `--json` print JSON
- `--top` how many chains to list

## Screenshots
Terminal output on the sample file:

![terminal](docs/images/terminal-analyze.png)

HTML report made from the same file:

![report](docs/images/report-html.png)

## Output on the sample log
```
Events read: 355   Bad lines: 1
Findings: 21   Suspicious chains: 4

SCORE  LEVEL     HOST       ROOT
100    CRITICAL  WS-02      outlook.exe
100    CRITICAL  WS-03      wmiprvse.exe
100    CRITICAL  SRV-01     explorer.exe
65     HIGH      WS-01      explorer.exe
```
The sample has 4 hosts with normal boot, browsing and Office activity, plus 4 attacks I made up: a phishing document with encoded PowerShell and a dropped exe (WS-02), a WMI started PowerShell that deletes shadow copies (WS-03), mshta that drops a fake svchost.exe (SRV-01) and a fake lsass.exe in Temp (WS-01). One line in the file is broken on purpose to test the parser. All IPs are documentation ranges.

## What I'd do as L1 after an alert
- Open the tree and see how the chain started (email, browser, remote tool)
- Check the user and the host, then ask if the user opened that document
- Check the destination IP and the dropped file hash
- Isolate the host if the chain has network and a dropped file
- Escalate to L2 with the tree and the report

## Limitations
- Only Sysmon events 1, 3 and 11
- Needs ProcessGuid, so Security 4688 logs will not work
- Rules are simple regex and name checks, a renamed binary can hide
- Allowlists are basic, a real company needs its own tuning
- No live reading, only saved files

## Next steps
- Add event 7 (image load) and event 10 (process access, for lsass dumping)
- Add a Sigma rule import
- Add a baseline of normal parent and child pairs per host

## Tests
```
pip install pytest
python3 -m pytest tests
```

Satish R - https://www.linkedin.com/in/cybersatish
