# Linux Persistence Hunter

Python tool that reads a saved copy of a Linux host's files and looks for the ways an attacker can stay on the box after a break-in, like a hidden cron job, a new systemd service, a planted SSH key or an entry in ld.so.preload. I made it because after an alert I want one check of all the usual hiding places, not ten manual commands per host.

## What it does
- Reads host folders that hold a copy of `etc/`, `home/`, `root/` and `var/spool/cron/`
- Checks 8 places: cron, systemd units, SSH authorized_keys, shell profiles, rc.local, ld.so.preload, /etc/passwd and sudoers
- Finds download-and-run cron jobs, reverse shells, programs run from /tmp or hidden folders, miners, forced-command SSH keys, a second UID 0 account, NOPASSWD sudo and aliases that replace sudo
- Links findings from different places that share one IP, domain or path (for example a cron job and a service that both use the same server)
- Shows indicators that appear on more than one host
- Scores every host from 0 to 100 and maps each finding to MITRE ATT&CK
- Uses an optional `manifest.json` with file change dates, so recently changed files get a small bonus
- All patterns, weights, allowed keys and users are in `config.yaml`
- Writes JSON, Markdown and HTML reports
- Exit code is 1 when something is found, 0 when clean, 2 on a bad path

## Architecture
```
host folders -> collector.py -> checks.py -> scoring.py -> report.py
                                   ^
                              config.yaml
```
- `collector.py` finds the files and turns each into an Artifact (host, kind, path, lines)
- `checks.py` has one check function per place and extracts IPs, domains and paths from the evidence
- `scoring.py` groups findings by shared indicator and scores each host
- `report.py` makes JSON, Markdown and HTML
- `cli.py` has the subcommands `hunt`, `list` and `rules`

## How to run
```
git clone https://github.com/Satish-R01/SOC-Projects.git
cd SOC-Projects/02-Linux-Persistence-Hunter
pip install -r requirements.txt

python3 -m persist_hunter hunt samples/hosts
python3 -m persist_hunter hunt samples/hosts -o output
python3 -m persist_hunter hunt samples/hosts/web-01 --json
python3 -m persist_hunter hunt samples/hosts --min-severity HIGH --since 2026-11-15
python3 -m persist_hunter list samples/hosts
python3 -m persist_hunter rules
```

Options:
- `-c` use another rules file
- `--host` only one host
- `--min-severity` LOW, MEDIUM, HIGH or CRITICAL
- `--since` baseline date for the recent change bonus
- `-o` folder for report.json, report.md and report.html
- `--json` print JSON
- `--top` how many hosts to list

## Screenshots
Terminal output on the sample hosts:

![terminal](docs/images/terminal-hunt.png)

HTML report made from the same folders:

![report](docs/images/report-html.png)

Findings by host and severity:

![chart](docs/images/chart-findings.png)

## Output on the sample hosts
```
Files read: 63   Hosts: 3   Findings: 19

SCORE  LEVEL     HOST        FIND  MECHANISMS
100    CRITICAL  db-01       5     ld_preload, passwd, shell_profile, sudoers
100    CRITICAL  web-01      12    cron, passwd, ssh_keys, systemd
99     CRITICAL  bastion-01  2     cron, shell_profile

Top host: db-01
  [CRITICAL] T1574.006 /etc/ld.so.preload:1  Library listed in ld.so.preload (loaded into every process)
  [CRITICAL] T1136.001 /etc/passwd:18  Second account with UID 0
  [HIGH    ] T1548.003 /etc/sudoers.d/90-support:1  NOPASSWD ALL for support
  [HIGH    ] T1546.004 /home/satish/.bashrc:15  Alias replaces sudo, ssh or su
  [HIGH    ] T1546.004 /home/satish/.bashrc:16  PROMPT_COMMAND runs a network or encoded command

Seen on more than one host:
  198.51.100.23 -> bastion-01, db-01
```
The samples have 3 fake hosts with normal files (logrotate, apt cron, ssh, cron and rsyslog services, my admin key) and 3 attacks I made up. web-01 has a cron job that pipes a script from 203.0.113.45 to bash, a systemd service that downloads and runs the same file from /var/tmp, an unknown key with a forced command in root's authorized_keys and a miner in the www-data crontab. db-01 has a library in ld.so.preload, a second UID 0 user with NOPASSWD sudo and a .bashrc that replaces sudo and sends a curl on every prompt. bastion-01 has a reverse shell in the deploy crontab and in deploy's .profile. All IPs are documentation ranges.

## What I'd do as L1 after an alert
- Check which files are listed and when they changed, then match that time with the first alert
- Look at the linked indicator (IP, domain, path) and search for it in the firewall and proxy logs
- Check if the same indicator shows on other hosts
- Isolate the host and do not delete the files before saving a copy
- Escalate to L2 with the report and the list of files

MITRE ATT&CK: T1053.003, T1543.002, T1098.004, T1546.004, T1037.004, T1574.006, T1136.001, T1548.003, T1105, T1059.004.

To prevent it: file integrity monitoring on /etc and the home folders, auditd rules on cron and systemd paths, no password SSH for root, and restricting who can write to /etc/cron.d.

## Limitations
- Works on saved files, not on a live system
- Does not read binary files, kernel modules, eBPF or init.d scripts
- Regex rules can be bypassed by obfuscation, a base64 string split in parts will not match
- Allowed users, keys and units in `config.yaml` need tuning for each company
- The change dates come from a simple manifest file, not from the real filesystem

## Next steps
- Add at-jobs, udev rules, PAM modules and `/etc/init.d`
- Compare a host against a known good baseline copy
- Add a Sigma style rule format for the command patterns

## Tests
```
pip install pytest
python3 -m pytest tests
```

Satish R - https://www.linkedin.com/in/cybersatish
