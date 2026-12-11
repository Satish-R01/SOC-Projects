# SOC-Projects

SOC and blue team tools I build while learning detection, log analysis and incident response. Each folder has its own README, sample data and tests.

| No. | Project | What it does | Tech |
|---|---|---|---|
| 01 | [Sysmon Process Tree Anomaly Detector](./01-Sysmon-Process-Tree-Anomaly-Detector) | Builds process trees from Sysmon logs and scores chains with bad parents, encoded PowerShell, dropped files and odd network use | Python, YAML, pytest |
| 02 | [Linux Persistence Hunter](./02-Linux-Persistence-Hunter) | Reads saved Linux host files and finds cron, systemd, SSH key, shell profile, ld.so.preload, passwd and sudoers persistence, links findings that share an indicator and scores each host | Python, YAML, pytest |
| 03 | [AD Attack Detector](./03-AD-Attack-Detector) | Finds AS-REP roasting, DCSync, pass-the-hash, password spray and risky group changes in Windows Security events, joins them into scored incidents with MITRE mapping | Python, YAML, pytest |
| 04 | [CloudTrail Threat Hunter](./04-CloudTrail-Threat-Hunter) | Hunts AWS CloudTrail logs for console brute force, no-MFA logins, cloud recon, IAM privilege escalation, disabled logging, public S3 buckets and bulk downloads, joins them into scored incidents with MITRE mapping | Python, YAML, pytest |
| 05 | [Ransomware Behavior Detector](./05-Ransomware-Behavior-Detector) | Finds ransomware steps in saved host events (shadow copy deletion, backup service stops, Defender tampering, PsExec, mass renames, ransom notes), joins them into scored incidents with MITRE mapping and says if encryption has started | Python, YAML, pytest |
| 06 | [Lateral Movement Detector](./06-Lateral-Movement-Detector) | Finds SMB, RDP, PsExec, WMI and remote scheduled task hops in saved host events, joins them into a movement path per incident, scores it and flags when tier 0 (domain controller) is reached, with MITRE mapping | Python, YAML, pytest |
| 07 | [Credential Dumping Detector](./07-Credential-Dumping-Detector) | Finds LSASS memory dumps, comsvcs MiniDump, SAM hive saves, NTDS.dit theft and WDigest tampering in saved Sysmon events, joins them per host into scored incidents and says whether passwords were stolen | Python, YAML, MITRE ATT&CK |
| 08 | [WebShell Intrusion Detector](./08-WebShell-Intrusion-Detector) | Finds web shell uploads, scripts dropped in the web root, web servers spawning shells, recon/download/persistence commands and shell name probing in saved logs, joins them per host into scored incidents and confirms a web shell. | Python, MITRE ATT&CK T1505.003 |
| 09 | [Windows Persistence Hunter](./09-Windows-Persistence-Hunter) | Finds Run keys, scheduled tasks, services, WMI subscriptions, IFEO and Winlogon hijacks in saved host events and joins them into scored incidents with MITRE mapping. | Python, MITRE ATT&CK |
| 10 | [M365 BEC Account Takeover Hunter](./10-M365-BEC-Account-Takeover-Hunter) | Finds impossible travel, malicious inbox rules, external forwarding, risky OAuth consent, new MFA methods and payment-fraud mail in saved M365 audit logs, joins them into scored BEC incidents with MITRE mapping | Python, YAML, pytest |
| 11 | [Kubernetes Audit Log Threat Hunter](./11-Kubernetes-Audit-Log-Threat-Hunter) | Finds anonymous access, stolen service account use, privileged pods, secrets harvesting, cluster-admin bindings and tampering with security tooling in saved Kubernetes audit logs, joins them into scored incidents with MITRE mapping | Python, YAML, MITRE ATT&CK |
| 12 | [Data Exfiltration Detector](./12-Data-Exfiltration-Detector) | Joins proxy, DNS, file share and endpoint logs to find large uploads, personal cloud uploads, DNS tunneling, mass downloads and archive staging, then scores per-host incidents and confirms exfiltration chains with MITRE mapping | Python, YAML, MITRE ATT&CK |

Satish R - https://www.linkedin.com/in/cybersatish
