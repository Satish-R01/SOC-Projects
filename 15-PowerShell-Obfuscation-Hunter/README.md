# 15 - PowerShell Obfuscation Hunter

## What it does

Reads saved PowerShell ScriptBlock Logging (Event ID 4104) style events, **decodes `-EncodedCommand` payloads layer by layer** and scans the decoded text, then correlates all suspicious script blocks per host inside a time window into one scored incident. A single `Invoke-WebRequest` by an admin stays MEDIUM; Office spawning encoded PowerShell that also touches AMSI and loads an assembly in memory becomes CRITICAL. Each incident is mapped to MITRE ATT&CK.

The sample has 47 events from `make_samples.py`: 40 normal admin commands and 4 hosts with different stories. All payloads are harmless placeholder strings (no real malware, lab IPs from documentation ranges).

## Checks

| Rule | Finding | Reference |
|---|---|---|
| PS001 | -EncodedCommand payload (UTF-16LE base64), decoded and rescanned | T1059.001, T1027 |
| PS002 | Download cradle (DownloadString, IWR, WebClient) | T1105 |
| PS003 | AMSI tampering strings (AmsiUtils, amsiInitFailed) | T1562.001 |
| PS004 | Reflective Assembly.Load of in-memory bytes | T1620 |
| PS005 | String obfuscation: -f format operator, 'I'+'EX' concat, [char] joins, backticks | T1027 |
| PS006 | Nested encoding: decoded script is encoded again | T1027 |
| PS007 | Parent is Office, WMI, mshta or script host and another signal exists | T1204.002 |
| PS008 | Hidden window / ExecutionPolicy Bypass / -nop | T1059.001 |

## How to run

```bash
pip install -r requirements.txt
python -m pshunt samples/scriptblock_events.jsonl
python -m pytest -q
```

Reports are written to `output/` (report.json, report.html, findings.csv). Exit code is 2 when a HIGH or CRITICAL finding exists.

## Output on the sample

```
events=47 suspicious=7 incidents=4
  [CRITICAL] LAB-WS05 score=100 3 script block(s) by labuser05 from 2026-12-10T14:02:10Z to 2026-12-10T14:03:01Z; PS001, PS002, PS003, PS004, PS007, PS008: Encoded command; Download cradle; AMSI tampering string; Reflective assembly load; Suspicious parent process; Execution policy bypass or hidden window
  [CRITICAL] LAB-WS09 score=100 1 script block(s) by labuser09 from 2026-12-10T18:45:00Z to 2026-12-10T18:45:00Z; PS001, PS006, PS007, PS008: Encoded command; Nested encoding (decoded script is encoded again); Suspicious parent process; Execution policy bypass or hidden window
  [MEDIUM  ] LAB-SRV01 score= 35 1 script block(s) by labadmin from 2026-12-10T11:00:00Z to 2026-12-10T11:00:00Z; PS002: Download cradle
  [MEDIUM  ] LAB-WS07 score= 35 2 script block(s) by labuser07 from 2026-12-10T16:20:00Z to 2026-12-10T16:20:30Z; PS005: String obfuscation (format operator, concat, char codes)
```

## Architecture

```
events.jsonl -> decode_layers (base64 UTF-16LE, up to 3 deep)
             -> analyze_event (8 rules on raw + decoded text)
             -> correlate (per host, gap <= window_minutes => same incident)
             -> score = best event + 10 per extra tactic + 10 for multi-event
             -> report.json / report.html / findings.csv
```

## What I'd do as L1

1. LAB-WS05: isolate, pull the Word document that spawned PowerShell, check proxy logs for the download host, reset labuser05.
2. LAB-WS09: ask who runs `wmiprvse.exe` launching PowerShell, since that is remote WMI execution.
3. LAB-WS07: obfuscation without a payload, confirm with the user whether it is a red team test.
4. LAB-SRV01: verify the MSI download against the change ticket, then close.

## Limitations

- Looks at script text only. No AMSI buffer, no memory, no process telemetry beyond the parent name.
- Heuristics can false-positive on legitimate installers that use `-f` heavily. Tune `obfuscation_min_hits`.

## Next steps

Add Sigma rule export, Base64 + GZip (DeflateStream) layer decoding, and a lookup of download hosts against an IOC list.

## Tests

`python -m pytest -q` runs 11 tests: entropy, single and nested decoding, each rule, benign script stays clean, bad base64, incident ranking, window splitting, CLI exit code and report files.

Satish R - https://www.linkedin.com/in/cybersatish
