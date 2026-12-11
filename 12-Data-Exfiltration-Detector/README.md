# 12 - Data Exfiltration Detector

## What it does

Reads four saved log sources (web proxy, DNS, file share audit, endpoint process events, all JSON lines) and looks for data leaving the company: large uploads, uploads to personal cloud storage, DNS tunneling, uploads outside business hours, mass downloads from a file share and data staged into archives. Findings are joined per host in a time window into scored incidents. If a collection step (staging / mass download) is followed by an exfiltration step, the incident is marked CONFIRMED and gets a chain bonus. Mapped to MITRE ATT&CK (T1041, T1567.002, T1048.003, T1530, T1560.001).

## Why

A 9 MB upload alone is nothing. 260 downloads at 1 AM, then a password protected 7z, then uploads to a file drop site is a data theft story. This project shows how a SOC analyst joins weak signals from different log sources.

## Architecture

```
proxy / dns / fileshare / endpoint .jsonl -> parser -> 6 detectors (EXF001-EXF006) -> correlate (per host, 240 min window, weights + chain bonus) -> report (JSON, HTML)
```

All thresholds, personal cloud domains and weights are in `config.yaml`.

## How to run

```
pip install -r requirements.txt
python make_samples.py                      # optional, rebuilds the fake data
python -m exfilhunt samples -o output
python -m pytest -q
```

Exit code is 2 when a HIGH or CRITICAL incident exists.

## Output on the sample

```
events=692 findings=6 incidents=2
  [CRITICAL] WS-FIN-03    score=100 CONFIRMED rules=EXF002,EXF004,EXF005,EXF006
  [MEDIUM  ] WS-DEV-02    score= 35 suspected rules=EXF003
```

WS-OPS-04 uploads 60 MB to a partner backup host. The rule fires (EXF001) but one weak signal scores 25, below the incident threshold, so it stays out of the incident list (a good example of tuning).

## What I'd do as L1

1. Open the CRITICAL incident, check who `meera` is and whether the Finance share download was approved.
2. Isolate WS-FIN-03, block the file drop domain on the proxy.
3. Preserve the 7z archive and proxy logs, escalate to L2/IR.
4. For the DNS tunnel host, block the domain and check the process making the queries.

## Limitations

- Sample data is fake (documentation style names, `.example` domains), thresholds are lab values.
- No payload inspection, only metadata.
- Real proxies need a field mapping in `parser.py`.

## Next steps

Baseline per user instead of fixed thresholds, add USB and email exfiltration sources.

## Tests

`python -m pytest -q` runs 11 tests: each rule (positive and negative), the chain bonus, window splitting, low score filtering, bad line counting, the full sample and the CLI exit code.

Satish R - https://www.linkedin.com/in/cybersatish
