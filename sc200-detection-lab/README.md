# SC-200 Practical Study Lab: Detection Engineering & Alert Enrichment

Ammad Ud Din Bajwa · Independent security operations portfolio lab

Five original Windows process-creation **Sigma detections**, MITRE ATT&CK mappings,
synthetic test events, analyst triage notes, and a small offline Python enrichment tool.
Built to practise detection engineering, investigation and automation concepts relevant
to SC-200 study. This folder is separate from the historical AWS/5G thesis.

**Evidence boundary:** all events are synthetic. Rules are parsed by pySigma and
behaviour-tested using a deliberately limited local evaluator. No real attacks are
executed. No live Sentinel, Defender XDR or customer deployment is claimed. This lab
is not proof of certification, exam completion, a historical completion date or
production detection accuracy. It covers a small subset of SC-200 concepts, not the
whole certification syllabus.

## Detections

| Rule | ATT&CK hypothesis | Level | Important legitimate trigger |
|---|---|---|---|
| [PowerShell encoded command](rules/powershell_encoded.yml) | [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) | Medium | Endpoint-management scripts |
| [Certutil URL cache download](rules/certutil_download.yml) | [T1105 — Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | Medium | PKI certificate retrieval |
| [Scheduled task creation](rules/scheduled_task_create.yml) | [T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) | Low | Approved backup or maintenance task |
| [Shadow-copy deletion](rules/shadow_copy_delete.yml) | [T1490 — Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/) | High | Authorised backup lifecycle operation |
| [Comsvcs minidump invocation](rules/comsvcs_minidump.yml) | [T1003.001 — LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) | High | Diagnostic dump of a non-LSASS application |

ATT&CK tags describe investigative hypotheses, not confirmed attribution or outcome.
In particular, comsvcs use alone does not establish that the target PID is LSASS.
All five rules are **experimental**, with no global allowlist hiding legitimate matches.

## Run locally

Python 3.12 was used for the recorded evidence. First install requires internet;
subsequent evaluation/enrichment makes no network requests and needs no credentials.

```bash
cd sc200-detection-lab
python3 -m venv .venv
source .venv/bin/activate
# Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python scripts/validate.py --write-evidence
mkdir -p output
python scripts/detect.py fixtures/events.jsonl > output/alerts.jsonl
python scripts/enrich.py output/alerts.jsonl \
  --assets fixtures/assets.json \
  --watchlist fixtures/local_watchlist.json > output/enriched.jsonl
```

The CLI reads JSONL and writes JSONL, exits nonzero on errors, and never executes
command-line strings from event data. `cases.jsonl` contains expected labels for
regression tests; `events.jsonl` contains just events for the detection CLI. Labels
and benign-context annotations are **not passed to the detection engine**.

## Recorded results

- 5 rules successfully parsed with pySigma.
- 30 labelled synthetic cases; 150 rule/event comparisons.
- All 30 cases returned their exact expected rule-ID set.
- 15 alerts: 10 suspicious-pattern fixtures and **5 known benign matching contexts**.
- See [raw validation](evidence/validation.json), [unit-test output](evidence/unit-tests.txt)
  and [enriched alerts](evidence/enriched_alerts.jsonl).

These are regression results, not estimates of recall/precision on real traffic.
The legitimate matches are intentionally retained; a syntactic match is not a
malicious verdict. The fixture set has no representative class balance and cannot
support a real-world false-positive rate.

## What the Python tool adds

[`scripts/enrich.py`](scripts/enrich.py) attaches local asset ownership/criticality,
triage priority, IP scope and optional local-watchlist context. It handles unknown
hosts and invalid IPv4/IPv6 values explicitly. Every result remains
`requires_analyst_review`. It does not call threat-intelligence APIs, inspect files,
block hosts, infer geography, or equate a watchlist hit with maliciousness.

`AnalystSourceIp` is optional **analyst-supplied context**, not a standard Sysmon
process-creation field or an automatically established network correlation. Example
IPs are reserved documentation addresses; watchlist hits are labelled fixture-only.

## How to use this as practical study evidence

1. Run the tests and explain why each positive, negative and legitimate-match case behaves as it does.
2. Follow [investigation and tuning notes](docs/triage-and-tuning.md), then add your own labelled cases.
3. Follow [Microsoft deployment notes](docs/microsoft-deployment.md) in a tenant you are authorised to use.
4. Capture actual query results and measured changes before claiming live platform validation.

**Suggested portfolio description:** “SC-200-aligned practical study lab covering
five ATT&CK-mapped Sigma detections, synthetic regression cases, false-positive
analysis and Python alert enrichment.” Only describe personal execution, tuning
and certification milestones once you have actually completed them.

## Design and limitations

- Source: normalised Windows process-creation events (for example Sysmon Event ID 1
  after field extraction). Required fields and Microsoft mappings are documented.
- pySigma parses conditions/modifiers; this project's evaluator supports only the
  parsed string equality/wildcard and AND/OR/NOT nodes needed here. Unknown nodes
  fail loudly. It is not a complete Sigma runtime or SIEM conversion backend.
- Fixed command fragments intentionally miss obfuscation, renamed binaries, unusual
  whitespace and API-based equivalents. Process starts do not prove execution success.
- Asset enrichment is a static local lookup, not authoritative identity or asset discovery.
- No rules are suppressed based solely on account name or directory path.

## Reference material

- [Official Microsoft SC-200 study guide](https://learn.microsoft.com/en-us/credentials/certifications/resources/study-guides/sc-200)
- [Sigma rule format](https://sigmahq.io/docs/basics/rules.html)
- [Sigma modifiers](https://sigmahq.io/docs/basics/modifiers.html)
- [pySigma](https://github.com/SigmaHQ/pySigma)
- [Microsoft DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

Original lab rules/scripts/fixtures are MIT licensed; third-party dependencies and
linked references retain their own licences. No SigmaHQ rule text was copied.
