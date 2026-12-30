# Analyst investigation and false-positive notes

A match is a lead. Record host, user, parent process, full command line, timestamp,
process identifiers and source event. Establish whether the activity was approved.
Do not automatically isolate a production endpoint on these experimental rules.

| Detection | Investigate | Legitimate activity | Safe tuning evidence | Known blind spots |
|---|---|---|---|---|
| Encoded PowerShell | Decode a copy as text only; inspect parent, signer, user, downloaded content and follow-on events. Never run decoded text. | RMM, deployment and administrator scripts | Approved package hash/signer + managed parent + bounded rollout window; preserve unmatched telemetry | Other switch abbreviations, tabs, no trailing space, renamed executables, in-process PowerShell |
| Certutil URL cache | Correlate actual destination/network event, downloaded file hash, path and initiating process | PKI maintenance and approved certificate downloads | Exact approved destination and verified certificate/package provenance; keep new domains under review | Other transfer utilities/options; `http` substring is broad; no success or download-byte proof |
| Scheduled task create | Retrieve task XML/action, trigger, author, run-as principal and initiating process; check persistence relevance | Backup, software install and routine maintenance | Task name AND action AND signed deployment parent AND change ticket; avoid task-name-only suppression | COM/API/PowerShell task creation, imported XML without /tr, obfuscated switches |
| Shadow-copy delete | Check backup maintenance window, affected volumes, event success and adjacent recovery-impact activity | Approved retention cleanup or storage repair | Verified backup product + authorised job + bounded maintenance window; do not blanket-exclude admin accounts | WMI, diskshadow, backup-catalog operations, token splitting; no confirmation of deletion |
| Comsvcs minidump | Resolve target PID from same host/time; establish whether LSASS, inspect process-access telemetry and dump-file creation | Approved debugging of another application; security lab | Case-specific diagnostic approval, target identity, trusted parent and temporary scope | No LSASS confirmation in process-only data; ordinals/alternative dump tools; may catch non-LSASS diagnostic dumps |

## Tuning workflow

1. Baseline matches over a representative approved dataset; exclude neither synthetic nor inconvenient results from the report.
2. Label each investigated case: suspicious, confirmed authorised, unresolved, or telemetry insufficient.
3. If filtering, combine verified attributes and set owner/expiry; never suppress an entire utility/account.
4. Add a benign regression case for the exact proposed suppression and a near-identical suspicious counterexample.
5. Re-run every rule across every fixture. Record what changed, residual matches and missed behaviours.
6. Run translated queries on the actual source table and compare row-level outputs before deployment.

## Worked example

`certutil_download-6` matches because certutil, the URL-cache option and an HTTP-like
URL are present. Its context describes legitimate certificate retrieval. The base
rule should still alert: the detector does not know whether that story is true.
The analyst verifies the approved destination, file type and change record. A future
filter must use verified context, with suspicious same-utility cases kept in tests.

## ATT&CK interpretation

These mappings describe possible adversary behaviours, not proof of intent.
Scheduled tasks can support execution as well as persistence. The rules use a
primary tactic for compact tagging. Comsvcs usage needs target-process evidence
before classifying the incident as confirmed LSASS credential access. False-positive
notes are documentation, not executable exclusions in Sigma.
