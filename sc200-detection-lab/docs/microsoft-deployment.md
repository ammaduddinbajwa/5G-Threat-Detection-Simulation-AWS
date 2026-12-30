# Microsoft Sentinel / Defender XDR deployment checklist

## Scope

This lab is in Sigma, as permitted by the project brief. It is not a native KQL
rule pack, scheduled Sentinel analytics configuration, Logic Apps playbook or live
Defender custom detection. Those platform features remain future validation work.
No Azure resources are created by this repository.

## Telemetry and field mapping

Enable approved Windows process telemetry and command-line collection. Command
lines can contain secrets: restrict access and do not upload real logs to this
public lab. Ingest parsed fields, not just unstructured rendered event text.

| Normalised lab field | Sysmon Event ID 1 | Defender XDR DeviceProcessEvents |
|---|---|---|
| Image | Image | FolderPath + FileName (verify full-path representation) |
| CommandLine | CommandLine | ProcessCommandLine |
| ParentImage | ParentImage | InitiatingProcessFolderPath + InitiatingProcessFileName |
| Computer | Computer | DeviceName |
| User | User | AccountDomain + AccountName (AccountUpn when applicable) |
| UtcTime | UtcTime | Timestamp |
| EventId | Synthetic fixture ID only | Preserve DeviceId, ReportId and Timestamp from real records |
| _logsource | Local source gate, not a native event field | Backend processing-pipeline source selection |
| AnalystSourceIp | Optional supplied context, not Event ID 1 telemetry | Requires separately verified network correlation |

The process schema alone cannot establish LSASS memory access or a successful file
transfer. Use additional process-access/network/file events as appropriate.
Windows SecurityEvent 4688 uses different field names and needs its own mapping;
these Sysmon-style events cannot simply be pasted into that table.

## Tenant validation milestones (not completed here)

1. Confirm required sensors, permissions, licences, connector health and command-line fields.
2. Pick an official Sigma Microsoft backend and a processing pipeline matching your exact log source.
3. Inspect the generated KQL. Confirm paths, case-insensitivity, token/substring behaviour, timestamps and null handling.
4. Replay harmless synthetic events or use approved historical data; compare exact expected matches against query outputs.
5. For a live scheduled/custom rule, configure time window, cadence, entities, event identifiers, severity and deduplication required by that platform.
6. Baseline alert volume and document legitimate matches before enabling automated response.

**Do not claim these milestones as completed without actual tenant evidence.**

References:
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table
- https://sigmahq.io/docs/digging-deeper/backends.html
