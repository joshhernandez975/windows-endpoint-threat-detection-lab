# Incident Report: INC-001

## Incident Overview

| Field | Details |
|---|---|
| Incident ID | INC-001 |
| Date | December 20, 2026 |
| Detection | Windows — Potential System Discovery |
| Severity | Medium |
| Environment | Personal Windows lab |
| Status | Closed |
| Classification | Benign True Positive — Authorized Simulation |

## Executive Summary

A custom PowerShell detection identified multiple system discovery commands originating from the same PowerShell process within a two-minute detection window.

An investigation was conducted using Sysmon telemetry to establish the scope of the activity, identify the responsible process and user, and examine potential external network communication.

## Evidence Collected

| Executable | Process ID | Observed Activity |
|---|---:|---|
| whoami.exe | 34644 | User discovery |
| hostname.exe | 18268 | Computer identification |
| ipconfig.exe | 1284 | Network configuration discovery |
| curl.exe | 8260 | HTTPS request to example.com |

All four processes originated from powershell.exe, parent PID 34228.

## Investigation Timeline

All timestamps are UTC.

| Time | Activity |
|---|---|
| 14:14:43.483 | whoami.exe created |
| 14:14:43.494 | hostname.exe created |
| 14:14:43.508 | ipconfig.exe created |
| 14:14:43.540 | curl.exe created |
| 14:14:43.836 | curl.exe terminated |

The three discovery executables were launched within 25 milliseconds, satisfying the detection's two-minute threshold.

## Network Investigation

The curl.exe command line indicated an HTTP HEAD request to example.com over HTTPS.

A matching Sysmon Event ID 3 was not returned during the final simulation. However, network connection monitoring was successfully validated during an earlier controlled test on December 18, 2026.

No evidence of data exfiltration was identified in the available telemetry. The absence of a matching network event limits conclusions about network activity.

## Recommended Investigative Actions

If this activity occurred unexpectedly in a production environment:

- Review related process creation events and the parent process tree.
- Examine the executing user's recent authentication activity.
- Investigate the destination using available network and threat intelligence data.
- Review PowerShell activity and additional endpoint telemetry.
- Confirm whether the activity was authorized administrative work.

## Incident Disposition

**Classification:** Benign True Positive — Authorized Simulation.

The activity was intentionally generated in a controlled lab environment and matched the expected detection criteria.

No containment or remediation was required.

## Lessons Learned

- Correlating multiple events provides greater context than examining individual events.
- Legitimate system discovery commands can generate suspicious behavior detections.
- ProcessGuid and ParentProcessGuid serve different correlation purposes.
- Process duration alone is not a reliable indicator of malicious activity.
- Missing telemetry must be acknowledged when documenting investigative findings.
