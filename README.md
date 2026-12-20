# windows-endpoint-threat-detection-lab
Hands-on Windows endpoint security lab covering Sysmon, PowerShell, process analysis, network monitoring, detection development and SOC incident investigation.
# Windows Endpoint Monitoring & Threat Detection Lab

## Project Overview

A hands-on cybersecurity lab focused on Windows endpoint monitoring, security event analysis, detection development, and SOC investigation using Microsoft Sysmon and PowerShell.

The objective was to develop practical experience investigating endpoint activity, correlating security events, distinguishing benign from potentially malicious behavior, and validating custom detection logic.

## Tools and Technologies

- Windows 11
- Microsoft Sysmon
- Windows PowerShell
- Windows Security Event Logs
- Windows Management Instrumentation (WMI)
- XML-based Sysmon configuration
- GitHub

## Lab Objectives

- Investigate running processes and Windows services.
- Examine parent-child process relationships.
- Verify executable metadata and digital signatures.
- Analyze network connections and authentication activity.
- Deploy and configure Sysmon.
- Correlate historical events using ProcessGuid.
- Develop and validate custom detection logic.
- Conduct a simulated SOC investigation.

## Endpoint Investigation

Investigated unfamiliar Windows processes by examining executable paths, publisher information, digital signatures, parent processes, and associated services.

Analysis identified legitimate HP OMEN and Synaptics software. Findings were consistent with benign activity.

## Windows Security Log Analysis

Reviewed Windows authentication activity across a 24-hour period.

| Metric | Result |
|---|---:|
| Successful logon events | 181 |
| Failed logon events found | 0 |
| Remote interactive logons found | 0 |

Examined service logons, workstation unlocks, and cached interactive logons to establish an initial authentication baseline.

## Sysmon Deployment

Installed and configured Sysmon to collect detailed endpoint telemetry.

| Event ID | Activity |
|---|---|
| 1 | Process creation |
| 3 | Network connections |
| 5 | Process termination |
| 16 | Configuration changes |

Created a custom XML configuration using SHA-256 hashing and selective network monitoring for curl.exe.

## Custom Detection: Potential System Discovery

Developed an on-demand PowerShell detection prototype that identifies three distinct discovery executables originating from the same PowerShell parent process within two minutes.

### Detection Parameters

| Parameter | Value |
|---|---|
| Event source | Sysmon |
| Event ID | 1 |
| Target executables | whoami.exe, hostname.exe, ipconfig.exe |
| Correlation field | ParentProcessGuid |
| Detection window | 2 minutes |
| Proposed severity | Medium |

### Detection Validation

| Test | Expected Result | Actual Result |
|---|---|---|
| Two distinct discovery commands | No detection | Passed |
| Three distinct discovery commands | Detection | Passed |
| Three executions of the same command | No detection | Passed |

## Simulated SOC Investigation

Conducted an authorized simulation involving system discovery commands followed by an HTTPS request to example.com.

Correlated process creation and termination events, identified the associated user and parent process, and reviewed available network telemetry.

Network monitoring was successfully validated in an earlier controlled test. A matching network connection event was not returned during the final simulation, representing a limitation in the available evidence.

**Final classification:** Benign true positive — authorized simulation.

## Key Lessons Learned

- Unfamiliar processes are not necessarily malicious.
- Valid digital signatures do not guarantee safe behavior.
- Encrypted network connections are not inherently trustworthy.
- ProcessGuid improves historical process correlation.
- Detection logic requires both positive and negative testing.
- Missing telemetry does not establish that activity never occurred.
- Security alerts require investigation and context before classification.

## Project Scope

This project was completed in a personal Windows lab environment. The detection prototype operates on demand and is not an automated production SIEM or EDR deployment.

All simulated activity was authorized and conducted for educational purposes.

## Lab Evidence

### Sysmon Installation and Verification

![Sysmon Installation](screenshots/sysmon-installation.png)

### Custom Sysmon Configuration

![Sysmon Configuration](screenshots/sysmon-configuration.png)

### Detection Validation Results

![Detection Validation](screenshots/detection-validation.png)

## Technical Documentation

- [Sysmon Configuration](configurations/sysmon-config.xml)
- [PowerShell Detection Script](detection-rules/Detect-SystemDiscovery.ps1)
- [Incident Investigation Report](investigations/INC-001-system-discovery.md)

## Author

Joshua Hernandez

CompTIA Security+ Certified | MBA — Cybersecurity Concentration Candidate
