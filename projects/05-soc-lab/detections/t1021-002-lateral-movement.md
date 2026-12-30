# T1021.002: Lateral Movement (SMB / PsExec)

| Field | Value |
|---|---|
| **Rule ID** | SOC-ENDPOINT-001 |
| **MITRE** | T1021.002: Remote Services, SMB/Windows Admin Shares |
| **Severity** | High |
| **Data Source** | Sysmon (Event ID 1, 3, 11) + Windows Security Event 4624 |
| **Platform** | Splunk SPL / Microsoft Sentinel KQL |
| **Status** | Written, not yet run in a live SIEM |

## Rule Logic

Detect lateral movement via SMB by correlating three signals within a 10-minute window on a destination host:
1. Windows Security Event 4624 (Logon Type 3 - Network) from a workstation IP.
2. Sysmon Event 1 (Process Creation) showing services.exe spawning PSEXESVC.exe.
3. Sysmon Event 11 (FileCreate) creating C:\Windows\PSEXESVC.exe.

PsExec leaves all three. Other tools, such as Impacket's `psexec.py`, use a random service name by default, so this rule misses them unless you widen the file match.

The logon event carries the source address and the Sysmon events don't, so the rule joins on the destination host and time.

### Splunk SPL
```spl
index=windows ((EventCode=4624 Logon_Type=3) OR (EventCode=1 Image="*\\PSEXESVC.exe") OR (EventCode=11 TargetFilename="*\\PSEXESVC.exe"))
| eval signal=case(EventCode=4624, "network_logon", EventCode=1, "psexesvc_process", EventCode=11, "psexesvc_file")
| bin _time span=10m
| stats values(signal) AS signals dc(signal) AS signal_count values(Source_Network_Address) AS sources BY ComputerName, _time
| where signal_count >= 2 AND mvfind(signals, "psexesvc") >= 0
```

### Microsoft Sentinel KQL
`SysmonEvent` is a parser that must exist in your workspace.

```kql
let window = 10m;
let logons = SecurityEvent
    | where EventID == 4624 and LogonType == 3
    | project Computer, IpAddress, logon_time = TimeGenerated;
SysmonEvent
| where (EventID == 1 and Image endswith @"\PSEXESVC.exe")
     or (EventID == 11 and TargetFilename endswith @"\PSEXESVC.exe")
| project Computer, service_time = TimeGenerated, EventID
| join kind=inner logons on Computer
| where service_time between (logon_time .. (logon_time + window))
| summarize sources = make_set(IpAddress), sysmon_events = make_set(EventID), first_seen = min(service_time) by Computer
```

## False Positives
- Legitimate IT administration: Help-desk technicians using PsExec to troubleshoot. Mitigation: exclude known admin jump hosts by hostname/IP.
- SCCM / MDM tools: Some endpoint management tools use SMB and spawn temporary services. Mitigation: allowlist the specific service binary names.

## How to test it

In an isolated lab, run PsExec from an admin workstation against a test machine you own. Expect a 4624 network logon, then Sysmon events 1 and 11 for `PSEXESVC.exe`, within a few seconds. This has not been captured in the repo yet.
