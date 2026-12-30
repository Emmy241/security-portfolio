# #5: SOC Lab: Detection, DNS Forensics and Alert Triage

| Field | Value |
|---|---|
| **Status** | Lateral movement rule written, DNS analysis repeatable, triage exercise complete |
| **Type** | Solo lab and practice exercises. Not client work |
| **Related** | [#3 SIEM detection](../03-siem-detection/), which covers application sign-in logs |

## Summary

Three practice pieces on the network and endpoint side of security operations:

| Piece | What it is | Can you repeat it? |
|---|---|---|
| [DNS tunnelling analysis](forensics/dns-tunneling-analysis.md) | Finding hidden data in DNS lookups, using a made-up packet capture | **Yes.** The capture, the script that makes it and the analysis script are here |
| [Lateral movement rule](detections/t1021-002-lateral-movement.md) | SPL and KQL to spot PsExec-style remote access (T1021.002) | Not from this repo. It has no Windows logs |
| [Alert triage exercise](evidence/triage-log.md) | 42 made-up alerts, each with a verdict and an action | It is a written exercise |

## Lab design

The lateral movement rule is written for this network, an isolated host-only range (192.168.56.0/24):

| System | Role | Logs |
|---|---|---|
| Windows 11 | Target | Sysmon and Windows Security events |
| Ubuntu Server | Target | Auditd: commands run and outbound connections |
| Kali Linux | Attacker | None |
| Splunk or Sentinel | SIEM | Collects the logs and runs the rules |

## Not in this repo

- Windows, Sysmon or Auditd logs from the lab.
- Alerts or screenshots from a live SIEM.
- Command-and-control beaconing or phishing analysis. Neither is part of this project yet.
