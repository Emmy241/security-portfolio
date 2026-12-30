# Security Engineering Portfolio

Welcome to my security engineering portfolio. This repository contains six end-to-end projects that demonstrate my ability to design, build, attack, defend, and govern secure systems.

## Which version do you want?

LendStack, the sample app behind projects #1 to #4, comes in two versions:

| Branch | What it is | Setup |
|---|---|---|
| [`main`](https://github.com/Emmy241/security-portfolio/tree/main) (you are here) | **Fixed.** Findings are closed and covered by tests | [Steps](./lendstack/README.md#set-up-the-fixed-version) |
| [`vulnerable`](https://github.com/Emmy241/security-portfolio/tree/vulnerable) | **Original, for learning.** Deliberately insecure. Run it on your own machine only | [Steps](https://github.com/Emmy241/security-portfolio/blob/vulnerable/lendstack/README.md) |

[See every change between them](https://github.com/Emmy241/security-portfolio/compare/vulnerable...main). The full list of findings and their status is in the [LendStack README](./lendstack/README.md#findings).

Some captured evidence uses older branch names: `secure-reference` was the fixed version, and `main` was then the vulnerable one.

## The Worked Example: LendStack
To provide a realistic and cohesive narrative, projects #1 through #4 are built around **LendStack**, a multi-tenant fintech/lending SaaS platform built with planted vulnerabilities.

- I built the platform from scratch (Node.js, Postgres, Docker).
- I **attacked** it (SQLi, XSS, SSRF, IDOR, JWT forgery).
- I **fixed** it (Row-Level Security, maker-checker, invitations, token rotation, regression tests, CI checks).
- I wrote **detections** for sign-in attacks (SIEM rules, IR playbooks).

## The Projects

### [1. Secure Multi-Tenant SaaS Architecture & Access Control](./projects/01-saas-architecture/)
*Architecture & Remediation* 
Documented 4 Critical/High findings (RLS bypass, missing maker-checker). Fixed them with versioned database migrations and code changes, and added checks that fail the build if isolation is weakened (`rls-check.sh`). Includes a complete STRIDE threat model and a PCI/GLBA/SOX compliance overlay.

### [2. Web Application & API Security Assessment](./projects/02-webapp-api-assessment/)
*Offensive Security*
Conducted a grey-box penetration test against LendStack. Found 6 vulnerabilities including SQL Injection, Stored XSS, Mass Assignment, and Business Logic flaws (double-spending). Includes proof-of-concept evidence, a documented attack chain, and a tested fix for each finding.

### [3. SIEM Detection Engineering & Incident Response](./projects/03-siem-detection/)
*Defensive Security*
Built dual-platform detection rules (Splunk SPL and Sentinel KQL) mapped to MITRE ATT&CK. In the write-up, tuning cut false positives from 147 to 6 across three rules. Includes incident response playbooks and a Python IOC enrichment script that uses mocked threat intelligence.

### [4. OAuth & JWT Security Review](./projects/04-oauth-jwt-review/)
*Authentication Security*
Audited LendStack's auth layer. Found 5 vulnerabilities including secrets committed to Git history, missing JWT signature verification, and lack of token revocation. All are fixed on `main`, except that the old secrets remain in Git history.

### [5. Enterprise SOC Simulation & Threat Detection Lab](./projects/05-soc-lab/)
*SOC Operations & DFIR*
Architected a simulated corporate network (Sysmon, Windows Event Logs, Auditd). Wrote detection rules for lateral movement (T1049), performed forensic analysis on a malicious PCAP (DNS tunneling), and documented a 42-alert triage log.

### [6. ISO 27001:2022 Implementation Toolkit](./projects/06-iso27001-toolkit/)
*Governance, Risk & Compliance*
Built a complete ISMS package from a blank page. Includes a 12-month roadmap, a 24-entry risk register, a 43-asset register, a GDPR Article 30 ROPA, an Incident Response procedure, a foundational policy set, and a scored gap assessment covering all 93 Annex A controls.

## Technical Stack Used
- **Offensive:** Burp Suite, SQLMap, Nmap, Kali Linux, Python.
- **Defensive:** Splunk, Microsoft Sentinel, Sysmon, Wireshark, Fluent Bit.
- **AppSec/Dev:** Node.js, Postgres (RLS), Docker, GitHub Actions, Bash.
- **GRC:** ISO 27001, PCI DSS, GLBA, SOX.

## About

These are reference builds, not client work. LendStack and its data are fictional, and its vulnerabilities are planted on purpose so each finding can be reproduced.

Built by Emmanuel Ajayi, an independent security consultant working on SaaS, fintech and AI products.
