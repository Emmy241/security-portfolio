# ISO 27001:2022: Annex A Gap Assessment

| Field | Value |
|---|---|
| **Owner** | Security Lead |
| **Review Cycle** | Before each audit stage, then annually |
| **Scope** | LendStack production platform, AWS, HQ and staff |
| **Standard** | ISO/IEC 27001:2022, Annex A (93 controls) |
| **Context** | Fictional worked example. LendStack is not a real company. |

## How this was assessed

This is a desk review of the documents and evidence in this repository. No interviews or live system checks were carried out, so a control scores 3 only when the evidence is here to read. A policy on its own does not score 3.

It is a readiness assessment, not a certification audit. Control names are shortened. Use the published standard for the full wording.

| Score | Meaning |
|---|---|
| **3 In place** | Working, with evidence |
| **2 Mostly** | Defined and largely working, with a small gap |
| **1 Partial** | Started, planned in detail or only on paper |
| **0 Missing** | Nothing in place, or only a future plan |

**Priority:** P1 before the Stage 1 audit, P2 before Stage 2, P3 when capacity allows. **Effort:** S under a week, M one to four weeks, L over a month.

## Results

| Theme | Controls | In place | Mostly | Partial | Missing | N/A | Readiness |
|---|---|---|---|---|---|---|---|
| Organizational | 37 | 4 | 13 | 16 | 4 | 0 | 49% |
| People | 8 | 0 | 3 | 2 | 3 | 0 | 33% |
| Physical | 14 | 0 | 2 | 4 | 8 | 0 | 19% |
| Technological | 34 | 4 | 7 | 18 | 4 | 1 | 44% |
| **Total** | **93** | **8** | **25** | **40** | **19** | **1** | **41%** |

Readiness is the total score divided by the maximum possible score for the applicable controls.

> **Update, 2026-12-29:** the LendStack code fixes named below are now on `main` with regression tests, and the checks run in GitHub Actions. The affected rows say so. **Scores and totals have not been re-assessed**, so they still reflect the original review.

## What to fix first

1. **Prove the authentication fixes.** Token checks, refresh rotation, revocation and the leaked secret (V-01, V-03, V-04, V-06, V-08) affect controls 5.17, 5.26, 8.5 and 8.24. *Done in the code, with tests. The old secret is still in Git history.*
2. **Close the LLM data path.** Mask card and personal data before it leaves the platform (V-34; controls 8.11 and 8.12).
3. **Log and review privileged activity.** Record role changes and database connections, then complete the first access review (V-41, V-42; controls 5.18, 8.2 and 8.15). *Role changes are now recorded. The other two are still to do.*
4. **Sign the data processing agreements.** These hold up privacy and supplier controls (R-16; controls 5.20 and 5.34).
5. **Run the security checks in a pipeline.** *Done: the tests and check scripts run in GitHub Actions* (control 8.29).

There are 20 P1, 25 P2 and 39 P3 actions.

## 90-day plan

| Days | Focus | Controls |
|---|---|---|
| 1 to 30 | Authentication fixes, security checks in CI, branch protection, leadership-signed policy | 5.1, 5.17, 5.26, 8.4, 8.5, 8.24, 8.29 |
| 31 to 60 | LLM data masking, role-change logging, first access review, DDoS protection | 5.18, 8.2, 8.11, 8.12, 8.15, 8.20 |
| 61 to 90 | Processing agreements, staff training, vulnerability scanning, retest of all code fixes | 5.3, 5.15, 5.20, 5.34, 6.3, 8.8, 8.28 |

## Control by control

### A.5 Organizational

| Control | Name | Score | Evidence | Gap and next step | Priority | Effort |
|---|---|---|---|---|---|---|
| A.5.1 | Information security policies | 2 Mostly | Access control, acceptable use and data classification policies | No top-level information security policy signed by leadership. Write and approve one. | P1 | S |
| A.5.2 | Security roles and responsibilities | 2 Mostly | Owners named in every register; incident response team defined | Roles sit in separate documents. Publish one responsibility matrix. | P3 | S |
| A.5.3 | Segregation of duties | 2 Mostly | Maker-checker check plus database constraint (V-33) | Transfers covered, and the double-spend flaw (V-19) is fixed and tested. Other high-risk actions still need review. | P1 | M |
| A.5.4 | Management responsibilities | 1 Partial | CTO owns the roadmap | No record that managers enforce policy. Add to management review. | P3 | S |
| A.5.5 | Contact with authorities | 2 Mostly | Incident procedure covers regulator notice within 72 hours | No contact list. Add named authorities and how to reach them. | P3 | S |
| A.5.6 | Contact with special interest groups | 1 Partial | Security advisories planned in risk R-21 | No subscriptions recorded. Join two or three and assign an owner. | P3 | S |
| A.5.7 | Threat intelligence | 1 Partial | IOC enrichment script in project 3 | No routine for collecting or acting on it. Define a monthly review. | P3 | M |
| A.5.8 | Security in project management | 0 Missing | None | Add a security checkpoint to project kick-off and release. | P2 | S |
| A.5.9 | Inventory of information and assets | 3 In place | 43-asset register with owners and classification | None. Keep the semi-annual review. | - | - |
| A.5.10 | Acceptable use of information and assets | 2 Mostly | Acceptable use policy v1.0 | No record that staff have accepted it. Collect sign-off. | P3 | S |
| A.5.11 | Return of assets | 0 Missing | None | Add asset return to the leaver checklist. | P3 | S |
| A.5.12 | Classification of information | 3 In place | Four-level policy, applied in the asset register | None. Review yearly. | - | - |
| A.5.13 | Labelling of information | 1 Partial | Labelling rules in the classification policy | No evidence that AWS tags or document labels are applied. Sample and fix. | P3 | M |
| A.5.14 | Information transfer | 2 Mostly | Transmission rules by classification level | No transfer agreements with partners. Add to contracts. | P3 | M |
| A.5.15 | Access control | 2 Mostly | Access control policy; tenant isolation fixed (V-30, V-31, V-32) | Mass assignment (V-11) is fixed and tested. Re-score. | P1 | M |
| A.5.16 | Identity management | 3 In place | Unique user identities, no shared accounts | None found. | - | - |
| A.5.17 | Authentication information | 1 Partial | Password and token rules in policy | Refresh tokens (V-03) are fixed and tested. The leaked secret (V-06) is out of the code but still in Git history. Purge it or record the decision, then re-score. | P1 | M |
| A.5.18 | Access rights | 1 Partial | Quarterly review and one-hour removal in policy | No completed review on file. Run the first one and keep the record. | P1 | S |
| A.5.19 | Security in supplier relationships | 1 Partial | Vendors listed in the asset register | No due-diligence process. Start with AWS, GitHub and the LLM provider. | P2 | M |
| A.5.20 | Security in supplier agreements | 1 Partial | Standard contractual clauses noted in the ROPA | Data processing agreements still open (R-16). Sign and file them. | P1 | M |
| A.5.21 | Security in the ICT supply chain | 1 Partial | Dependency risk tracked (R-14) | Dependency scanning still in progress. Finish rollout and set a patch target. | P2 | M |
| A.5.22 | Monitoring and review of supplier services | 0 Missing | None | Set a yearly review for critical suppliers. | P3 | S |
| A.5.23 | Security for use of cloud services | 1 Partial | AWS assets and misconfiguration risk recorded (R-22) | No cloud security standard or exit plan. Write a short baseline. | P2 | M |
| A.5.24 | Incident management planning | 3 In place | Incident response procedure with roles and severity levels | None. Test it in the tabletop exercise. | - | - |
| A.5.25 | Assessment of security events | 2 Mostly | Severity table and triage steps | No record of use. Log triage decisions. | P3 | S |
| A.5.26 | Response to security incidents | 2 Mostly | Five-phase procedure and playbooks | Token revocation (V-04) is fixed and tested. Re-score. | P1 | M |
| A.5.27 | Learning from incidents | 2 Mostly | Post-mortem required within five days | No template or completed example. Add both. | P3 | S |
| A.5.28 | Collection of evidence | 1 Partial | Audit logs named as the investigation source | No evidence-handling steps. Add storage and custody rules. | P3 | S |
| A.5.29 | Security during disruption | 1 Partial | Outage risk recorded (R-08) | No plan for keeping controls running during an outage. Add to continuity plan. | P2 | M |
| A.5.30 | ICT readiness for business continuity | 1 Partial | Four-hour recovery target set (R-08) | Failover in progress and untested. Test and record the result. | P2 | L |
| A.5.31 | Legal, statutory and contractual requirements | 2 Mostly | Compliance overlay covers PCI DSS, GLBA and SOX; ROPA covers GDPR | No single obligations register with owners. Create one. | P2 | S |
| A.5.32 | Intellectual property rights | 1 Partial | Unlicensed software banned in policy | No software licence inventory. Add to the asset register. | P3 | S |
| A.5.33 | Protection of records | 2 Mostly | Retention periods set in the ROPA | Deletion at end of retention not shown. Schedule and log it. | P2 | M |
| A.5.34 | Privacy and protection of personal data | 2 Mostly | Article 30 record covering seven activities | Agreements and transfer checks open (R-16). Complete them. | P1 | M |
| A.5.35 | Independent review of information security | 0 Missing | Internal audit planned for month 10 | Not done yet. Book the auditor early. | P2 | M |
| A.5.36 | Compliance with security policies | 1 Partial | RLS and repository check scripts | No compliance checks for other policies. Add spot checks. | P3 | S |
| A.5.37 | Documented operating procedures | 1 Partial | Setup guide and incident procedure | Backup, restore and access procedures missing. Write short runbooks. | P2 | M |

### A.6 People

| Control | Name | Score | Evidence | Gap and next step | Priority | Effort |
|---|---|---|---|---|---|---|
| A.6.1 | Screening | 0 Missing | Planned for month 4 | Not started. Define checks by role. | P2 | S |
| A.6.2 | Terms and conditions of employment | 0 Missing | None | Add security duties to contracts. | P2 | S |
| A.6.3 | Awareness, education and training | 1 Partial | Training in progress (R-07, R-19) | No completion records. Launch and track. | P1 | M |
| A.6.4 | Disciplinary process | 2 Mostly | Consequences stated in two policies | No written process behind them. Add to the HR handbook. | P3 | S |
| A.6.5 | Responsibilities after termination | 1 Partial | One-hour access removal in policy | Continuing duties not stated. Add to the leaver letter. | P3 | S |
| A.6.6 | Confidentiality agreements | 0 Missing | None | Use a standard NDA for staff and contractors. | P2 | S |
| A.6.7 | Remote working | 2 Mostly | VPN, screen lock and encryption rules | No evidence that settings are enforced. Check with device management. | P2 | M |
| A.6.8 | Security event reporting | 2 Mostly | Report Phishing button and no-blame reporting | Reporting steps not yet known to all staff (R-19). Include in training. | P2 | S |

### A.7 Physical

| Control | Name | Score | Evidence | Gap and next step | Priority | Effort |
|---|---|---|---|---|---|---|
| A.7.1 | Physical security perimeters | 1 Partial | HQ and network closet in the asset register | No perimeter definition. Document it for in-scope sites. | P3 | S |
| A.7.2 | Physical entry | 0 Missing | Badges planned for month 6 | Not started. Issue badges and keep visitor logs. | P3 | M |
| A.7.3 | Securing offices, rooms and facilities | 0 Missing | None | Lock the network closet and record who has keys. | P3 | S |
| A.7.4 | Physical security monitoring | 0 Missing | None | Decide on alarm or camera cover for HQ. | P3 | M |
| A.7.5 | Physical and environmental threats | 0 Missing | None | Do a short site risk check. AWS covers production. | P3 | S |
| A.7.6 | Working in secure areas | 0 Missing | None | Set rules for the network closet. | P3 | S |
| A.7.7 | Clear desk and clear screen | 1 Partial | Five-minute screen lock in policy | No clear desk rule. Add one line to the policy. | P3 | S |
| A.7.8 | Equipment siting and protection | 0 Missing | None | Cover in the site risk check. | P3 | S |
| A.7.9 | Security of assets off-premises | 2 Mostly | Disk encryption in place for laptops (R-13) | No record of who holds what. Add holders to the asset register. | P3 | S |
| A.7.10 | Storage media | 2 Mostly | USB drives banned; shredding rules set | Backup drives are held in a safe (H-07) with no handling log. Add one. | P3 | S |
| A.7.11 | Supporting utilities | 1 Partial | Production runs on AWS | Rely on AWS reports for production. Collect and file them. | P3 | S |
| A.7.12 | Cabling security | 0 Missing | None | Cover in the site risk check. | P3 | S |
| A.7.13 | Equipment maintenance | 0 Missing | None | Keep a simple maintenance log for HQ equipment. | P3 | S |
| A.7.14 | Secure disposal or re-use of equipment | 1 Partial | Destruction rules by classification level | No disposal certificates. Use a certified supplier. | P3 | S |

### A.8 Technological

| Control | Name | Score | Evidence | Gap and next step | Priority | Effort |
|---|---|---|---|---|---|---|
| A.8.1 | User endpoint devices | 2 Mostly | Encryption, patching and lock rules | Endpoint detection still in progress (R-11). Finish rollout. | P2 | M |
| A.8.2 | Privileged access rights | 1 Partial | Least privilege and hardware keys in policy | Role changes were not audited (V-41, since fixed). Add a regular review. | P1 | M |
| A.8.3 | Information access restriction | 3 In place | RLS forced on tenant tables and retested (V-30, V-31, V-32) | None found. Keep the RLS check running. | - | - |
| A.8.4 | Access to source code | 2 Mostly | Private repositories; second approval required in policy | No evidence of branch protection. Turn it on and record it. | P1 | S |
| A.8.5 | Secure authentication | 1 Partial | Hardware keys required for admins | Token flaws (V-01, V-08) are fixed and tested. MFA rollout (R-18) is still open. | P1 | M |
| A.8.6 | Capacity management | 0 Missing | None | Set usage alerts for the API and database. | P3 | S |
| A.8.7 | Protection against malware | 1 Partial | Endpoint detection planned (R-11) | Not complete. Finish rollout and test alerts. | P2 | M |
| A.8.8 | Management of technical vulnerabilities | 1 Partial | 30-day patch target in the roadmap | Scanning still in progress (R-14). Finish and report monthly. | P1 | M |
| A.8.9 | Configuration management | 1 Partial | Infrastructure as code listed as an asset | No hardened baseline or drift alerts. Define both. | P2 | M |
| A.8.10 | Information deletion | 1 Partial | Crypto-shredding rules in policy | No proof of deletion. Test one full deletion. | P2 | M |
| A.8.11 | Data masking | 0 Missing | Redaction for the support chatbot planned (V-34) | Not built. Mask card and personal data before it reaches the LLM. | P1 | M |
| A.8.12 | Data leakage prevention | 1 Partial | Cross-tenant file leak fixed (V-31) | LLM data path still open (V-34). Fix alongside 8.11. | P1 | M |
| A.8.13 | Information backup | 2 Mostly | Daily backups with quarterly restore tests (R-15) | No restore record on file. Keep evidence of the last test. | P2 | S |
| A.8.14 | Redundancy of processing facilities | 1 Partial | Multi-region failover in progress (R-08) | Not complete or tested. Finish critical services first. | P2 | L |
| A.8.15 | Logging | 1 Partial | Authentication events logged | Database connections not logged (V-42). Add them. Role changes (V-41) are now logged. | P1 | M |
| A.8.16 | Monitoring activities | 2 Mostly | Detection rules for sign-in and admin activity | Money movement and data export not covered. Extend the rules. | P2 | M |
| A.8.17 | Clock synchronisation | 1 Partial | AWS time service available | Not documented. Record the time source for all logs. | P3 | S |
| A.8.18 | Use of privileged utility programs | 0 Missing | None | List database and admin tools and restrict who can run them. | P3 | S |
| A.8.19 | Installation of software on systems | 2 Mostly | Unauthorised software banned | No technical block. Use an allowed-apps list. | P3 | M |
| A.8.20 | Network security | 1 Partial | WAF and network assets recorded | WAF and DDoS protection still open (R-12). Deploy and test. | P1 | M |
| A.8.21 | Security of network services | 1 Partial | TLS 1.3 required in policy | No record of service security terms. Collect from providers. | P3 | S |
| A.8.22 | Segregation of networks | 1 Partial | Application and database run as separate services | No network diagram showing separation. Draw and verify it. | P2 | M |
| A.8.23 | Web filtering | 1 Partial | Malicious sites banned in policy | No technical filter. Add DNS filtering. | P3 | S |
| A.8.24 | Use of cryptography | 1 Partial | RS256, TLS 1.3 and AES-256 chosen | Key rotation not defined. Secrets now come from the environment, but a leaked one is still in Git history (V-06). Write key rules. | P1 | M |
| A.8.25 | Secure development life cycle | 3 In place | Threat model, versioned fixes and check scripts | None found. | - | - |
| A.8.26 | Application security requirements | 1 Partial | Requirements implied by the threat model | Not written as acceptance criteria. Add to the backlog template. | P2 | S |
| A.8.27 | Secure architecture and engineering | 3 In place | Six trust boundaries with STRIDE analysis | None. Update when the design changes. | - | - |
| A.8.28 | Secure coding | 1 Partial | Injection, XSS and SSRF fixes documented (V-12, V-13, V-14) | Fixes are retested by the regression suite. Add code rules and re-score. | P1 | M |
| A.8.29 | Security testing in development | 2 Mostly | Penetration test and check scripts | Tests and check scripts now run in GitHub Actions. Re-score. | P1 | S |
| A.8.30 | Outsourced development | N/A | All development is in-house | Exclude in the Statement of Applicability, with this reason. | - | - |
| A.8.31 | Separation of environments | 1 Partial | Local and production environments named | No staging environment described. Define and separate access. | P2 | M |
| A.8.32 | Change management | 3 In place | Every database fix is a versioned migration | None found. | - | - |
| A.8.33 | Test information | 2 Mostly | Synthetic data only in the test build | No written rule. Add one line to the development policy. | P3 | S |
| A.8.34 | Protection during audit testing | 0 Missing | None | Agree scope, timing and read-only access before each test. | P3 | S |

## Related documents

- [Risk register](../registers/risk-register.md) for the R-numbers
- [Compliance overlay](../../01-saas-architecture/compliance-overlay.md) for how findings map to controls
- [12-month roadmap](../roadmap/12-month-roadmap.md) for timing
- Projects [#1](../../01-saas-architecture/), [#2](../../02-webapp-api-assessment/) and [#4](../../04-oauth-jwt-review/) for the V-numbers
