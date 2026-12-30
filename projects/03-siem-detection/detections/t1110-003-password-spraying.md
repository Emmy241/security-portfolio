# T1110.003: Password Spraying (LendStack auth)

| Field | Value |
|---|---|
| **Rule ID** | LDS-AUTH-003 |
| **MITRE** | T1110.003: Brute Force: Password Spraying |
| **Severity** | High |
| **Data source** | `lendstack:auth` → `event = "login.failure"` |
| **Platform** | Splunk SPL / Microsoft Sentinel KQL (both provided) |
| **Status** | Written and tested in Python on synthetic logs. Not deployed to a SIEM |
| **Author** | n/a |
| **Created** | 2026-10-18 |
| **Last tested** | 2026-12-29 |

**Contents:** [Rule logic](#rule-logic) · [Tuning history](#tuning-history) · [False-positive notes](#false-positive-notes) · [Validation](#validation) · [Deployment notes](#deployment-notes) · [Related rules](#related-rules) · [The bigger point](#the-bigger-point)

---

## Rule logic

**Detect:** ≥ 15 **distinct `actor_email` values** from the same `actor_ip` within **10 minutes**, where the **average failures per email is ≤ 2.0**.

**Why this shape, and why it differs from T1110.001:**

- **T1110.001 is vertical:** one email, many attempts (the classic "guess the password for this account"). Its detector is "many failures for one email."
- **T1110.003 is horizontal:** one attempt against many emails (the classic "this password is probably reused somewhere" attack). Its detector is "many *distinct* emails, but few attempts per email."

The average-failures-per-email cap is what discriminates spray from a broken-SSO incident at a shared NAT:

| Pattern | distinct_emails | avg_per_email | Signature |
|---|---|---|---|
| Password spray | High (≥15) | Low (≤2) | Many victims, one try each |
| Broken SSO / password-sync outage at an office | High (≥15) | **High** (≥5) | Many victims, many retries: legitimate pain |
| Legit user fumbling password | 1 | High (≥10) | Caught by T1110.001, not this rule |

Grouping by **IP + 10-min window** catches the burst. The avg-per-email clause is the second filter; without it, office incidents dominate.

### Splunk SPL

```spl
sourcetype="lendstack:auth" event="login.failure" outcome="fail"
| bin _time span=10m
| stats dc(actor_email) AS distinct_emails,
        count AS total_failures,
        values(actor_email) AS email_sample,
        values(reason) AS reasons
        BY actor_ip, _time
| eval avg_per_email = round(total_failures / distinct_emails, 2)
| where distinct_emails >= 15 AND avg_per_email <= 2.0
| table _time, actor_ip, distinct_emails, total_failures, avg_per_email, reasons, email_sample
| sort - distinct_emails
```

### Microsoft Sentinel KQL

```kql
let window = 10m;
lendstack_auth_CL
| where event_s == "login.failure" and outcome_s == "fail"
| summarize
    distinct_emails = dcount(actor_email_s),
    total_failures = count(),
    email_sample = make_set(actor_email_s, 20),
    reasons = make_set(reason_s, 5)
  by actor_ip_s, bin(TimeGenerated, window)
| extend avg_per_email = round(1.0 * total_failures / distinct_emails, 2)
| where distinct_emails >= 15 and avg_per_email <= 2.0
| project TimeGenerated, actor_ip_s, distinct_emails, total_failures, avg_per_email, reasons, email_sample
| order by distinct_emails desc
```

---

## Tuning history

Both versions run on the same synthetic week. See [the validation scripts](../validation/run_rules.py), and [what the numbers mean](../README.md#summary).

| Measure | v1 | v2 |
|---|---|---|
| Alerts | 12 | 6 |
| True | 4 | 4 |
| False | 8 | 2 |
| Attacks caught | 4 of 5 | 4 of 5 |

### v1: count accounts only

15 or more accounts failing from one address in 10 minutes. The 8 false alerts were an hour-long password outage at one office (6 windows) and two shared Wi-Fi events.

### v2: few failures per account

A spray tries each account once or twice. In an outage, people keep retrying. Requiring an average of 2.0 failures or fewer per account removes all 6 outage alerts and keeps every attack v1 caught.

### What is left

- **2 false alerts:** 18 people joining the same Wi-Fi and each mistyping once. In sign-in logs alone, that looks the same as a spray. A list of known office addresses would help.
- **1 missed attack:** a spray of 28 accounts that crossed a window boundary, 14 on each side. Both versions miss it. A sliding window would catch it.

---

## False-positive notes

| FP pattern | Frequency | Mitigation |
|---|---|---|
| Office-wide SSO outage at shared NAT | Occasional | **v2's `avg_per_email ≤ 2.0` filter** suppresses the retry-heavy case. Does not suppress one-shot failures. |
| Conference WiFi with N one-shot failures | Occasional | Not distinguishable without asset inventory. **Accept, investigate, and correlate with on-site events.** |
| Load-testing or seeded test accounts | Ad-hoc | Tag test accounts; add to SIEM suppression list. Do not add to `role='service'` (that suppresses a real T1110 case for service-account compromise). |

**Deliberately not suppressed:**

- **Cross-tenant spray.** This is the highest-confidence signal. Never suppress.
- **Spray followed by a success.** Escalate to a **T1078 follow-up**. The successful login from the same IP is itself a T1078 candidate.

---

## Validation

```bash
python3 ../validation/run_rules.py
```

This runs a Python version of the rule on labelled synthetic logs. It does not run the SPL or KQL.

---

## Deployment notes

| Platform | Deployment |
|---|---|
| **Splunk** | Saved search on a 5-minute schedule, `earliest=-20m latest=now` (2× window for bucket-straddle capture). Alert when result count ≥ 1. **Throttle by `actor_ip` for 30 minutes**: the same spray generates multiple buckets within its duration and you don't want 3 alerts for one attacker. |
| **Sentinel** | Analytics Rule, runs every 5 minutes, lookback 20 minutes. Incident grouping **by `actor_ip_s`** so a sustained spray is one incident. |
| **Enrichment** | Geo-IP and ASN on `actor_ip_s`. Office/conference FPs will correlate to known organizational ASNs; spray attacks usually don't. Not required for firing, but useful for triage prioritization. |

---

## Related rules

- **T1110.001 (LDS-AUTH-001):** vertical brute force. Same data, opposite shape. Complementary, not redundant.
- **T1078 (LDS-AUTH-002):** successful login on a new IP plus a privileged action. A spray that succeeds becomes a T1078 candidate from the same `actor_ip_s`; correlate the two by source IP in the SIEM.
- **T1110.004 (planned):** credential stuffing (known-breach credential testing). Overlaps with spray at the log level; a v3 rule will differentiate by checking `actor_email` against a known-breached hash list, which this lab does not currently hold.

---

## The bigger point

T1110.001, T1078, and T1110.003 form a coherent **suspicious-authentication detection pack**:

| Rule | Behavior | Shape | Data source |
|---|---|---|---|
| T1110.001 | Many failures, one account | Vertical (depth) | `login.failure` |
| T1110.003 | Many accounts, few failures | Horizontal (breadth) | `login.failure` |
| T1078 | Suspicious successful login + follow-up | Success-based | `login.success` + `admin` / `money` |

Each covers a different shape of attack. Credential stuffing (T1110.004) is not covered.
