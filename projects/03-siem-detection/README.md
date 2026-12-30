# #3: SIEM Detection Engineering & Incident Response

| Field | Value |
|---|---|
| **Status** | Three rules written in SPL and KQL. The logic is tested in Python on synthetic logs. Not deployed to a live SIEM |
| **Platforms** | Splunk (SPL) and Microsoft Sentinel (KQL) |
| **Data sources** | `lendstack:auth`, `lendstack:admin`, `lendstack:money` |
| **MITRE coverage** | T1110.001, T1110.003, T1078 |
| **Protects** | [LendStack](../../lendstack/), the sample app from projects #1, #2 and #4 |

## Summary

Three detection rules for sign-in attacks on LendStack. Each has a simple first version and a tuned second version, and both run on the same labelled test data.

On that data, tuning cut false alerts from **61 to 4** and total alerts from **77 to 18**. It also cost something: the tuned rules caught **14 of 17** planted attacks, against 16 for the first versions. The two extra misses are explained below.

> **What these numbers mean.** The test data is synthetic, and I chose the mix of attacks and look-alike activity. The results show that the tuning logic does what it should. They do not predict false-positive rates in a real company.

## The rules

| Rule | File | Behaviour | MITRE |
|---|---|---|---|
| **LDS-AUTH-001** | [`t1110-brute-force.md`](detections/t1110-brute-force.md) | Many failed sign-ins for **one account** | T1110.001 |
| **LDS-AUTH-002** | [`t1078-valid-accounts.md`](detections/t1078-valid-accounts.md) | Sign-in from a new address, then a **privileged action** | T1078 |
| **LDS-AUTH-003** | [`t1110-003-password-spraying.md`](detections/t1110-003-password-spraying.md) | Few failures each across **many accounts** | T1110.003 |

Each file has the SPL and KQL, the reason for each threshold, results for both versions, known false positives and deployment notes.

## Results

One synthetic week, 2,313 events. Run it yourself: `python3 validation/run_rules.py`

| Rule | Version | Alerts | True | False | Attacks caught |
|---|---|---|---|---|---|
| T1110.001 brute force | v1 | 29 | 7 | 22 | 7 of 7 |
| | **v2** | **7** | **6** | **1** | **6 of 7** |
| T1110.003 spraying | v1 | 12 | 4 | 8 | 4 of 5 |
| | **v2** | **6** | **4** | **2** | **4 of 5** |
| T1078 valid account | v1 | 36 | 5 | 31 | 5 of 5 |
| | **v2** | **5** | **4** | **1** | **4 of 5** |
| **Total** | v1 | 77 | 16 | 61 | 16 of 17 |
| | **v2** | **18** | **14** | **4** | **14 of 17** |

### What changed in v2

- **Brute force:** ignores a burst that ends in a successful sign-in, because that is how the service account's retries look.
- **Spraying:** needs an average of two failures or fewer per account, which removes an office-wide password outage.
- **Valid account:** needs a privileged action within 15 minutes, not any action within 60.

### What it still misses

| Missed attack | Why | What would catch it |
|---|---|---|
| Brute force that guesses the password | The success makes it look like a service account | Exclude named service accounts instead of every success, or alert on a success after 10 failures |
| Spray split across two 10-minute windows | 14 accounts in each window, under the limit of 15 | A sliding window |
| Attacker who waits 40 minutes before exporting data | Outside the 15-minute window | A longer window for exports only |

The first one matters most: v2 stays quiet when the attack works. Don't deploy it alone.

## The logging fix

The valid-account rule looks for `role.changed` events, and LendStack did not produce them (finding **V-41**). It had no way to change a role at all, and its admin and money events did not record the caller's address, which the rule needs.

`main` now has `PATCH /api/v1/admin/users/:id/role`. It writes to `audit_log` and logs the event with the caller's address. Tests named `V-41` in [`architecture.test.js`](../../lendstack/target-app/test/architecture.test.js) cover it.

## Evidence

| File | What it shows |
|---|---|
| [`validation/generate_events.py`](validation/generate_events.py) | Builds the labelled synthetic week. Same output every run |
| [`validation/run_rules.py`](validation/run_rules.py) | Runs and scores both versions of each rule |
| [`validation/results.json`](validation/results.json) | Saved results. GitHub Actions fails if they no longer match |
| [`evidence/t1110-first-burst.txt`](evidence/t1110-first-burst.txt) | Log lines from a 30-failure burst against a running LendStack |
| [`evidence/t1110-rule-match.json`](evidence/t1110-rule-match.json) | The brute-force logic firing on that burst, in `jq` |

## Also here

- **Playbooks** for [brute force](playbooks/t1110-brute-force.md), [spraying](playbooks/t1110-003-password-spraying.md) and [valid accounts](playbooks/t1078-valid-accounts.md).
- **[`ioc-enrichment.py`](scripts/ioc-enrichment.py)**, which counts failed sign-ins by address and adds context. Its threat-intelligence lookup is a stand-in, not a real feed.

## Limits

- The SPL and KQL have not run in Splunk or Sentinel. The Python version tests the logic, not the syntax.
- Credential stuffing (T1110.004) is not covered. It needs a list of breached passwords.
- Next step: run the same events through a Splunk container and compare the alerts.

## Related projects

- [#1 Architecture](../01-saas-architecture/), [#2 Web and API assessment](../02-webapp-api-assessment/) and [#4 OAuth and JWT review](../04-oauth-jwt-review/) cover the app these rules watch.
- [#5 SOC lab](../05-soc-lab/) covers the network and endpoint side.
