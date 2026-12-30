# T1078: Valid Accounts, Unusual Login + Privileged Action (LendStack)

| Field | Value |
|---|---|
| **Rule ID** | LDS-AUTH-002 |
| **MITRE** | T1078: Valid Accounts (T1078.004: Cloud Accounts) |
| **Severity** | High |
| **Data source** | `lendstack:auth` → `login.success`; `lendstack:admin` → `role.changed`, `export.requested`; `lendstack:money` → `transfer.approved` |
| **Platform** | Splunk SPL / Microsoft Sentinel KQL (both provided) |
| **Status** | Written and tested in Python on synthetic logs. Not deployed to a SIEM |
| **Author** | n/a |
| **Created** | 2026-10-18 |
| **Last tested** | 2026-12-29 |

**Contents:** [Prerequisite: V-41](#prerequisite-v-41) · [Rule logic](#rule-logic) · [Tuning history](#tuning-history) · [False-positive notes](#false-positive-notes) · [Validation](#validation) · [Deployment notes](#deployment-notes) · [Related rules](#related-rules)

---

## Prerequisite: V-41

This rule needs `role.changed` events and the caller's address on admin and money events. The original LendStack had neither, which is finding **V-41**.

`main` now has both. `PATCH /api/v1/admin/users/:id/role` is for owners only, writes to `audit_log` and logs the event. The code is in [`admin/routes.js`](../../../lendstack/target-app/src/admin/routes.js) and the tests are named `V-41`. The rule cannot work on the `vulnerable` branch.

---

## Rule logic

**Detect:** a `login.success` for an actor from an IP that has **not** appeared for that actor in the last **30 days**, followed within **15 minutes** by one of:

- `role.changed` (T1078 → privilege escalation)
- `export.requested` (T1078 → data collection)
- ≥ 3 `transfer.approved` events (T1078 → financial action)

**Why this threshold:**

- **New IP alone is too noisy.** VPN togglers, coffee shops, and mobile networks change IPs constantly. Requiring a follow-up privileged action within a short window is the discriminator: a stolen credential is used, then *used for something*.
- **15-minute window** catches the "log in, do bad thing, get out" pattern that most credential-theft incidents follow. Longer windows bury the signal in routine activity.
- **30-day baseline** avoids a rule that fires on every new device. A user who has been on the same IP for 30 days and suddenly appears elsewhere, then escalates a role, is the signal.

### Splunk SPL

`ip_baseline_30d.csv` lists the addresses each user signed in from **before today**.

```spl
(sourcetype="lendstack:auth" event="login.success" outcome="ok")
  OR (sourcetype="lendstack:admin" event IN ("role.changed", "export.requested"))
  OR (sourcetype="lendstack:money" event="transfer.approved")
| eval login_time=if(event="login.success", _time, null())
| sort 0 actor_id, actor_ip, _time
| streamstats last(login_time) AS last_login BY actor_id, actor_ip
| where event!="login.success" AND _time - last_login <= 900
| stats values(event) AS action_types,
        count(eval(event="transfer.approved")) AS approvals,
        count(eval(event!="transfer.approved")) AS privileged,
        min(_time) AS first_action_time
        BY actor_id, actor_ip, last_login
| where privileged > 0 OR approvals >= 3
| lookup ip_baseline_30d.csv actor_id, actor_ip OUTPUT last_seen
| where isnull(last_seen)
```

Refresh the lookup once a day:

```spl
sourcetype="lendstack:auth" event="login.success" earliest=-30d@d latest=@d
| stats latest(_time) AS last_seen BY actor_id, actor_ip
| outputlookup ip_baseline_30d.csv
```

### Microsoft Sentinel KQL

```kql
let recent = 1h;
let window = 15m;
let known = lendstack_auth_CL
    | where TimeGenerated between (ago(30d) .. ago(recent))
    | where event_s == "login.success" and outcome_s == "ok"
    | distinct actor_id_s, actor_ip_s;
let logins = lendstack_auth_CL
    | where TimeGenerated > ago(recent)
    | where event_s == "login.success" and outcome_s == "ok"
    | project login_time = TimeGenerated, actor_id_s, actor_ip_s
    | join kind=leftanti known on actor_id_s, actor_ip_s;
let actions = union lendstack_admin_CL, lendstack_money_CL
    | where TimeGenerated > ago(recent)
    | where event_s in ("role.changed", "export.requested", "transfer.approved")
    | project action_time = TimeGenerated, event_s, actor_id_s, actor_ip_s;
logins
| join kind=inner actions on actor_id_s, actor_ip_s
| where action_time between (login_time .. (login_time + window))
| summarize action_types = make_set(event_s, 5),
            approvals = countif(event_s == "transfer.approved"),
            privileged = countif(event_s != "transfer.approved"),
            first_action_time = min(action_time)
  by login_time, actor_id_s, actor_ip_s
| where privileged > 0 or approvals >= 3
```

---

## Tuning history

Both versions run on the same synthetic week. See [the validation scripts](../validation/run_rules.py), and [what the numbers mean](../README.md#summary).

| Measure | v1 | v2 |
|---|---|---|
| Alerts | 36 | 5 |
| True | 5 | 4 |
| False | 31 | 1 |
| Attacks caught | 5 of 5 | 4 of 5 |

### v1: new address, then any action

Any admin or money action within 60 minutes of a sign-in from a new address. 30 of the 31 false alerts were people working from home, a phone or a hotel.

### v2: privileged actions, shorter window

Only a role change, an export or three transfer approvals count, and only within 15 minutes. All 30 routine alerts go away.

**The cost:** one attacker signed in and waited 40 minutes before exporting data. v1 caught it and v2 did not. A longer window for exports alone would catch it with little extra noise.

The false alert that remains is an owner approving a real batch of transfers while travelling. Investigate that one: call the user.

---

## False-positive notes

| FP pattern | Frequency | Mitigation |
|---|---|---|
| Traveling admin approves queued transfers from hotel | Occasional | Not distinguishable from credential theft at log level; **investigate as TP** (call the user) |
| On-call engineer runs `export.requested` from home ISP at 2am | Rare | Correlate with on-call schedule; consider a `tier_0_actors` allowlist once volume justifies |
| Legitimate role delegation (owner demotes analyst) from new laptop | Occasional | If the *delegated-to* user is also on a new IP, that is the signal; handle in a separate rule |

**Deliberately not suppressed:**

- **VPN IP changes.** These are still interesting when paired with a privileged action. A VPN user who escalated a role 3 minutes after connecting from a new endpoint is worth a look.
- **Service-account IP changes.** A `role='service'` account appearing from a new IP is almost always T1078. This should fire *louder*, not be suppressed. The rule above includes service accounts by design.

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
| **Splunk** | Saved search on a 5-minute schedule, `earliest=-30m latest=now`. The `ip_baseline_30d.csv` lookup is regenerated daily by a separate scheduled search. Alert when result count ≥ 1. Throttle by `actor_id` for 1 hour to prevent duplicate alerts during the 15-minute window. |
| **Sentinel** | Analytics Rule, runs every 5 minutes, lookback 1 hour (2× window + overlap). Incident grouping **by `actor_id_s`**, so 3 privileged actions from one stolen credential create one incident, not three. |
| **Enrichment (deploy first)** | Map `actor_ip` to ASN/geo. If the new IP is in the same country/ASN as the actor's baseline, downgrade severity to Medium (still investigate, but likely travel). If cross-border, escalate to High. |

---

## Related rules

- **T1110.001 (LDS-AUTH-001):** failed-login brute force. Different failure mode: T1110 is *attempted* access, T1078 is *successful* access with suspicious follow-up. Run both; they are complementary.
- **T1110.004 (planned):** credential stuffing (same password, multiple accounts). Not in scope here.
- **T1098 (planned):** account manipulation. Overlaps with the `role.changed` half of this rule but focuses on the mutation itself, not the login that preceded it.
