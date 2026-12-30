# T1110.001: Brute Force, Password Guessing (LendStack auth)

| Field | Value |
|---|---|
| **Rule ID** | LDS-AUTH-001 |
| **MITRE** | T1110.001: Brute Force: Password Guessing |
| **Severity** | Medium |
| **Data source** | `lendstack:auth` → `event = "login.failure"` |
| **Platform** | Splunk SPL / Microsoft Sentinel KQL (both provided) |
| **Status** | Written and tested in Python on synthetic logs. Not deployed to a SIEM |
| **Author** | n/a |
| **Created** | 2026-10-18 |
| **Last tested** | 2026-12-29 |

**Contents:** [Rule logic](#rule-logic) · [Tuning history](#tuning-history) · [False-positive notes](#false-positive-notes) · [Verification test](#verification-test) · [Evidence files](#evidence-files) · [Deployment notes](#deployment-notes)

---

## Rule logic

**Detect:** ≥ 10 `login.failure` events for the **same `actor_email`** from the **same `actor_ip`** within **5 minutes**, followed by no `login.success` for the same pair in the same window.

**Why this threshold:**

- 10 in 5 min is a starting point, set well above a few typos. Check it against your own sign-in data before relying on it.
- Requiring **no success in the window** filters retries that end in a normal sign-in. It also hides a brute force that works, so pair this rule with one for a success after many failures.
- Grouping by **email + IP** (not email alone) avoids firing when one user is being attempted from multiple locations. That would fire per-IP but might also indicate credential stuffing, which is a separate rule.

### Splunk SPL

```spl
sourcetype="lendstack:auth" event="login.failure" outcome="fail"
| bin _time span=5m
| stats count AS failures,
        values(reason) AS reasons,
        dc(actor_ip) AS distinct_ips,
        latest(_time) AS last_failure
        BY actor_email, actor_ip, _time
| where failures >= 10
| join type=left actor_email actor_ip _time [
    search sourcetype="lendstack:auth" event="login.success" outcome="ok"
    | bin _time span=5m
    | stats count AS successes BY actor_email, actor_ip, _time
  ]
| where isnull(successes) OR successes = 0
| table _time, actor_email, actor_ip, failures, distinct_ips, reasons, last_failure
| sort - failures
```

### Microsoft Sentinel KQL

```kql
let window = 5m;
let threshold = 10;
lendstack_auth_CL
| where event_s == "login.failure" and outcome_s == "fail"
| summarize
    failures = count(),
    reasons = make_set(reason_s, 5),
    last_failure = max(TimeGenerated)
  by actor_email_s, actor_ip_s, bin(TimeGenerated, window)
| where failures >= threshold
| join kind=leftanti (
    lendstack_auth_CL
    | where event_s == "login.success" and outcome_s == "ok"
    | summarize by actor_email_s, actor_ip_s, bin(TimeGenerated, window)
  ) on actor_email_s, actor_ip_s, TimeGenerated
| project TimeGenerated, actor_email_s, actor_ip_s, failures, reasons, last_failure
| order by failures desc
```

---

## Tuning history

Both versions run on the same synthetic week. See [the validation scripts](../validation/run_rules.py), and [what the numbers mean](../README.md#summary).

| Measure | v1 | v2 |
|---|---|---|
| Alerts | 29 | 7 |
| True | 7 | 6 |
| False | 22 | 1 |
| Attacks caught | 7 of 7 | 6 of 7 |

### v1: threshold only

Any account with 10 or more failures in 5 minutes. All 22 false alerts were legitimate: 21 from service accounts that retry an old password every night and then succeed, and 1 from a user with a broken password manager.

### v2: ignore bursts that end in success

A service account fails, then signs in. Someone guessing usually never gets in. Excluding windows with a success removes all 21 service-account alerts.

**The cost:** one planted attack guessed the right password on try 26. v1 caught it. v2 did not, because the success made it look like the service account.

**The next version** should exclude a short list of service accounts by name instead of every success, and raise the severity when a success follows 10 or more failures.

The false alert that remains is the broken password manager: 11 failures and no success. The log can't separate that from guessing, so it is worth a look.

---

## False-positive notes

| FP pattern | Frequency | Mitigation |
|---|---|---|
| Service account retries, then succeeds | Nightly in the test data | Success exclusion in v2. A named list is safer |
| Broken password manager → user retry storm | Occasional | Not distinguishable from guessing at the auth layer; investigate as TP |
| Load test with invalid credentials | Ad-hoc | Tag known test accounts; suppress by `actor_email` allowlist in SIEM |
| Legitimate user with expired credentials | Rare | The `login.success` immediately after should suppress; if it doesn't, investigate |

**What we deliberately did NOT suppress:**

- **Geographic-distinct bursts on a single email** (credential stuffing): that is **T1110.004**, a separate rule, deliberately not folded in here.
- **Low and slow** (9 failures or fewer over hours). This rule only covers the fast case.

---

## Verification test

For both versions on labelled data, run `python3 validation/run_rules.py`. To see the rule fire on real LendStack logs:

Run against the lab environment with a known 30-failure burst.

```bash
# 1. Generate a burst (30 failures, same email, same IP)
for i in $(seq 1 30); do
  curl -s -o /dev/null -X POST localhost:3000/api/v1/auth/login \
    -H 'content-type: application/json' \
    -d '{"email":"victim@acme-lending.test","password":"wrong"}'
done

# 2. Confirm rule material is in the log
docker run --rm -v lendstack_fluent-out:/data alpine \
  grep '"event":"login.failure"' /data/out \
  | grep 'victim@acme-lending.test' \
  | wc -l
# Expected: ≥ 30
```

### Validation without a live SIEM

If Splunk/Sentinel is not yet deployed, the SPL logic can be reproduced with `jq` against `out.log`, which proves the rule would fire:

```bash
docker run --rm -v lendstack_fluent-out:/data alpine cat /data/out > /tmp/out.log

jq -s '
  [.[]
    | select(.sourcetype == "lendstack:auth"
             and .event == "login.failure"
             and .outcome == "fail")
    | {ts: (.ts | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601 | floor / 300 | floor * 300),
       email: .actor_email,
       ip: .actor_ip}]
  | group_by(.ts, .email, .ip)
  | map({window: .[0].ts, email: .[0].email, ip: .[0].ip, count: length})
  | map(select(.count >= 10))
' /tmp/out.log
```

If a window appears with `count >= 10`, the rule fires. That output is the evidence. Save it as:

```bash
jq -s '...' /tmp/out.log > ~/security-portfolio/projects/03-siem-detection/evidence/t1110-rule-match.json
```

Screenshot the terminal output too: the JSON array with `count: 30` is the visual.

### With a live SIEM (when Splunk is up)

Deploy the SPL as a saved search, run the same burst, and confirm the alert triggers within the 5-minute window. Screenshot the triggered alert.

---

## Evidence files

| File | Shows |
|---|---|
| `evidence/t1110-first-burst.txt` | The 30-failure burst (raw grep from `out.log`) |
| `evidence/t1110-rule-match.json` | `jq` output confirming the rule would fire (`count >= 10`) |
| `validation/results.json` | Scores for v1 and v2 on the synthetic week |

---

## Deployment notes

| Platform | Deployment |
|---|---|
| **Splunk** | Saved search with alert action, 5-minute schedule, `earliest=-10m latest=now`, triggered when `failures >= 10`. **No throttle**: every distinct actor/email pair should produce its own alert, and the analyst triages. |
| **Sentinel** | Analytics Rule, runs every 5 minutes, lookback 10 minutes (2× window to prevent straddling the boundary). Incident grouping **by `actor_email_s`**, so 30 failures from one email create one incident, not 30. |
